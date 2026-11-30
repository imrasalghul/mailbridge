//! One API v1 JSON-lines invocation in a process group or a restricted container.

use crate::{
    Entry, PluginError,
    protocol::Reply,
    settings::{Settings, executable},
};
use serde::Serialize;
use serde_json::Value;
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::watch,
    time,
};
use uuid::Uuid;

const FRAME: usize = 64 * 1024 * 1024;

fn validate(v: &Value, op: &str) -> bool {
    if !v.is_object() || v.get("apiVersion").is_some_and(|n| n.as_f64() != Some(1.0)) {
        return false;
    }
    match v["ok"].as_bool() {
        Some(false) => {
            v["error"].is_string()
                && v.get("permanent").is_none_or(Value::is_boolean)
                && v.get("statusCode")
                    .is_none_or(|n| numeric_status(n).is_some())
        }
        Some(true) if v["result"].is_object() => {
            let r = &v["result"];
            match op {
                "scan" => {
                    r.get("blocked").is_none_or(Value::is_boolean)
                        && r.get("spam")
                            .is_none_or(|s| matches!(s.as_str(), Some("0" | "1")))
                        && r.get("score").is_none_or(Value::is_number)
                        && ["reason", "senderDomain"]
                            .iter()
                            .all(|k| r.get(k).is_none_or(Value::is_string))
                }
                "transform" => {
                    matches!(r["action"].as_str(), Some("continue" | "reject"))
                        && ["rawEmail", "from", "to", "reason"]
                            .iter()
                            .all(|k| r.get(k).is_none_or(Value::is_string))
                }
                _ => true,
            }
        }
        _ => false,
    }
}

pub(crate) fn numeric_status(v: &Value) -> Option<u16> {
    let n = v.as_f64()?;
    (n.fract() == 0.0 && (100.0..=599.0).contains(&n)).then_some(n as u16)
}

// Docker's --mount syntax uses commas to separate fields. Pass only a single,
// canonical source path and never let a path add or modify a mount option.
fn bind_mount(source: &Path, target: &str, e: &Entry) -> Result<String, PluginError> {
    let invalid = || e.error("PLUGIN_CONFIG", "has an invalid sandbox mount path");
    let source = source.to_str().ok_or_else(invalid)?;
    // Windows canonicalization uses an extended-length prefix. Docker expects
    // conventional drive or UNC bind-mount paths.
    #[cfg(windows)]
    let source = if let Some(unc) = source.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        source.strip_prefix(r"\\?\").unwrap_or(source).to_owned()
    };
    if source.bytes().any(|b| b < 32 || b == b'"' || b == b',') {
        return Err(invalid());
    }
    Ok(format!("type=bind,src={source},dst={target},readonly"))
}

fn docker_command(s: &Settings, e: &Entry, path: &str) -> Result<(Command, String), PluginError> {
    let name = format!("mailbridge-plugin-{}", Uuid::new_v4());
    let mut cmd = Command::new(
        executable("docker", path)
            .ok_or_else(|| e.error("PLUGIN_START", "could not start Docker"))?,
    );
    let memory = 256.max(s.memory_mb.saturating_mul(2));
    cmd.env_clear()
        .envs(&s.env)
        .args(["run", "--rm", "--interactive", "--init"])
        .arg(format!("--name={name}"))
        .args([
            "--pull=never",
            "--log-driver=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
        ])
        .arg(format!("--network={}", s.network))
        .args(["--pids-limit=64", "--cpus=1"])
        .arg(format!("--memory={memory}m"))
        .arg(format!("--memory-swap={memory}m"))
        .arg("--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m");
    Ok((cmd, name))
}

fn node_arguments(cmd: &mut Command, s: &Settings, e: &Entry) -> Result<(), PluginError> {
    let invalid = || e.error("PLUGIN_CONFIG", "has invalid execution configuration");
    let directory = e.directory.as_ref().ok_or_else(invalid)?;
    let entrypoint = directory.join(e.entrypoint.as_ref().ok_or_else(invalid)?);
    let entrypoint = if s.docker {
        let root = e
            .release_directory
            .as_ref()
            .unwrap_or(directory)
            .canonicalize()
            .map_err(|_| invalid())?;
        let mounted = |path: &Path| {
            let real = path.canonicalize().map_err(|_| invalid())?;
            let relative = real.strip_prefix(&root).map_err(|_| invalid())?;
            let mut mounted = String::from("/plugin");
            for component in relative.components() {
                mounted.push('/');
                mounted.push_str(component.as_os_str().to_str().ok_or_else(invalid)?);
            }
            Ok::<_, PluginError>(mounted)
        };
        cmd.arg("--mount")
            .arg(bind_mount(&root, "/plugin", e)?)
            .arg(format!("--workdir={}", mounted(directory)?))
            .args(["--env", "NODE_ENV", "--entrypoint=node"])
            .arg(&s.image);
        mounted(&entrypoint)?.into()
    } else {
        entrypoint
    };
    if s.memory_mb > 0 {
        cmd.arg(format!("--max-old-space-size={}", s.memory_mb));
    }
    cmd.env("NODE_ENV", "production")
        .current_dir(directory)
        .arg(entrypoint);
    Ok(())
}

fn command(s: &Settings, e: &Entry) -> Result<(Command, Option<String>), PluginError> {
    let settings = e.execution_settings()?;
    let vars = [
        ("MAILBRIDGE_PLUGIN_ID", e.id.clone()),
        ("MAILBRIDGE_PLUGIN_API_VERSION", "1".into()),
        (
            "MAILBRIDGE_PLUGIN_CONFIG_JSON",
            settings["config"].to_string(),
        ),
        (
            "MAILBRIDGE_PLUGIN_SECRETS_JSON",
            settings["secrets"].to_string(),
        ),
    ];
    let path = s.env.get("PATH").map(String::as_str).unwrap_or_default();
    let current_exe = || {
        std::env::current_exe()
            .map_err(|_| e.error("PLUGIN_START", "could not locate the Mailbridge executable"))
    };
    let (mut cmd, container) = if s.docker {
        let (mut cmd, name) = docker_command(s, e, path)?;
        for (key, _) in &vars {
            cmd.args(["--env", key]);
        }
        (cmd, Some(name))
    } else if e.bundled.is_some() {
        let mut cmd = Command::new(current_exe()?);
        cmd.env_clear();
        // Winsock needs the installation path even for a native Rust program.
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        (cmd, None)
    } else {
        let mut cmd = s
            .node_command()
            .ok_or_else(|| e.error("PLUGIN_START", "could not start Node"))?;
        cmd.env("PATH", path);
        (cmd, None)
    };
    if let Some(id) = e.bundled {
        if s.docker {
            let image = if let Some(image) = &s.native_image {
                image
            } else {
                #[cfg(not(target_os = "linux"))]
                return Err(e.error(
                    "PLUGIN_CONFIG",
                    "requires MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE on this platform",
                ));
                #[cfg(target_os = "linux")]
                {
                    let source = current_exe()?.canonicalize().map_err(|_| {
                        e.error("PLUGIN_START", "could not locate the Mailbridge executable")
                    })?;
                    cmd.arg("--mount")
                        .arg(bind_mount(&source, "/app/mailbridge", e)?);
                    &s.image
                }
            };
            cmd.args(["--workdir=/tmp", "--entrypoint=/app/mailbridge"])
                .arg(image);
        }
        cmd.args(["provider-plugin", id]);
    } else {
        node_arguments(&mut cmd, s, e)?;
    }
    cmd.envs(vars)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    Ok((cmd, container))
}

async fn remove_container(s: &Settings, name: &str) -> bool {
    let Some(docker) = executable(
        "docker",
        s.env.get("PATH").map(String::as_str).unwrap_or_default(),
    ) else {
        return false;
    };
    for attempt in 0..3 {
        let mut cmd = Command::new(&docker);
        cmd.args(["rm", "--force", name])
            .kill_on_drop(true)
            .env_clear()
            .envs(&s.env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if matches!(time::timeout(Duration::from_secs(5), cmd.status()).await, Ok(Ok(exit)) if exit.success())
        {
            return true;
        }
        if attempt < 2 {
            time::sleep(Duration::from_millis(100)).await;
        }
    }
    false
}

async fn kill_group(pid: u32, leader_reaped: bool) -> bool {
    #[cfg(unix)]
    {
        use nix::{
            errno::Errno,
            sys::signal::{Signal, killpg},
            unistd::Pid,
        };
        let _ = leader_reaped;
        matches!(
            killpg(Pid::from_raw(pid as i32), Signal::SIGKILL),
            Ok(()) | Err(Errno::ESRCH)
        )
    }
    #[cfg(windows)]
    {
        if leader_reaped {
            return true;
        }
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        Command::new(std::path::PathBuf::from(root).join("System32/taskkill.exe"))
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success())
    }
}

/// The caller spawns this future as a tracked job so cleanup runs even if a
/// waiting HTTP connection is dropped.
pub(crate) async fn run(
    s: &Settings,
    e: &Entry,
    op: &str,
    request_id: &str,
    payload: impl Serialize,
    mut stopped: watch::Receiver<bool>,
) -> Result<Reply, PluginError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Request<'a, P> {
        api_version: u8,
        operation: &'a str,
        request_id: &'a str,
        payload: P,
    }
    let mut frame = serde_json::to_vec(&Request {
        api_version: 1,
        operation: op,
        request_id,
        payload,
    })
    .map_err(|_| e.error("PLUGIN_INPUT", "could not serialize input"))?;
    frame.push(b'\n');
    if frame.len()
        > if op == "deliver" {
            4 * FRAME.div_ceil(3)
        } else {
            FRAME
        }
    {
        return Err(e.error("PLUGIN_PAYLOAD_LIMIT", "payload exceeds limit"));
    }
    let (mut cmd, container) = command(s, e)?;
    if *stopped.borrow() {
        return Err(e.error("PLUGIN_CLOSED", "execution was cancelled"));
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| e.error("PLUGIN_START", "could not start"))?;
    let pid = child
        .id()
        .ok_or_else(|| e.error("PLUGIN_START", "could not start"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| e.error("PLUGIN_INPUT", "could not open input"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| e.error("PLUGIN_OUTPUT", "could not open output"))?;
    let exchange = async {
        let write = async move {
            stdin
                .write_all(&frame)
                .await
                .map_err(|_| e.error("PLUGIN_INPUT", "input failed"))?;
            drop(stdin);
            Ok(())
        };
        let read = async move {
            let mut bytes = Vec::new();
            stdout
                .take((FRAME + 1) as u64)
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| e.error("PLUGIN_OUTPUT", "could not read output"))?;
            if bytes.len() > FRAME {
                return Err(e.error("PLUGIN_OUTPUT_LIMIT", "output exceeds limit"));
            }
            Ok(bytes)
        };
        let wait = async {
            child
                .wait()
                .await
                .map_err(|_| e.error("PLUGIN_EXIT", "could not wait for child"))
        };
        tokio::try_join!(write, read, wait)
    };
    let result = tokio::select! {
        biased;
        _ = stopped.wait_for(|closed| *closed) => Err(e.error("PLUGIN_CLOSED","execution was cancelled")),
        _ = time::sleep(s.timeout) => Err(e.error("PLUGIN_TIMEOUT","execution timed out")),
        value = exchange => value,
    };
    if result.is_err() || (s.strict && container.is_none()) {
        let clean = kill_group(pid, child.id().is_none()).await;
        if result.is_err() {
            // Reap the leader after closing the pipes and killing the entire group.
            let _ = child.kill().await;
            if let Some(name) = container.as_deref()
                && !remove_container(s, name).await
            {
                return Err(e.error("PLUGIN_CLEANUP", "could not confirm container cleanup"));
            }
        }
        if !clean {
            return Err(e.error("PLUGIN_CLEANUP", "could not confirm process cleanup"));
        }
    }
    let ((), bytes, status) = result?;
    if !status.success() {
        return Err(e.error("PLUGIN_EXIT", "exited unsuccessfully"));
    }
    let invalid = || e.error("PLUGIN_PROTOCOL", "returned an invalid protocol response");
    let output = String::from_utf8_lossy(&bytes);
    let mut lines = output.trim().split('\n').filter(|s| !s.is_empty());
    let line = lines.next().ok_or_else(invalid)?;
    if lines.next().is_some() {
        return Err(invalid());
    }
    let reply = Reply::parse(line, op, s.strict).map_err(|_| invalid())?;
    let response = &reply.value;
    if response["requestId"].as_str() != Some(request_id) || (s.strict && !validate(response, op)) {
        return Err(invalid());
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn bundled_process_runs_this_executable_with_only_the_selected_provider_contract() {
        let temp = tempfile::tempdir().unwrap();
        let env = HashMap::from([
            (
                "MAILBRIDGE_PLUGIN_RESEND_API_KEY".into(),
                "scoped-test".into(),
            ),
            (
                "MAILBRIDGE_PLUGIN_SENDGRID_API_KEY".into(),
                "other-test".into(),
            ),
            ("WEBHOOK_SECRET".into(), "host-test".into()),
        ]);
        let settings = Settings::from_env(temp.path(), env).unwrap();
        let entry = settings.bundled_entry("bundled:resend").unwrap();
        let (command, container) = command(&settings, &entry).unwrap();
        assert!(container.is_none());
        let child = command.as_std();
        assert_eq!(
            Path::new(child.get_program()),
            std::env::current_exe().unwrap()
        );
        assert!(child.get_args().eq(["provider-plugin", "resend"]));
        let mut env: HashMap<_, _> = child
            .get_envs()
            .map(|(k, v)| (k.to_str().unwrap(), v.and_then(|v| v.to_str()).unwrap()))
            .collect();
        #[cfg(windows)]
        env.remove("SystemRoot");
        assert_eq!(env.remove("MAILBRIDGE_PLUGIN_ID"), Some("bundled:resend"));
        assert_eq!(env.remove("MAILBRIDGE_PLUGIN_API_VERSION"), Some("1"));
        assert_eq!(env.remove("MAILBRIDGE_PLUGIN_CONFIG_JSON"), Some("{}"));
        assert_eq!(
            env.remove("MAILBRIDGE_PLUGIN_SECRETS_JSON"),
            Some(r#"{"API_KEY":"scoped-test"}"#)
        );
        assert!(env.is_empty());
    }

    #[test]
    fn strict_scan_only_requires_finite_numbers_in_validated_fields() {
        let line = r#"{"ok":true,"result":{"spam":"0","score":1,"extra":1e400}}"#;
        let reply = Reply::parse(line, "scan", true).unwrap();
        assert!(validate(&reply.value, "scan"));

        let line = r#"{"ok":true,"result":{"spam":"0","score":1e400}}"#;
        let reply = Reply::parse(line, "scan", true).unwrap();
        assert!(!validate(&reply.value, "scan"));
        assert!(Reply::parse(r#"{"ok":true,"extra":01e400}"#, "scan", true).is_err());
    }
}
