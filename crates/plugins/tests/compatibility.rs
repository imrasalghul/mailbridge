use mailbridge_plugins::{Plugins, Scope, Transform};
use serde_json::{Value, json};
use std::{collections::HashMap, fs, path::Path, process::Command, time::Duration};
mod support;
use support::fixture;
use tokio::time::timeout;

fn cli(data: &Path, command: &str, args: &[&str]) {
    let asset = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/install.cjs");
    let output = Command::new("node")
        .arg(asset)
        .arg(data)
        .arg(command)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "CLI {command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn host(data: &Path, extra: &[(&str, &str)]) -> Plugins {
    let mut env = HashMap::from([
        ("PATH".into(), std::env::var("PATH").unwrap()),
        ("MAILBRIDGE_BEHAVIOR_PROFILE".into(), "modern".into()),
        (
            "MAILBRIDGE_PLUGIN_LATE_TOKEN".into(),
            "scoped-fixture".into(),
        ),
        ("WEBHOOK_SECRET".into(), "private-host-credential".into()),
    ]);
    env.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    Plugins::with_env(data, env).unwrap()
}
fn install(data: &Path, id: &str, kind: &str, cap: &str, priority: &str, policy: &str) {
    cli(
        data,
        "install",
        &[&format!("{id}@1.0.0"), kind, cap, priority, policy],
    );
    cli(data, "enable", &[id]);
}

#[tokio::test]
async fn ordered_v1_scanners_use_scoped_settings_and_hold_the_selected_release() {
    let temp = fixture();
    let data = temp.path();
    install(
        data,
        "late",
        "scanner",
        "classification",
        "40",
        "fail-closed",
    );
    install(
        data,
        "early",
        "scanner",
        "classification",
        "10",
        "fail-open",
    );
    let host = host(data, &[]);
    let snapshot = host.snapshot(Scope::Inbound).await.unwrap();
    cli(
        data,
        "upgrade",
        &[
            "late@2.0.0",
            "scanner",
            "classification",
            "40",
            "fail-closed",
        ],
    );
    let rows = snapshot
        .scan("classification", "mail", json!({}))
        .await
        .unwrap();
    assert_eq!(rows[0]["pluginId"], "early");
    assert_eq!(rows[1]["pluginId"], "late");
    assert_eq!(rows[1]["version"], "1.0.0");
    assert_eq!(rows[1]["pluginVersion"], "1.0.0");
    assert_eq!(rows[1]["config"]["COUNT"], 2);
    assert_eq!(rows[1]["token"], "scoped-fixture");
    assert_eq!(rows[1]["unexpected"], Value::Null);
    assert_eq!(rows[1]["inner"], "mail");
    assert_eq!(rows[1]["outer"], "mail:late");
    let rows = host
        .snapshot(Scope::Inbound)
        .await
        .unwrap()
        .scan("classification", "mail", json!({"mode":"bad"}))
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["pluginVersion"], "2.0.0");
    assert_eq!(
        host.execution_status()["plugins"]["early"]["lastErrorCode"],
        "PLUGIN_PROTOCOL"
    );
    cli(data, "rollback", &["late"]);
    cli(data, "disable", &["early"]);
    cli(data, "test", &["early"]); // disabled installed releases remain testable.
    let results = host
        .snapshot(Scope::Inbound)
        .await
        .unwrap()
        .scan("classification", "next", json!({}))
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["pluginVersion"], "1.0.0");
    cli(data, "remove", &["late"]);
    let ready = host.readiness(None).await;
    assert!(ready.ready);
    assert_eq!(ready.plugins.len(), 1);
    assert_eq!(ready.plugins[0]["state"], "disabled");
}

#[tokio::test]
async fn ordered_middleware_preserves_binary_bytes_and_honors_rejections() {
    let temp = fixture();
    let data = temp.path();
    install(data, "middle", "middleware", "", "1", "fail-closed");
    install(data, "last", "middleware", "", "2", "fail-closed");
    let host = host(data, &[]);
    let snapshot = host.snapshot(Scope::Inbound).await.unwrap();
    let raw = b"Subject: x\r\n\r\n\xff\x80";
    let result = snapshot
        .transform("m", "from", "to", raw, Some("192.0.2.1"))
        .await
        .unwrap();
    assert_eq!(
        result,
        Transform::Continue {
            from: "from-first".into(),
            to: "from-first".into(),
            raw: raw.to_vec()
        }
    );
    let result = snapshot
        .transform("m", "from", "change", raw, None)
        .await
        .unwrap();
    assert_eq!(
        result,
        Transform::Continue {
            from: "from-first".into(),
            to: "from-first".into(),
            raw: format!("{}-changed", String::from_utf8_lossy(raw)).into_bytes()
        }
    );
    assert_eq!(
        snapshot
            .transform("m", "reject", "to", raw, None)
            .await
            .unwrap(),
        Transform::Reject {
            reason: "policy".into(),
            plugin_id: "middle".into(),
            plugin_version: "1.0.0".into()
        }
    );
}

#[tokio::test]
async fn clipped_js_strings_survive_v1_middleware_until_the_utf8_delivery_boundary() {
    let root = fixture();
    install(root.path(), "middle", "middleware", "", "1", "fail-closed");
    install(root.path(), "last", "middleware", "", "2", "fail-closed");
    let host = host(root.path(), &[]);
    let snapshot = host.snapshot(Scope::Inbound).await.unwrap();
    for (to, expected_to, expected_raw) in [
        ("clip-preview", "clip-preview", b"\xff".as_slice()),
        ("chain-code-unit", "d83d", "�".as_bytes()),
    ] {
        let transformed = snapshot
            .transform("request", "from", to, b"\xff", None)
            .await
            .unwrap();
        assert_eq!(
            transformed,
            Transform::Continue {
                from: "from".into(),
                to: expected_to.into(),
                raw: expected_raw.to_vec()
            }
        );
    }
}

#[tokio::test]
async fn provider_uses_envelope_and_binary_bytes_and_returns_classified_failures() {
    let temp = fixture();
    let data = temp.path();
    cli(data, "install", &["relay@1.0.0", "provider"]);
    let host = host(data, &[]);
    let readiness = host.readiness(Some("relay")).await;
    assert!(!readiness.ready && readiness.inbound_ready);
    cli(data, "enable", &["relay"]);
    let snapshot = host.snapshot(Scope::Provider("relay")).await.unwrap();
    let r = snapshot
        .deliver(
            "relay",
            "delivery",
            json!({"rawInput":"/wA=","from":"","to":["hidden@example.org"]}),
        )
        .await
        .unwrap();
    assert_eq!(r["bytes"], "ff00");
    assert_eq!(r["recipients"][0], "hidden@example.org");
    let err = snapshot
        .deliver("relay", "delivery", json!({"mode":"failure"}))
        .await
        .unwrap_err();
    assert!(err.permanent);
    assert_eq!(err.status_code, Some(403));
    assert!(!err.to_string().contains("synthetic-private"));
    assert_eq!(err.plugin_version.as_deref(), Some("1.0.0"));
    for (mode, flag) in [("status-only", None), ("explicit-temporary", Some(false))] {
        let err = snapshot
            .deliver("relay", "delivery", json!({"mode": mode}))
            .await
            .unwrap_err();
        assert_eq!(err.status_code, Some(403));
        assert_eq!(err.reported_permanent, flag);
    }
    let reg: Value =
        serde_json::from_slice(&fs::read(data.join("plugins.lock.json")).unwrap()).unwrap();
    let body = data
        .join("plugins")
        .join(reg["plugins"]["relay"]["directory"].as_str().unwrap())
        .join("index.js");
    let mut mode = body.metadata().unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        mode.set_mode(0o600);
    }
    #[cfg(not(unix))]
    mode.set_readonly(false);
    fs::set_permissions(&body, mode).unwrap();
    fs::write(&body, b"// corrupt inventory").unwrap();
    let readiness = host.readiness(Some("relay")).await;
    assert!(!readiness.ready && readiness.inbound_ready);
    assert_eq!(readiness.plugins[0]["state"], "unavailable");
    assert!(
        host.snapshot(Scope::Inbound)
            .await
            .unwrap()
            .scan("classification", "m", json!({}))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn admission_timeout_status_and_shutdown_are_shared_across_snapshots() {
    let temp = fixture();
    let data = temp.path();
    install(data, "relay", "provider", "", "100", "fail-closed");
    let host = host(
        data,
        &[
            ("MAILBRIDGE_PLUGIN_MAX_CONCURRENT", "1"),
            ("MAILBRIDGE_PLUGIN_MAX_PENDING", "1"),
            ("MAILBRIDGE_PLUGIN_WAIT_TIMEOUT_MS", "150"),
            ("MAILBRIDGE_PLUGIN_TIMEOUT_MS", "700"),
        ],
    );
    let snapshot = host.snapshot(Scope::Provider("relay")).await.unwrap();
    let slow = |snapshot: mailbridge_plugins::Snapshot| {
        tokio::spawn(async move {
            snapshot
                .deliver("relay", "slow", json!({"mode":"slow"}))
                .await
        })
    };
    let active = slow(snapshot.clone());
    let wait_for = |key: &'static str| {
        let host = host.clone();
        async move {
            timeout(Duration::from_secs(5), async {
                while host.execution_status()[key] != 1 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
        }
    };
    wait_for("active").await;
    let pending = slow(snapshot.clone());
    wait_for("pending").await;
    assert_eq!(
        slow(snapshot.clone()).await.unwrap().unwrap_err().code,
        "PLUGIN_QUEUE_FULL"
    );
    assert_eq!(
        pending.await.unwrap().unwrap_err().code,
        "PLUGIN_QUEUE_TIMEOUT"
    );
    assert_eq!(active.await.unwrap().unwrap_err().code, "PLUGIN_TIMEOUT");
    let active = slow(snapshot.clone());
    wait_for("active").await;
    let pending = slow(snapshot);
    wait_for("pending").await;
    host.shutdown().await;
    assert_eq!(pending.await.unwrap().unwrap_err().code, "PLUGIN_CLOSED");
    assert_eq!(active.await.unwrap().unwrap_err().code, "PLUGIN_CLOSED");
    let status = host.execution_status();
    assert_eq!(status["active"], 0);
    assert_eq!(status["pending"], 0);
    assert_eq!(status["plugins"]["relay"]["failed"], 5);
}

#[cfg(unix)]
#[tokio::test]
async fn docker_cli_receives_only_named_settings_and_removes_timed_out_containers() {
    use std::os::unix::fs::PermissionsExt;
    let temp = fixture();
    let data = temp.path();
    install(data, "relay", "provider", "", "100", "fail-closed");
    let bin = data.join("bin");
    fs::create_dir(&bin).unwrap();
    let script = bin.join("docker");
    fs::write(
        &script,
        r#"#!/bin/sh
for arg do printf '%s\n' "$arg" >> "$TEST_ARGV"; done
if [ "$1" = "rm" ]; then exit 0; fi
exec sleep 10
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let log = data.join("cli.args");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let host = host(
        data,
        &[
            ("MAILBRIDGE_PLUGIN_SANDBOX", "docker"),
            ("MAILBRIDGE_PLUGIN_TIMEOUT_MS", "250"),
            ("PATH", &path),
            ("TEST_ARGV", log.to_str().unwrap()),
        ],
    );
    let err = host
        .snapshot(Scope::Provider("relay"))
        .await
        .unwrap()
        .deliver("relay", "m", json!({}))
        .await
        .unwrap_err();
    assert_eq!(err.code, "PLUGIN_TIMEOUT");
    let argv = fs::read_to_string(log).unwrap();
    let args: Vec<&str> = argv.lines().collect();
    let name = args.iter().find_map(|s| s.strip_prefix("--name=")).unwrap();
    assert_eq!(&args[args.len() - 3..], &["rm", "--force", name]);
    assert!(
        args.contains(&"--cap-drop=ALL")
            && args.contains(&"--read-only")
            && args.contains(&"--user=65534:65534")
            && args.contains(&"--pull=never")
            && args.contains(&"--network=none")
    );
    let mount = args
        .iter()
        .find(|s| s.starts_with("type=bind,src="))
        .unwrap();
    assert!(mount.contains("/.versions/relay/") && mount.ends_with(",dst=/plugin,readonly"));
    assert!(args.contains(&"MAILBRIDGE_PLUGIN_SECRETS_JSON"));
    assert!(!argv.contains("private-host-credential"));
    assert!(!argv.contains("WEBHOOK_SECRET"));
}

#[tokio::test]
async fn a_process_plugin_can_open_a_loopback_socket_with_scoped_environment() {
    let temp = fixture();
    let data = temp.path();
    install(data, "relay", "provider", "", "100", "fail-closed");
    let host = host(
        data,
        &[
            ("NODE_OPTIONS", "--unknown-fixture-option"),
            ("nOdE_oPtIoNs", "--unknown-fixture-option"),
        ],
    );
    let result = host
        .snapshot(Scope::Provider("relay"))
        .await
        .unwrap()
        .deliver("relay", "socket", json!({"mode":"local-socket"}))
        .await
        .unwrap();
    assert_eq!(result["listening"], true);
    assert_eq!(result["usableTempDir"], true);
    assert_eq!(result["hostSecret"], false);
}

#[tokio::test]
async fn missing_registry_runtime_reports_the_stage_without_registry_data() {
    let temp = fixture();
    fs::write(
        temp.path().join("plugins.lock.json"),
        "private fixture text",
    )
    .unwrap();
    let host = host(temp.path(), &[("PATH", "")]);
    let error = host.snapshot(Scope::All).await.err().unwrap();
    assert_eq!(error.code, "PLUGIN_INSPECTION");
    assert_eq!(
        error.to_string(),
        "plugin integrity inspection unavailable: Node runtime not found"
    );
}

#[tokio::test]
async fn fresh_modern_registry_is_usable_without_a_node_installation() {
    let temp = fixture();
    let data = temp.path();
    fs::create_dir(data.join("plugins")).unwrap();
    fs::write(
        data.join("plugins.lock.json"),
        "{\"apiVersion\":1,\"plugins\":{}}",
    )
    .unwrap();
    let host = host(data, &[("PATH", "")]);
    assert!(host.readiness(None).await.ready);
    assert!(
        host.snapshot(Scope::Inbound)
            .await
            .unwrap()
            .scan("classification", "m", json!({}))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn bundled_providers_are_inspected_only_when_selected_even_without_node() {
    let temp = fixture();
    let data = temp.path();
    let host = host(data, &[("PATH", "")]);
    let idle = host.readiness(None).await;
    assert!(idle.ready && idle.inbound_ready && idle.plugins.is_empty());
    let selected = host.readiness(Some("bundled:resend")).await;
    assert!(!selected.ready && selected.inbound_ready);
    assert_eq!(selected.plugins.len(), 1);
    assert_eq!(selected.plugins[0]["id"], "bundled:resend");
    assert_eq!(selected.plugins[0]["state"], "unavailable");

    let scoped = host
        .snapshot(Scope::Provider("bundled:resend"))
        .await
        .unwrap();
    let err = scoped
        .deliver("bundled:resend", "m", json!({}))
        .await
        .unwrap_err();
    assert_eq!(err.code, "PLUGIN_CONFIG");
    assert_eq!(err.plugin_id.as_deref(), Some("bundled:resend"));
    for id in ["resend", "bundled:aws"] {
        let err = scoped.deliver(id, "m", json!({})).await.unwrap_err();
        assert_eq!(err.code, "PLUGIN_UNAVAILABLE");
    }
    assert!(
        host.snapshot(Scope::Inbound)
            .await
            .unwrap()
            .deliver("bundled:resend", "m", json!({}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn bundled_selection_coexists_with_an_installed_provider_using_the_same_short_id() {
    let temp = fixture();
    install(temp.path(), "resend", "provider", "", "100", "fail-closed");
    let host = host(
        temp.path(),
        &[("MAILBRIDGE_PLUGIN_RESEND_API_KEY", "fixture-key")],
    );
    let selected = host.readiness(Some("bundled:resend")).await;
    assert!(selected.ready);
    assert_eq!(selected.plugins.len(), 2);
    assert_eq!(selected.plugins[0]["id"], "resend");
    assert_eq!(selected.plugins[1]["id"], "bundled:resend");
    let result = host
        .snapshot(Scope::Provider("resend"))
        .await
        .unwrap()
        .deliver("resend", "m", json!({"rawInput":"/wA=","to":[]}))
        .await
        .unwrap();
    assert_eq!(result["pluginId"], "resend");
    assert_eq!(result["bytes"], "ff00");
}

#[test]
fn native_docker_image_accepts_only_a_sha256_digest() {
    let temp = fixture();
    let env = HashMap::from([
        ("MAILBRIDGE_PLUGIN_SANDBOX".into(), "docker".into()),
        (
            "MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE".into(),
            "mailbridge:latest".into(),
        ),
    ]);
    let error = Plugins::with_env(temp.path(), env).err().unwrap();
    assert_eq!(error.code, "PLUGIN_CONFIG");
    assert!(
        error
            .to_string()
            .contains("MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE")
    );
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn native_docker_requires_a_linux_runner_image_on_other_platforms() {
    let temp = fixture();
    let host = host(
        temp.path(),
        &[
            ("MAILBRIDGE_PLUGIN_SANDBOX", "docker"),
            ("MAILBRIDGE_PLUGIN_RESEND_API_KEY", "fixture-key"),
            ("PATH", ""),
        ],
    );
    let readiness = host.readiness(Some("bundled:resend")).await;
    assert!(!readiness.ready && readiness.inbound_ready);
    let error = host
        .snapshot(Scope::Provider("bundled:resend"))
        .await
        .unwrap()
        .deliver("bundled:resend", "sandbox-probe", json!({}))
        .await
        .unwrap_err();
    assert_eq!(error.code, "PLUGIN_CONFIG");
    assert!(
        error
            .to_string()
            .contains("MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn bundled_docker_dispatch_keeps_isolation_and_executor_accounting_without_node() {
    use std::os::unix::fs::PermissionsExt;
    let temp = fixture();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let docker = bin.join("docker");
    fs::write(
        &docker,
        r#"#!/bin/sh
printf '%s\n' "$@" > "$TEST_ARGV"
IFS= read -r frame
printf '%s\n' '{"apiVersion":1,"requestId":"sandbox-probe","ok":true,"result":{}}'
"#,
    )
    .unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    let image = format!("mailbridge:test@sha256:{}", "a".repeat(64));
    let images =
        std::iter::once(Some(image.as_str())).chain(cfg!(target_os = "linux").then_some(None));
    for image in images {
        let log = temp.path().join("sandbox.args");
        let mut env = vec![
            ("MAILBRIDGE_PLUGIN_SANDBOX", "docker"),
            ("MAILBRIDGE_PLUGIN_RESEND_API_KEY", "fixture-key"),
            ("PATH", bin.to_str().unwrap()),
            ("TEST_ARGV", log.to_str().unwrap()),
        ];
        if let Some(image) = image {
            env.push(("MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE", image));
        }
        let host = host(temp.path(), &env);
        let result = host
            .snapshot(Scope::Provider("bundled:resend"))
            .await
            .unwrap()
            .deliver("bundled:resend", "sandbox-probe", json!({}))
            .await
            .unwrap();
        assert_eq!(result["pluginId"], "bundled:resend");
        assert_eq!(
            host.execution_status()["plugins"]["bundled:resend"]["succeeded"],
            1
        );
        let argv = fs::read_to_string(log).unwrap();
        let args: Vec<_> = argv.lines().collect();
        assert!(args.ends_with(&["provider-plugin", "resend"]));
        for flag in [
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
            "--pull=never",
            "--network=none",
            "--memory=256m",
            "--entrypoint=/app/mailbridge",
            "MAILBRIDGE_PLUGIN_SECRETS_JSON",
        ] {
            assert!(args.contains(&flag), "missing {flag}");
        }
        if let Some(image) = image {
            assert!(args.contains(&image));
            assert!(!args.contains(&"--mount"));
        } else {
            let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
            let mount = format!(
                "type=bind,src={},dst=/app/mailbridge,readonly",
                exe.display()
            );
            assert!(args.contains(&mount.as_str()));
        }
        assert!(!argv.contains("WEBHOOK_SECRET"));
        assert!(!argv.contains("fixture-key"));
        host.shutdown().await;
    }
}

/// Run on a Docker-enabled Linux runner with the configured digest already pulled.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn real_docker_container_enforces_the_v1_sandbox() {
    use std::os::unix::fs::PermissionsExt;
    if std::env::var("MAILBRIDGE_TEST_DOCKER").as_deref() != Ok("true") {
        return;
    }
    let temp = fixture();
    let data = temp.path();
    install(data, "late", "provider", "", "100", "fail-closed");
    let registry: Value =
        serde_json::from_slice(&fs::read(data.join("plugins.lock.json")).unwrap()).unwrap();
    let directory = data
        .join("plugins")
        .join(registry["plugins"]["late"]["directory"].as_str().unwrap());
    let writable = directory.join("writable-fixture");
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o666)).unwrap();
    let mut env: HashMap<String, String> = std::env::vars()
        .filter(|(k, _)| {
            k == "PATH" || k == "HOME" || k.starts_with("DOCKER_") || k.starts_with("XDG_")
        })
        .collect();
    env.extend([
        ("MAILBRIDGE_BEHAVIOR_PROFILE".into(), "modern".into()),
        ("MAILBRIDGE_PLUGIN_SANDBOX".into(), "docker".into()),
        (
            "MAILBRIDGE_PLUGIN_LATE_TOKEN".into(),
            "scoped-fixture".into(),
        ),
        ("WEBHOOK_SECRET".into(), "host-only".into()),
    ]);
    let host = Plugins::with_env(data, env).unwrap();
    let response = host
        .snapshot(Scope::Provider("late"))
        .await
        .unwrap()
        .deliver("late", "docker-probe", json!({"mode":"isolation"}))
        .await
        .unwrap();
    assert_eq!(response["uid"], 65534);
    assert_eq!(response["gid"], 65534);
    assert_eq!(response["rootWrite"], "EROFS");
    assert_eq!(response["releaseWrite"], "EROFS");
    assert_eq!(response["tmpWrite"], "ok");
    assert_eq!(response["leaked"], false);
    assert_eq!(response["scoped"], "scoped-fixture");
    let caps = response["caps"].as_str().unwrap();
    assert!(!caps.is_empty() && caps.bytes().all(|b| b == b'0'));
    assert_eq!(response["noNewPrivileges"], "1");
    assert_eq!(response["interfaces"], json!([]));
    assert_eq!(fs::read_to_string(writable).unwrap(), "original");
    host.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_registry_readers_share_the_next_fresh_inspection() {
    use std::os::unix::fs::PermissionsExt;
    let temp = fixture();
    let data = temp.path();
    fs::write(data.join("plugins.lock.json"), "fixture").unwrap();
    let node = data.join("node");
    fs::write(
        &node,
        r#"#!/bin/sh
cd "$INSPECTION_DIR" || exit 1
cat >/dev/null
echo started >> calls
if [ ! -f release ]; then
    touch waiting
    while [ ! -f release ]; do sleep .02; done
    echo '[{"id":"old","enabled":false}]'
else
    echo '[{"id":"new","enabled":false}]'
fi
"#,
    )
    .unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", data.display(), std::env::var("PATH").unwrap());
    let host = host(
        data,
        &[("PATH", &path), ("INSPECTION_DIR", data.to_str().unwrap())],
    );
    let first = tokio::spawn({
        let host = host.clone();
        async move { host.readiness(None).await }
    });
    timeout(Duration::from_secs(5), async {
        while !data.join("waiting").exists() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();

    let mut readers = Vec::new();
    for _ in 0..8 {
        let mut pending = Box::pin(host.readiness(None));
        tokio::select! {
            biased;
            _ = &mut pending => panic!("reader finished before the active inspection"),
            _ = std::future::ready(()) => {}
        }
        readers.push(pending);
    }
    fs::write(data.join("release"), "").unwrap();
    assert_eq!(first.await.unwrap().plugins[0]["id"], "old");
    for reader in readers {
        assert_eq!(reader.await.plugins[0]["id"], "new");
    }
    assert_eq!(
        fs::read_to_string(data.join("calls"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    host.readiness(None).await;
    assert_eq!(
        fs::read_to_string(data.join("calls"))
            .unwrap()
            .lines()
            .count(),
        3
    );
}

#[cfg(unix)]
#[tokio::test]
async fn shutdown_reaps_the_active_registry_reader() {
    use nix::{errno::Errno, sys::signal::kill, unistd::Pid};
    use std::os::unix::fs::PermissionsExt;
    let temp = fixture();
    let data = temp.path();
    fs::write(data.join("plugins.lock.json"), "invalid").unwrap();
    let node = data.join("node");
    let marker = data.join("pid");
    fs::write(
        &node,
        r#"#!/bin/sh
echo "$$" > "$READER_MARKER"
exec /bin/sleep 60
"#,
    )
    .unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
    let host = host(
        data,
        &[
            ("PATH", data.to_str().unwrap()),
            ("READER_MARKER", marker.to_str().unwrap()),
        ],
    );
    let reading = host.clone();
    let task = tokio::spawn(async move { reading.snapshot(Scope::All).await.is_err() });
    let pid = timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(s) = fs::read_to_string(&marker)
                && let Ok(pid) = s.trim().parse::<i32>()
            {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(3), host.shutdown())
        .await
        .unwrap();
    assert!(task.await.unwrap());
    assert_eq!(kill(Pid::from_raw(pid), None), Err(Errno::ESRCH));
}
