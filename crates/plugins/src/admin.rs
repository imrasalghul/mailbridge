use super::{Entry, Plugins};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    env,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

const USAGE: &str = "Usage: mailbridge plugins [--system] list|bundled|enable ID|disable ID|test ID|install PACKAGE@VERSION|upgrade PACKAGE@VERSION|rollback ID|remove ID";

fn strict_reads(env: &HashMap<String, String>) -> Result<bool> {
    let modern = match env
        .get("MAILBRIDGE_BEHAVIOR_PROFILE")
        .map(String::as_str)
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "modern" => true,
        "legacy" | "" => false,
        _ => bail!("Invalid MAILBRIDGE_BEHAVIOR_PROFILE"),
    };
    match env
        .get("MAILBRIDGE_STRICT_FILE_READS")
        .map(String::as_str)
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "" => Ok(modern),
        "1" | "yes" | "true" | "on" => Ok(true),
        "0" | "no" | "false" | "off" => Ok(false),
        _ => bail!("Invalid MAILBRIDGE_STRICT_FILE_READS"),
    }
}
/// Run a v1 management command. Registry mutations stay under the existing npm
/// writer lock so a Node operator and a Rust operator can administer the same tree.
pub async fn run_admin(args: &[String]) -> Result<()> {
    let system = args.iter().any(|v| v == "--system");
    let tokens = args
        .iter()
        .map(String::as_str)
        .filter(|s| *s != "--system")
        .collect::<Vec<_>>();
    let (cmd, target) = match tokens.as_slice() {
        [] | ["list"] => ("list", None),
        ["bundled"] => {
            let providers: Vec<_> = mailbridge_providers::IDS.iter().map(|id| {
                json!({"id":format!("bundled:{id}"),"type":"provider","version":mailbridge_providers::VERSION})
            }).collect();
            println!("{}", Value::Array(providers));
            return Ok(());
        }
        [
            c @ ("install" | "enable" | "disable" | "test" | "upgrade" | "rollback" | "remove"),
            v,
        ] => (*c, Some(*v)),
        _ => bail!("{USAGE}"),
    };
    let cwd = env::current_dir()?;
    let etc = if system {
        PathBuf::from("/etc/mailbridge")
    } else {
        cwd.clone()
    };
    let file = etc.join(if system { "mailbridge.env" } else { ".env" });
    let mut settings: HashMap<_, _> = env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    if let Some(contents) = mailbridge_env::read_optional(&file, !strict_reads(&settings)?)? {
        for (k, v) in mailbridge_env::parse_env(&contents) {
            settings.entry(k).or_insert(v);
        }
        if strict_reads(&settings)? {
            mailbridge_env::read_optional(&file, false)?;
        }
    }
    let resolve = |s: &str| {
        let p = Path::new(s);
        if !system && let Ok(tail) = p.strip_prefix("/app/data") {
            return cwd.join("data").join(tail);
        }
        cwd.join(p)
    };
    let data = settings
        .get("DATA_DIR")
        .filter(|v| !v.is_empty())
        .map(|s| resolve(s))
        .unwrap_or_else(|| {
            if system {
                "/var/lib/mailbridge".into()
            } else {
                cwd.join("data")
            }
        });
    for (name, fallback) in [
        ("MAILBRIDGE_PLUGIN_DIR", data.join("plugins")),
        (
            "MAILBRIDGE_PLUGIN_LOCKFILE",
            if system {
                etc.join("plugins.lock.json")
            } else {
                data.join("plugins.lock.json")
            },
        ),
        (
            "MAILBRIDGE_PLUGIN_CONFIG_FILE",
            if system {
                etc.join("plugins.config.json")
            } else {
                data.join("plugins.config.json")
            },
        ),
    ] {
        let path = settings
            .get(name)
            .filter(|v| !v.is_empty())
            .map(|v| resolve(v))
            .unwrap_or(fallback);
        settings.insert(
            name.into(),
            path.to_str().context("Invalid plugin path")?.into(),
        );
    }
    let host = Plugins::with_env(&data, settings)?;
    #[cfg(unix)]
    if cmd == "test"
        && !host.settings.docker
        && (nix::unistd::getuid().is_root() || nix::unistd::geteuid().is_root())
    {
        bail!(
            "Cannot run a process-mode plugin health check as root. Run it as the Mailbridge service account."
        )
    }
    let s = &host.settings;
    let entry = if cmd == "test"
        && let Some(id) = target.filter(|v| v.starts_with("bundled:"))
    {
        let entry = s.bundled_entry(id).context("Unknown bundled provider")?;
        entry.execution_settings()?;
        entry
    } else {
        let request = json!({"command":cmd,"target":target,"strict":s.strict,"pluginDirectory":s.directory,"lockfilePath":s.registry,"configFile":s.config});
        let mut reply: Value = s.read_helper(&request).await?;
        if let Some(error) = reply["error"].as_str() {
            bail!("{error}")
        }
        let result = reply.get_mut("result").context("Missing plugin result")?;
        if cmd != "test" {
            println!("{result}");
            return Ok(());
        }
        serde_json::from_value::<Entry>(result.take())?
    };
    let response = host
        .executor
        .invoke(
            Arc::new(entry),
            "health",
            Uuid::new_v4().to_string(),
            json!({}),
        )
        .await;
    host.shutdown().await;
    if !response.is_ok_and(|r| r.value["ok"] == true) {
        bail!("Plugin health check failed")
    }
    println!(
        "{}",
        json!({"id":target,"message":"Plugin health check passed"})
    );
    Ok(())
}
