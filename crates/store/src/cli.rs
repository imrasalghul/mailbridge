use crate::{Error, Result, connect, private_dir, queue};
use rusqlite::params;
use serde_json::json;
use std::{
    collections::HashMap,
    env,
    io::{self, Write},
    path::{Path, PathBuf},
};

const USAGE: &str = "Usage: mailbridge queue [--system] list | retry ID|--all | delete ID --yes";

fn strict(env: &HashMap<String, String>) -> Result<bool> {
    let profile = env
        .get("MAILBRIDGE_BEHAVIOR_PROFILE")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(profile.as_str(), "" | "modern" | "legacy") {
        return Err(Error::Invalid(
            "Invalid MAILBRIDGE_BEHAVIOR_PROFILE; use legacy or modern".into(),
        ));
    }
    match env
        .get("MAILBRIDGE_STRICT_FILE_READS")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") => Ok(profile == "modern"),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        _ => Err(Error::Invalid(
            "Invalid boolean setting: MAILBRIDGE_STRICT_FILE_READS".into(),
        )),
    }
}

fn resolve_paths(
    system: bool,
    app_dir: &Path,
    cwd: &Path,
    mut settings: HashMap<String, String>,
) -> Result<(PathBuf, PathBuf)> {
    let file = if system {
        PathBuf::from("/etc/mailbridge/mailbridge.env")
    } else {
        cwd.join(".env")
    };
    let strict_before = strict(&settings)?;
    if let Some(text) = mailbridge_env::read_optional(&file, !strict_before)? {
        for (key, value) in mailbridge_env::parse_env(&text) {
            settings.entry(key).or_insert(value);
        }
        if !strict_before && strict(&settings)? {
            mailbridge_env::read_optional(&file, false)?;
        }
    }
    let data = settings
        .get("DATA_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if system {
                "/var/lib/mailbridge".into()
            } else {
                app_dir.join("data")
            }
        });
    let secrets = settings
        .get("SECRETS_DB_PATH")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if system {
                "/var/lib/mailbridge/secrets.db".into()
            } else {
                app_dir.join("secrets/secrets.db")
            }
        });
    Ok((data, secrets))
}

enum Command<'a> {
    List,
    Retry(Option<&'a str>),
    Delete(&'a str),
}

fn parse(args: &[String]) -> Result<(Command<'_>, bool)> {
    let mut words = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with("--"));
    let has = |flag: &str| args.iter().any(|s| s == flag);
    let command = match (words.next(), words.next(), words.next()) {
        (Some("list"), None, None) => Command::List,
        (Some("retry"), Some(id), None) if !has("--all") => Command::Retry(Some(id)),
        (Some("retry"), None, None) if has("--all") => Command::Retry(None),
        (Some("delete"), Some(id), None) if has("--yes") => Command::Delete(id),
        _ => return Err(Error::Invalid(USAGE.into())),
    };
    Ok((command, has("--system")))
}

/// List, unpark, or explicitly delete queue metadata without opening a master key,
/// reading ciphertext, or exposing per-message secrets.
pub fn run_queue_cli(args: &[String], app_dir: &Path) -> Result<()> {
    let (command, system) = parse(args)?;
    let settings = env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let (data, secrets) = resolve_paths(system, app_dir, &env::current_dir()?, settings)?;
    operate(command, &data, &secrets, &mut io::stdout().lock())
}

fn operate(command: Command<'_>, data: &Path, secrets: &Path, out: &mut impl Write) -> Result<()> {
    let dir = data.join("queue");
    private_dir(&dir)?;
    if let Some(parent) = secrets.parent() {
        private_dir(parent)?;
    }
    let mut db = connect(secrets)?;
    queue::init(&mut db)?;
    match command {
        Command::List => {
            let mut stmt=db.prepare("SELECT id,target,attempts,created_at,last_attempt_at,parked_at,park_reason,sender_domain FROM queue_items ORDER BY created_at")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let parked: Option<String> = r.get(5)?;
                let reason: Option<String> = r.get(6)?;
                let status = if parked.is_none() {
                    "queued"
                } else if reason.as_deref() == Some("max_attempts") {
                    "parked (retried automatically)"
                } else {
                    "parked (waiting for you)"
                };
                writeln!(
                    out,
                    "{}",
                    json!({"id":r.get::<_,String>(0)?,"status":status,"target":r.get::<_,String>(1)?,
                    "attempts":r.get::<_,i64>(2)?,"createdAt":r.get::<_,String>(3)?,"lastAttemptAt":r.get::<_,Option<String>>(4)?,
                    "parkedAt":parked,"parkReason":reason,"senderDomain":r.get::<_,Option<String>>(7)?})
                )?;
            }
        }
        Command::Retry(target) => {
            let ids: Vec<String> = if let Some(id) = target {
                vec![id.to_owned()]
            } else {
                db.prepare(
                    "SELECT id FROM queue_items WHERE parked_at IS NOT NULL ORDER BY created_at",
                )?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
            };
            for id in ids {
                if db.execute("UPDATE queue_items SET parked_at=NULL,park_reason=NULL,attempts=0 WHERE id=? AND parked_at IS NOT NULL",params![id])?==0{
                    return Err(Error::Invalid(format!("No parked queue item {id}")));
                }
                writeln!(
                    out,
                    "{}",
                    json!({"id":id,"status":"queued","note":"retried on the next queue run (every 5 minutes)"})
                )?;
            }
        }
        Command::Delete(id) => {
            if !queue::delete(&mut db, &dir, id)? {
                return Err(Error::Invalid(format!("No queue item {id}")));
            }
            writeln!(out, "{}", json!({"id":id,"status":"deleted"}))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_defaults_match_the_runtime_when_launched_from_another_directory() {
        let caller = tempfile::tempdir().unwrap();
        let app = caller.path().join("installed");
        let paths = resolve_paths(false, &app, caller.path(), HashMap::new()).unwrap();
        assert_eq!(paths, (app.join("data"), app.join("secrets/secrets.db")));

        std::fs::write(caller.path().join(".env"), "DATA_DIR=operator-data\n").unwrap();
        let paths = resolve_paths(false, &app, caller.path(), HashMap::new()).unwrap();
        assert_eq!(
            paths,
            ("operator-data".into(), app.join("secrets/secrets.db"))
        );
    }
}
