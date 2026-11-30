//! Bridge only npm package operations to the v1 registry administrator.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub struct Registry {
    app: PathBuf,
    options: Value,
}
impl Registry {
    pub fn new(app: &Path, dir: &Path, lock: &Path, strict: bool) -> Self {
        Self {
            app: app.to_owned(),
            options: json!({"pluginDirectory":dir,"lockfilePath":lock,"strict":strict}),
        }
    }
    fn call(
        &self,
        mut payload: Value,
        mut save: Option<&mut dyn FnMut() -> Result<()>>,
    ) -> Result<Value> {
        payload["registry"] = self.options.clone();
        let bundled = Path::new("/opt/mailbridge/node/bin/node");
        let bin = if self.app.starts_with("/opt/mailbridge") && bundled.is_file() {
            bundled
        } else {
            Path::new("node")
        };
        let mut child = Command::new(bin)
            .arg(self.app.join("lib/plugin-setup.js"))
            .env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("Could not start the npm registry compatibility helper")?;
        let result = (|| {
            let mut stdin = child.stdin.take().context("Registry input unavailable")?;
            let mut stdout =
                BufReader::new(child.stdout.take().context("Registry output unavailable")?);
            serde_json::to_writer(&mut stdin, &payload)?;
            stdin.write_all(b"\n")?;
            let mut receive = || -> Result<Value> {
                let mut line = String::new();
                if stdout.read_line(&mut line)? == 0 {
                    bail!("Registry helper closed unexpectedly");
                }
                let value: Value = serde_json::from_str(&line)?;
                if let Some(error) = value.get("error").and_then(Value::as_str) {
                    bail!("{error}");
                }
                Ok(value)
            };
            let value = receive()?;
            if let Some(save) = save.as_mut() {
                if value["locked"] != true {
                    bail!("Registry lock not acquired");
                }
                save()?;
                stdin.write_all(b"saved\n")?;
                if receive()?["committed"] != true {
                    bail!("Registry activation failed");
                }
            }
            Ok(value)
        })();
        let status = child.wait()?;
        let value = result?;
        if !status.success() {
            bail!("Registry operation failed");
        }
        Ok(value)
    }
    pub fn providers(&self, dir: &Path, lock: &Path) -> Result<Vec<String>> {
        let empty = match fs::read_dir(dir) {
            Ok(mut entries) => entries.next().is_none(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => return Err(e.into()),
        };
        if empty
            && lock
                .symlink_metadata()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_value(
            self.call(json!({"op":"providers"}), None)?,
        )?)
    }
    pub fn candidate(&self, spec: &str) -> Result<Value> {
        self.call(json!({"op":"candidate","spec":spec}), None)
    }
    pub fn validate(
        &self,
        manifest: Option<&Value>,
        id: Option<&str>,
        config: &Value,
        env: &crate::config::Env,
    ) -> Result<()> {
        self.call(
            json!({"op":"validate","id":id,"manifest":manifest,"config":config,"env":env}),
            None,
        )?;
        Ok(())
    }
    pub fn commit(
        &self,
        selections: &[Value],
        required: Option<&str>,
        config: &Value,
        env: &crate::config::Env,
        mut save: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        self.call(json!({"op":"commit","selections":selections,"requiredProvider":required,"config":config,"env":env}),Some(&mut save))?;
        Ok(())
    }
}
