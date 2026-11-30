//! Explicit operator-initiated Wrangler resource creation, secret upload and deployment.

use crate::config::{Env, Worker};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

pub struct Deployment<'a> {
    pub cwd: &'a Path,
    pub npx: &'a str,
    pub package: String,
    pub worker: &'a Worker,
    pub env: &'a Env,
    pub public_key: &'a str,
    pub public_path: &'a Path,
}
pub fn package(app: &Path) -> Result<String> {
    let meta: Value = serde_json::from_slice(&fs::read(app.join("package.json"))?)?;
    let version = meta["devDependencies"]["wrangler"]
        .as_str()
        .context("Missing pinned Wrangler version")?;
    Ok(format!("wrangler@{version}"))
}
const BUNDLED_NPX: &str = "/opt/mailbridge/node/bin/npx";
const BUNDLED_NODE: &str = "/opt/mailbridge/node/bin/node";
const BUNDLED_CLI: &str = "/opt/mailbridge/node/lib/node_modules/npm/bin/npx-cli.js";

#[cfg(windows)]
fn windows_npx() -> Result<Command> {
    let path = std::env::var_os("PATH").context("Node.js is not on PATH")?;
    let directories: Vec<_> = std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .collect();
    let node = directories
        .iter()
        .map(|dir| dir.join("node.exe"))
        .find(|p| p.is_file())
        .context("Could not locate the Node.js executable for Wrangler")?;
    // The Windows npm launcher is a batch file. Execute its JavaScript CLI
    // directly so user-supplied names are passed as arguments without cmd.exe.
    let script = directories
        .iter()
        .map(|dir| dir.join("node_modules/npm/bin/npx-cli.js"))
        .find(|p| p.is_file())
        .context("Could not locate npm's npx-cli.js for Wrangler")?;
    let mut command = Command::new(node);
    command.arg(script);
    Ok(command)
}

fn npx_command(program: &str) -> Result<Command> {
    if program == BUNDLED_NPX {
        let mut command = Command::new(BUNDLED_NODE);
        command.arg(BUNDLED_CLI);
        // npm can launch a package's own Node-based executable during npx.
        let mut paths = vec![std::path::PathBuf::from("/opt/mailbridge/node/bin")];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        command.env("PATH", std::env::join_paths(paths)?);
        return Ok(command);
    }
    #[cfg(windows)]
    if program == "npx.cmd" {
        return windows_npx();
    }
    Ok(Command::new(program))
}

impl Deployment<'_> {
    fn resources(&self) -> Vec<Vec<&str>> {
        let mut r = vec![
            vec!["r2", "bucket", "create", &self.worker.bucket],
            vec!["queues", "create", &self.worker.queue],
        ];
        if let Some(dlq) = &self.worker.dead_letter {
            r.push(vec!["queues", "create", dlq]);
        }
        r
    }
    fn execute(
        &self,
        args: &[&str],
        secret: Option<&str>,
        resource: bool,
        output: &mut dyn Write,
    ) -> Result<()> {
        let mut child = npx_command(self.npx)?
            .args(["--yes", &self.package, "--config"])
            .arg(self.cwd.join("wrangler.toml"))
            .args(args)
            .current_dir(self.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take();
        let write = if let (Some(secret), Some(mut stream)) = (secret, input) {
            writeln!(stream, "{secret}")
        } else {
            Ok(())
        };
        let res = child.wait_with_output()?;
        write?;
        // Secret values stay on stdin. Never echo a failed uploader's input.
        let mut diagnostic = String::from_utf8_lossy(&res.stdout).into_owned();
        diagnostic.push_str(&String::from_utf8_lossy(&res.stderr));
        if let Some(secret) = secret {
            diagnostic = diagnostic.replace(secret, "[redacted]");
        }
        write!(output, "{diagnostic}")?;
        if res.status.success() {
            return Ok(());
        }
        let diagnostic = diagnostic.to_lowercase();
        if resource
            && ["already exists", "already taken", "already configured"]
                .iter()
                .any(|s| diagnostic.contains(s))
        {
            return Ok(());
        }
        bail!("Wrangler {} failed ({})", args.join(" "), res.status)
    }
    pub fn deploy(&self, out: &mut dyn Write) -> Result<()> {
        for resource in self.resources() {
            self.execute(&resource, None, true, out)?;
        }
        for (key, value) in [
            ("WEBHOOK_SECRET", self.env["WEBHOOK_SECRET"].as_str()),
            (
                "CLOUDFLARE_SEND_WEBHOOK_SECRET",
                &self.env["CLOUDFLARE_SEND_WEBHOOK_SECRET"],
            ),
            ("MAILBRIDGE_PUBLIC_KEY_PEM", self.public_key),
        ] {
            self.execute(&["secret", "put", key], Some(value), false, out)?;
        }
        self.execute(&["deploy"], None, false, out)
    }
    pub fn manual(&self, out: &mut dyn Write) -> Result<()> {
        let program = if self.npx == BUNDLED_NPX {
            "PATH=/opt/mailbridge/node/bin:$PATH /opt/mailbridge/node/bin/npx"
        } else {
            self.npx
        };
        let cli = format!("{program} --yes {}", self.package);
        for line in self.resources() {
            writeln!(
                out,
                "  {cli} {}",
                line.iter()
                    .map(|s| shell_arg(s))
                    .collect::<Vec<_>>()
                    .join(" ")
            )?;
        }
        writeln!(out, "  {cli} secret put WEBHOOK_SECRET")?;
        writeln!(out, "  {cli} secret put CLOUDFLARE_SEND_WEBHOOK_SECRET")?;
        let public_path = shell_arg(&self.public_path.to_string_lossy());
        if cfg!(windows) {
            writeln!(
                out,
                "  Get-Content -Raw -LiteralPath {public_path} | {cli} secret put MAILBRIDGE_PUBLIC_KEY_PEM"
            )?;
        } else {
            writeln!(
                out,
                "  {cli} secret put MAILBRIDGE_PUBLIC_KEY_PEM < {public_path}"
            )?;
        }
        writeln!(out, "  {cli} deploy")?;
        Ok(())
    }
}
fn shell_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.:-".contains(&b))
    {
        return arg.into();
    }
    let escaped = if cfg!(windows) {
        arg.replace('\'', "''")
    } else {
        arg.replace('\'', "'\"'\"'")
    };
    format!("'{escaped}'")
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn starts_npx_without_using_the_batch_shell() {
        let mut cmd = super::windows_npx().unwrap();
        assert!(std::path::Path::new(cmd.get_program()).ends_with("node.exe"));
        let output = cmd.arg("--version").output().unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .trim()
                .starts_with(|c: char| c.is_ascii_digit())
        );
    }
}
