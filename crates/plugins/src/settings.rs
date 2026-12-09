//! Plugin host settings and the trusted read-only registry helper.

use crate::{Entry, InspectionScope, PluginError};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::watch,
};

type Environment = HashMap<String, String>;

pub(crate) struct Settings {
    pub node: Option<PathBuf>,
    pub env: Environment,
    pub strict: bool,
    pub max_concurrent: usize,
    pub max_pending: usize,
    pub wait_timeout: Duration,
    pub timeout: Duration,
    pub memory_mb: usize,
    pub docker: bool,
    pub image: String,
    pub native_image: Option<String>,
    pub network: String,
    helper: PathBuf,
    pub(crate) directory: PathBuf,
    pub(crate) registry: PathBuf,
    pub(crate) config: PathBuf,
    legacy_config: Value,
}

const DEFAULT_IMAGE: &str = "node:22.23.5-trixie-slim@sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6";

fn config_error(name: &str) -> PluginError {
    PluginError::new("PLUGIN_CONFIG", format!("invalid {name}"))
}

fn allowed_name(s: &str, chars: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || chars.contains(char::from(b)))
}

fn pinned_image(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(name, hash)| {
        allowed_name(name, "._:/-")
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

fn helper_environment_key(key: &str) -> bool {
    #[cfg(windows)]
    let upper = key.to_ascii_uppercase();
    #[cfg(windows)]
    let key = upper.as_str();
    !key.starts_with("NODE_") || key == "NODE_EXTRA_CA_CERTS"
}

pub(crate) fn executable(name: &str, path: &str) -> Option<PathBuf> {
    let name = if cfg!(windows) && !name.ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.into()
    };
    env::split_paths(path)
        .filter(|p| !p.as_os_str().is_empty())
        .map(|dir| dir.join(&name))
        .find_map(|candidate| {
            let file = fs::canonicalize(candidate).ok()?;
            let meta = fs::metadata(&file).ok()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 == 0 {
                    return None;
                }
            }
            meta.is_file().then_some(file)
        })
}

impl Settings {
    pub(crate) fn node_command(&self) -> Option<Command> {
        let mut cmd = Command::new(self.node.as_ref()?);
        cmd.env_clear();
        // Node's libuv child launcher restores these Windows installation,
        // account and temp paths even when passed a restricted environment.
        // Winsock in particular cannot initialize without SYSTEMROOT.
        #[cfg(windows)]
        for key in [
            "HOMEDRIVE",
            "HOMEPATH",
            "LOGONSERVER",
            "SYSTEMDRIVE",
            "SYSTEMROOT",
            "TEMP",
            "USERDOMAIN",
            "USERNAME",
            "USERPROFILE",
            "WINDIR",
        ] {
            if let Some(value) = env::var_os(key) {
                cmd.env(key, value);
            }
        }
        Some(cmd)
    }

    pub(crate) fn from_env(data_dir: &Path, env: Environment) -> Result<Self, PluginError> {
        #[cfg(windows)]
        let env = {
            let mut normalized = env;
            if !normalized.contains_key("PATH") {
                if let Some(path) = normalized
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
                    .map(|(_, path)| path.clone())
                {
                    normalized.insert("PATH".into(), path);
                }
            }
            normalized
        };
        let value = |name: &str| env.get(name).map(String::as_str).filter(|s| !s.is_empty());
        let modern = match value("MAILBRIDGE_BEHAVIOR_PROFILE")
            .unwrap_or("legacy")
            .to_ascii_lowercase()
            .as_str()
        {
            "modern" => true,
            "legacy" => false,
            _ => return Err(config_error("MAILBRIDGE_BEHAVIOR_PROFILE")),
        };
        let strict = match value("MAILBRIDGE_PLUGIN_STRICT")
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None => modern,
            Some("true" | "1" | "yes" | "on") => true,
            Some("false" | "0" | "no" | "off") => false,
            _ => return Err(config_error("MAILBRIDGE_PLUGIN_STRICT")),
        };
        let integer = |name: &str, default, limit: usize| -> Result<usize, PluginError> {
            let Some(raw) = env.get(name) else {
                return Ok(default);
            };
            let raw = raw.trim();
            if raw.is_empty() {
                return Ok(0);
            }
            let number = raw.parse::<f64>().map_err(|_| config_error(name))?;
            if !number.is_finite() || number < 0.0 || number.fract() != 0.0 || number > limit as f64
            {
                return Err(config_error(name));
            }
            Ok(number as usize)
        };
        let path = |name, fallback: &str| {
            value(name)
                .map(PathBuf::from)
                .unwrap_or_else(|| data_dir.join(fallback))
        };
        let directory = path("MAILBRIDGE_PLUGIN_DIR", "plugins");
        let registry = path("MAILBRIDGE_PLUGIN_LOCKFILE", "plugins.lock.json");
        let config = path("MAILBRIDGE_PLUGIN_CONFIG_FILE", "plugins.config.json");
        let docker = match value("MAILBRIDGE_PLUGIN_SANDBOX").unwrap_or("process") {
            "process" => false,
            "docker" => true,
            _ => return Err(config_error("MAILBRIDGE_PLUGIN_SANDBOX")),
        };
        let image = value("MAILBRIDGE_PLUGIN_DOCKER_IMAGE").unwrap_or(DEFAULT_IMAGE);
        let native_image = value("MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE");
        let network = value("MAILBRIDGE_PLUGIN_DOCKER_NETWORK").unwrap_or("none");
        if docker {
            if !pinned_image(image) {
                return Err(config_error("MAILBRIDGE_PLUGIN_DOCKER_IMAGE"));
            }
            if native_image.is_some_and(|image| !pinned_image(image)) {
                return Err(config_error("MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE"));
            }
            if !allowed_name(network, "_.-")
                || matches!(network.to_ascii_lowercase().as_str(), "host" | "container")
            {
                return Err(config_error("MAILBRIDGE_PLUGIN_DOCKER_NETWORK"));
            }
        }
        let alongside = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|p| p.join("lib/plugin-snapshot.js")));
        let helper = alongside
            .into_iter()
            .chain([
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lib/plugin-snapshot.js"),
                PathBuf::from("/opt/mailbridge/app/lib/plugin-snapshot.js"),
                PathBuf::from("/app/lib/plugin-snapshot.js"),
            ])
            .find(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("/opt/mailbridge/app/lib/plugin-snapshot.js"));
        let bundled = PathBuf::from("/opt/mailbridge/node/bin/node");
        let node = if helper.starts_with("/opt/mailbridge") && bundled.is_file() {
            Some(bundled)
        } else {
            executable(
                if cfg!(windows) { "node.exe" } else { "node" },
                value("PATH").unwrap_or_default(),
            )
        };
        let safe_int = 9_007_199_254_740_991_u64.min(usize::MAX as u64) as usize;
        let mut settings = Self {
            node,
            strict,
            max_concurrent: integer(
                "MAILBRIDGE_PLUGIN_MAX_CONCURRENT",
                if strict { 4 } else { 0 },
                safe_int,
            )?,
            max_pending: integer("MAILBRIDGE_PLUGIN_MAX_PENDING", 100, safe_int)?,
            wait_timeout: Duration::from_millis(integer(
                "MAILBRIDGE_PLUGIN_WAIT_TIMEOUT_MS",
                15000,
                i32::MAX as usize,
            )? as u64),
            timeout: Duration::from_millis(integer(
                "MAILBRIDGE_PLUGIN_TIMEOUT_MS",
                15000,
                i32::MAX as usize,
            )? as u64),
            memory_mb: integer(
                "MAILBRIDGE_PLUGIN_MEMORY_MB",
                if strict { 128 } else { 0 },
                safe_int,
            )?,
            docker,
            image: image.into(),
            native_image: native_image.map(str::to_owned),
            network: network.into(),
            directory,
            registry,
            config,
            helper,
            legacy_config: json!({}),
            env,
        };
        if !strict
            && let Ok(Some(text)) = mailbridge_env::read_optional(&settings.config, true)
            && let Ok(config) = serde_json::from_str::<Value>(&text)
            && config
                .as_object()
                .is_some_and(|m| m.values().all(Value::is_object))
        {
            settings.legacy_config = config;
        }
        Ok(settings)
    }

    pub(super) fn bundled_entry(&self, target: &str) -> Option<Entry> {
        let id = mailbridge_providers::name(target)?;
        let settings = if self.docker && !cfg!(target_os = "linux") && self.native_image.is_none() {
            Err(
                "requires a digest-pinned MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE on this platform"
                    .to_owned(),
            )
        } else {
            mailbridge_providers::settings(id, &self.env)
        };
        let (settings, settings_error) = match settings {
            Ok(value) => (Some(value), None),
            Err(error) => (None, Some(error)),
        };
        Some(Entry {
            bundled: Some(id),
            id: target.to_owned(),
            version: Some(mailbridge_providers::VERSION.into()),
            kind: Some("provider".into()),
            enabled: true,
            capabilities: None,
            directory: None,
            release_directory: None,
            entrypoint: None,
            failure_policy: None,
            rank: None,
            settings,
            settings_error,
            error: None,
        })
    }

    fn empty_registry(&self) -> bool {
        // The default installation has neither registry nor release tree. Check both
        // on every operation so an external CLI activation takes effect immediately.
        match self.registry.symlink_metadata() {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let empty = match fs::read_dir(&self.directory) {
                    Ok(mut entries) => entries.next().is_none(),
                    Err(e) => e.kind() == ErrorKind::NotFound,
                };
                if empty {
                    return true;
                }
            }
            Ok(metadata) if metadata.is_file() && metadata.len() <= 256 => {
                // Fresh modern setup publishes an explicit empty registry.
                // Even a tiny corrupted or unsupported registry must follow
                // normal availability policy instead of bypassing inspection.
                if let Ok(Some(text)) = mailbridge_env::read_optional(&self.registry, !self.strict)
                    && let Ok(value) = serde_json::from_str::<Value>(&text)
                    && value["apiVersion"].as_f64() == Some(1.0)
                    && value["plugins"].as_object().is_some_and(|p| p.is_empty())
                {
                    return true;
                }
            }
            _ => {}
        }
        false
    }

    pub(crate) async fn inspect(
        self: &Arc<Self>,
        scope: &InspectionScope,
        closing: watch::Receiver<bool>,
    ) -> Result<Vec<Entry>, PluginError> {
        let settings = self.clone();
        let empty = tokio::task::spawn_blocking(move || settings.empty_registry())
            .await
            .map_err(|_| unavailable())?;
        let mut entries = if empty {
            Vec::new()
        } else {
            self.helper_request(&json!({
                "strict": self.strict, "pluginDirectory":self.directory, "lockfilePath":self.registry,
                "configFile":self.config, "legacyConfig":self.legacy_config, "scope":scope
            }),Some(closing)).await?
        };
        if let InspectionScope::Provider(target) = scope
            && let Some(bundled) = self.bundled_entry(target)
        {
            entries.push(bundled);
        }
        Ok(entries)
    }

    pub(super) async fn read_helper<T: serde::de::DeserializeOwned>(
        &self,
        request: &Value,
    ) -> Result<T, PluginError> {
        self.helper_request(request, None).await
    }

    async fn helper_request<T: serde::de::DeserializeOwned>(
        &self,
        request: &Value,
        mut closing: Option<watch::Receiver<bool>>,
    ) -> Result<T, PluginError> {
        let mut child = self
            .node_command()
            .ok_or_else(|| inspection_error("Node runtime not found"))?
            .arg(&self.helper)
            .envs(
                self.env
                    .iter()
                    .filter(|(key, _)| helper_environment_key(key)),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                inspection_error(format!("could not start registry reader ({:?})", e.kind()))
            })?;
        let mut stdin = child.stdin.take().ok_or_else(unavailable)?;
        let mut stdout = child.stdout.take().ok_or_else(unavailable)?;
        let bytes = serde_json::to_vec(request).map_err(|_| unavailable())?;
        let exchange = async {
            let write = async move {
                stdin.write_all(&bytes).await?;
                drop(stdin);
                Ok(())
            };
            let read = async move {
                let mut out = Vec::new();
                stdout.read_to_end(&mut out).await?;
                Ok(out)
            };
            tokio::try_join!(write, read, child.wait())
        };
        let stopped = async {
            if let Some(signal) = &mut closing {
                let _ = signal.wait_for(|stopped| *stopped).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let ((), out, status) = tokio::select! {
            biased;
            _ = stopped => {let _=child.kill().await; return Err(unavailable());},
            value = exchange => value.map_err(|e|inspection_error(format!("reader I/O failed ({:?})",e.kind())))?,
        };
        if !status.success() {
            return Err(inspection_error(format!(
                "registry reader exited with {status}"
            )));
        }
        serde_json::from_slice(&out)
            .map_err(|_| inspection_error("invalid registry reader response"))
    }
}

fn inspection_error(stage: impl std::fmt::Display) -> PluginError {
    PluginError::new(
        "PLUGIN_INSPECTION",
        format!("plugin integrity inspection unavailable: {stage}"),
    )
}

pub(super) fn unavailable() -> PluginError {
    PluginError::new(
        "PLUGIN_INSPECTION",
        "plugin integrity inspection unavailable",
    )
}

#[cfg(test)]
mod tests {
    use super::helper_environment_key;

    #[test]
    fn registry_reader_keeps_the_ca_and_scoped_plugin_settings() {
        assert!(helper_environment_key("NODE_EXTRA_CA_CERTS"));
        assert!(helper_environment_key("MAILBRIDGE_PLUGIN_SCANNER_TOKEN"));
        assert!(!helper_environment_key("NODE_OPTIONS"));
        assert!(!helper_environment_key("NODE_PATH"));
        assert!(helper_environment_key("nOdE_eXtRa_Ca_CeRtS"));
        assert_eq!(helper_environment_key("nOdE_oPtIoNs"), !cfg!(windows));
    }
}
