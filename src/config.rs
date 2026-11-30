use anyhow::{Context, Result, bail};
use std::{
    env,
    path::{Path, PathBuf},
    str::FromStr,
};

pub fn string(name: &str, fallback: &str) -> String {
    env::var(name)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}
pub fn switch(name: &str, fallback: bool) -> bool {
    match env::var(name) {
        Ok(s) if !s.is_empty() => {
            matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
        }
        _ => fallback,
    }
}
/// Runtime integer settings historically use JavaScript parseInt(value, 10).
pub fn integer<T: FromStr>(name: &str, fallback: T) -> Result<T> {
    match env::var(name).ok().filter(|s| !s.is_empty()) {
        Some(s) => {
            let s = s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
            let sign = usize::from(s.starts_with(['+', '-']));
            let digits = s[sign..].bytes().take_while(u8::is_ascii_digit).count();
            s[..sign + digits]
                .parse()
                .ok()
                .with_context(|| format!("Invalid {name}"))
        }
        None => Ok(fallback),
    }
}
pub fn setting(name: &str, fallback: bool) -> Result<bool> {
    match env::var(name)
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "" => Ok(fallback),
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("Invalid boolean setting: {name}"),
    }
}
pub fn app_dir() -> PathBuf {
    // Binary installed alongside its plugin and setup tools. During a Cargo build
    // those assets live in the source checkout rather than target/{debug,release}.
    let adjacent = env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_owned));
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(directory) = adjacent.as_deref()
        && directory.join("lib/plugin-snapshot.js").is_file()
    {
        return directory.to_owned();
    }
    if source.join("Cargo.toml").is_file() && source.join("lib/plugin-snapshot.js").is_file() {
        return source.to_owned();
    }
    adjacent.unwrap_or_else(|| PathBuf::from("."))
}
pub struct Config {
    pub profile: String,
    pub receipts: bool,
    pub keep_failed: bool,
    pub strict: bool,
    pub allow_redirects: bool,
    pub json_logs: bool,
    pub verbose: bool,
    relay_verbose: bool,
    pub data_dir: PathBuf,
    pub secrets_db: PathBuf,
    pub private_key: Option<PathBuf>,
    pub webhook_secret: String,
    pub hostname: String,
    pub provider: String,
    pub from_fallback: String,
    pub inject_headers: bool,
    pub relay_enabled: bool,
    pub max_attempts: i64,
    pub parked_interval_ms: i64,
}
impl Config {
    pub fn load() -> Result<Self> {
        let profile = string("MAILBRIDGE_BEHAVIOR_PROFILE", "legacy").to_lowercase();
        let modern = match profile.as_str() {
            "modern" => true,
            "legacy" => false,
            _ => bail!("invalid MAILBRIDGE_BEHAVIOR_PROFILE"),
        };
        let json_logs = match string(
            "MAILBRIDGE_LOG_FORMAT",
            if modern { "json" } else { "text" },
        )
        .as_str()
        {
            "text" => false,
            "json" => true,
            _ => bail!("invalid MAILBRIDGE_LOG_FORMAT"),
        };
        let minutes = integer("QUEUE_PARKED_RETRY_MINUTES", 60_i64)?;
        let parked_interval_ms = minutes
            .checked_mul(60000)
            .filter(|v| *v > 0)
            .context("Invalid QUEUE_PARKED_RETRY_MINUTES")?;
        setting("MAILBRIDGE_STRICT_FILE_READS", modern)?;
        Ok(Self {
            profile,
            receipts: setting("MAILBRIDGE_DELIVERY_RECEIPTS", modern)?,
            keep_failed: setting("MAILBRIDGE_KEEP_FAILED", modern)?,
            strict: setting("MAILBRIDGE_PLUGIN_STRICT", modern)?,
            allow_redirects: setting("MAILBRIDGE_HTTP_ALLOW_REDIRECTS", !modern)?,
            json_logs,
            verbose: switch("MAILBRIDGE_VERBOSE_LOGGING", true),
            relay_verbose: switch("SMTP_RELAY_VERBOSE_LOGGING", true),
            data_dir: env::var_os("DATA_DIR")
                .filter(|v| !v.is_empty())
                .map_or_else(|| app_dir().join("data"), PathBuf::from),
            secrets_db: env::var_os("SECRETS_DB_PATH")
                .filter(|v| !v.is_empty())
                .map_or_else(|| app_dir().join("secrets/secrets.db"), PathBuf::from),
            private_key: env::var_os("MAILBRIDGE_PRIVATE_KEY_PATH").map(PathBuf::from),
            webhook_secret: string("WEBHOOK_SECRET", ""),
            hostname: string("MAILBRIDGE_HOSTNAME", "mailbridge.example.com"),
            provider: string("RELAY_UPSTREAM_PROVIDER", "cloudflare")
                .trim()
                .to_lowercase(),
            from_fallback: string(
                "RELAY_FROM_FALLBACK",
                &string("SENDGRID_FROM_FALLBACK", "postmaster@localhost"),
            ),
            inject_headers: switch("SMTP_RELAY_INJECT_HEADERS", true),
            relay_enabled: switch("SMTP_RELAY_ENABLED", false),
            max_attempts: integer("QUEUE_MAX_ATTEMPTS", 20)?,
            parked_interval_ms,
        })
    }
    pub fn verbose_log(&self, message: &str) {
        if self.verbose {
            self.log(message);
        }
    }
    pub fn relay_log(&self, message: &str) {
        if self.relay_verbose {
            self.verbose_log(message);
        }
    }
    pub fn log(&self, message: &str) {
        let escaped = serde_json::Value::String(message.to_owned()).to_string();
        if self.json_logs {
            println!("{escaped}")
        } else {
            println!("{}", &escaped[1..escaped.len() - 1])
        }
    }
}
