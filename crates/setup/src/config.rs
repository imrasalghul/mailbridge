//! Parse and serialize Mailbridge's portable dotenv format and Worker bindings.
use anyhow::{Result, bail};
use mailbridge_env::parse_env;
use serde_json::json;
use std::collections::BTreeMap;

pub type Env = BTreeMap<String, String>;

pub(crate) fn env_value(s: &str) -> Result<String> {
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_./:@,+-[]".contains(&b))
    {
        return Ok(s.into());
    }
    if s.chars()
        .any(|c| matches!(c, '\u{0}'..='\u{8}'|'\u{b}'..='\u{1f}'|'\u{7f}'|'\u{feff}'))
    {
        bail!(
            "environment value cannot be represented safely across dotenv, systemd, and Docker Compose"
        );
    }
    if !s.contains(['"', '\\', '$', '\n', '`']) {
        return Ok(format!("\"{s}\""));
    }
    if !s.contains('\'') && !s.ends_with('\\') {
        return Ok(format!("'{s}'"));
    }
    bail!(
        "environment value cannot be represented safely across dotenv, systemd, and Docker Compose"
    )
}

pub(crate) fn bool_setting(env: &Env, name: &str, default: bool) -> Result<bool> {
    Ok(
        match env.get(name).map(|s| s.to_ascii_lowercase()).as_deref() {
            None | Some("") => default,
            Some("true" | "yes" | "1" | "on") => true,
            Some("false" | "no" | "0" | "off") => false,
            _ => bail!("Invalid boolean setting: {name}"),
        },
    )
}
pub(crate) fn setting<'a>(env: &'a Env, key: &str, default: &'a str) -> &'a str {
    env.get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default)
}

const SECTIONS: &[(&str, &str)] = &[
    (
        "Mailbridge Configuration",
        "PORT SMTP_RELAY_PORT SMTP_RELAY_SOCKET_TIMEOUT_MS SMTP_RELAY_MAX_MESSAGE_BYTES MAILBRIDGE_VERBOSE_LOGGING MAILBRIDGE_HOSTNAME QUEUE_MAX_ATTEMPTS DATA_DIR SECRETS_DB_PATH MAILBRIDGE_PLUGIN_DIR MAILBRIDGE_PLUGIN_LOCKFILE MAILBRIDGE_PLUGIN_CONFIG_FILE QUEUE_MASTER_KEY MAILBRIDGE_PRIVATE_KEY_PATH AUDIT_LOG_RETENTION_DAYS",
    ),
    (
        "Optional in-container Cloudflare Tunnel",
        "CLOUDFLARED_ENABLED CLOUDFLARED_TUNNEL_TOKEN CLOUDFLARED_LOGLEVEL",
    ),
    ("Shared Worker Authentication", "WEBHOOK_SECRET"),
    (
        "Local Mail Server Configuration",
        "LOCAL_MAIL_HOST LOCAL_MAIL_PORT LOCAL_MAIL_SECURE LOCAL_MAIL_REQUIRE_TLS LOCAL_MAIL_TLS_REJECT_UNAUTHORIZED LOCAL_MAIL_TLS_SERVERNAME LOCAL_MAIL_TLS_CA_FILE",
    ),
    (
        "Outbound Relay Provider Configuration",
        "RELAY_UPSTREAM_PROVIDER RELAY_FROM_FALLBACK CLOUDFLARE_SEND_WORKER_URL CLOUDFLARE_SEND_WEBHOOK_SECRET",
    ),
    (
        "SMTP Relay",
        "SMTP_RELAY_ENABLED SMTP_RELAY_VERBOSE_LOGGING SMTP_RELAY_INJECT_HEADERS SMTP_RELAY_REQUIRE_TLS SMTP_RELAY_ALLOW_INSECURE SMTP_RELAY_ALLOWED_CIDRS SMTP_RELAY_TLS_CERT_FILE SMTP_RELAY_TLS_KEY_FILE SMTP_RELAY_TLS_CA_FILE",
    ),
    (
        "Spam Filtering",
        "SPAMASSASSIN_MODE POSTMARK_SPAMCHECK_URL SPAMD_HOST SPAMD_PORT SPAMD_STARTUP_ATTEMPTS SPAMC_TIMEOUT_MS SPAMC_FAIL_OPEN SA_BLOCK_THRESHOLD SA_QUESTIONABLE_THRESHOLD SPAM_SCL_SCORE SPAM_SUBJECT_TAG",
    ),
];

pub(crate) fn render_env(env: &Env, prior: Option<&str>, modern: bool) -> Result<String> {
    let mut out = String::new();
    let line = |name: &str, value: &str| -> Result<String> {
        Ok(format!("{name}={}\n", env_value(value)?))
    };
    if let Some(prior) = prior.filter(|_| !modern) {
        let old = parse_env(prior);
        out.push_str(prior);
        if !prior.ends_with('\n') {
            out.push('\n');
        }
        for (k, v) in env {
            if old.get(k) != Some(v) {
                out += &line(k, v)?;
            }
        }
    } else {
        let mut remaining = env.clone();
        for (label, keys) in SECTIONS {
            out += &format!("# {label}\n");
            for key in keys.split_whitespace() {
                if let Some(v) = remaining.remove(key) {
                    out += &line(key, &v)?;
                }
            }
            out.push('\n');
        }
        out += "# Additional Settings\n";
        for (k, v) in remaining {
            out += &line(&k, &v)?;
        }
    }
    if parse_env(&out) != *env {
        bail!("Existing environment text cannot safely accept updated settings");
    }
    Ok(out)
}

pub(crate) fn prior_worker<'a>(text: Option<&'a str>, key: &str) -> Option<&'a str> {
    text?.lines().find_map(|l| {
        let (k, v) = l.trim_start().split_once('=')?;
        if k.trim() != key {
            return None;
        }
        let s = v.trim_start();
        let q = s.chars().next()?;
        if q != '\'' && q != '"' {
            return None;
        }
        let (v, _) = s[1..].split_once(q)?;
        (!v.is_empty()).then_some(v)
    })
}

pub(crate) struct Worker {
    pub name: String,
    pub main: String,
    pub date: String,
    pub bucket: String,
    pub queue: String,
    pub dead_letter: Option<String>,
    pub sweep: bool,
}
impl Worker {
    pub fn render(&self, env: &Env) -> String {
        let mut text = format!(
            "name = {}\nmain = {}\ncompatibility_date = {}\npreview_urls = false\n\n[vars]\nNODE_APP_URL = {}\nMAIL_STORE_ENCRYPTION_VERSION = \"v1\"\n",
            json!(self.name),
            json!(self.main),
            json!(self.date),
            json!(format!(
                "https://{}/api/webhook/email",
                env["MAILBRIDGE_HOSTNAME"]
            ))
        );
        for key in [
            "MAILBRIDGE_BEHAVIOR_PROFILE",
            "MAILBRIDGE_HTTP_ALLOW_REDIRECTS",
            "MAILBRIDGE_HTTP_TIMEOUT_MS",
            "MAILBRIDGE_KEEP_FAILED",
            "MAILBRIDGE_RAW_ENCODING",
            "MAILBRIDGE_SWEEP_MIN_AGE_MINUTES",
            "MAILBRIDGE_SWEEP_MAX_MESSAGES",
        ] {
            if let Some(value) = env.get(key) {
                text += &format!("{key} = {}\n", json!(value));
            }
        }
        if self.sweep {
            text += "MAILBRIDGE_SWEEP = \"true\"\n\n[triggers]\ncrons = [\"*/30 * * * *\"]\n";
        }
        text += &format!(
            "\n[[r2_buckets]]\nbinding = \"MAIL_STORE\"\nbucket_name = {}\n\n[[queues.producers]]\nbinding = \"MAIL_QUEUE\"\nqueue = {}\n\n[[queues.consumers]]\nqueue = {}\nmax_batch_size = 10\nmax_batch_timeout = 5\nmax_retries = 3\n",
            json!(self.bucket),
            json!(self.queue),
            json!(self.queue)
        );
        if let Some(name) = &self.dead_letter {
            text += &format!("dead_letter_queue = {}\n", json!(name));
        }
        text += "\n[[send_email]]\nname = \"EMAIL\"\n";
        text
    }
}
