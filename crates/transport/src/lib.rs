//! SMTP delivery and trusted relay, plus the Cloudflare outbound Worker client.
mod cloudflare;
mod hostname;
mod html;
mod local;
mod relay;
mod tls;
mod wire;

pub use cloudflare::{Cloudflare, ProviderResult, RelayMime};
pub use local::LocalMail;
pub use relay::{Relay, RelayMessage, RelayReply};
pub use tls::{http_client_builder, load_extra_ca_certs};

/// Transport failure and its provider or SMTP response, where one was received.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct TransportError {
    pub message: String,
    pub status: Option<u16>,
    pub permanent: bool,
    pub code: Option<String>,
}

impl TransportError {
    fn temporary(message: impl ToString) -> Self {
        Self {
            message: message.to_string(),
            status: None,
            permanent: false,
            code: None,
        }
    }

    fn smtp(code: &str, status: Option<u16>, message: impl ToString) -> Self {
        Self {
            message: message.to_string(),
            permanent: status.is_some_and(|n| (500..600).contains(&n)),
            status,
            code: Some(code.into()),
        }
    }
}

fn optional(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn setting(name: &str, default: &str) -> String {
    optional(name).unwrap_or_else(|| default.to_owned())
}

fn flag(name: &str, default: bool) -> bool {
    optional(name).map_or(default, |v| {
        matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
    })
}

fn fallback_sender() -> String {
    optional("RELAY_FROM_FALLBACK")
        .unwrap_or_else(|| setting("SENDGRID_FROM_FALLBACK", "postmaster@localhost"))
}

// Application log format escapes untrusted envelope and provider text even in text mode.
#[derive(Clone)]
struct TransportLog {
    enabled: bool,
    json: bool,
    scope: String,
}

impl TransportLog {
    fn new(scope: String, relay: bool) -> Self {
        let modern =
            setting("MAILBRIDGE_BEHAVIOR_PROFILE", "legacy").eq_ignore_ascii_case("modern");
        Self {
            enabled: flag("MAILBRIDGE_VERBOSE_LOGGING", true)
                && (!relay || flag("SMTP_RELAY_VERBOSE_LOGGING", true)),
            json: setting(
                "MAILBRIDGE_LOG_FORMAT",
                if modern { "json" } else { "text" },
            ) == "json",
            scope,
        }
    }

    fn event(&self, message: impl FnOnce() -> String) {
        if self.enabled {
            let escaped =
                serde_json::Value::String(format!("{} {}", self.scope, message())).to_string();
            if self.json {
                println!("{escaped}");
            } else {
                println!("{}", &escaped[1..escaped.len() - 1]);
            }
        }
    }
}
