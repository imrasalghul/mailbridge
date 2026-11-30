//! Bundled API v1 outbound providers. Only their namespaced settings cross the
//! process boundary. The SMTP envelope remains authoritative on every retry.
mod aws;
mod azure;
mod resend;
mod sendgrid;
mod wire;

use reqwest::Response;
use serde_json::{Value, json};
use std::collections::HashMap;
pub use wire::serve_stdio;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const IDS: &[&str] = &["resend", "sendgrid", "aws", "azure"];

/// The prefix keeps a bundled provider distinct from an installed npm plugin.
pub fn name(target: &str) -> Option<&'static str> {
    let id = target.strip_prefix("bundled:")?;
    IDS.iter().copied().find(|&candidate| candidate == id)
}

pub struct Field {
    pub name: &'static str,
    pub secret: bool,
    pub required: bool,
}

impl Field {
    const fn required(name: &'static str, secret: bool) -> Self {
        Self {
            name,
            secret,
            required: true,
        }
    }
}

/// Credential and configuration declarations used by setup and by the host.
pub fn fields(id: &str) -> &'static [Field] {
    const BEARER: &[Field] = &[Field::required("API_KEY", true)];
    const AWS: &[Field] = &[
        Field::required("REGION", false),
        Field::required("ACCESS_KEY_ID", true),
        Field::required("SECRET_ACCESS_KEY", true),
        Field {
            name: "SESSION_TOKEN",
            secret: true,
            required: false,
        },
    ];
    const AZURE: &[Field] = &[
        Field::required("ENDPOINT", false),
        Field::required("ACCESS_KEY", true),
    ];
    match id {
        "resend" | "sendgrid" => BEARER,
        "aws" => AWS,
        "azure" => AZURE,
        _ => &[],
    }
}

pub fn env_key(id: &str, field: &Field) -> String {
    format!(
        "MAILBRIDGE_PLUGIN_{}_{}",
        id.to_ascii_uppercase(),
        field.name
    )
}

pub fn settings(id: &str, env: &HashMap<String, String>) -> Result<Value, String> {
    let mut config = json!({});
    let mut secrets = json!({});
    for field in fields(id) {
        let key = env_key(id, field);
        match env.get(&key).filter(|value| !value.is_empty()) {
            Some(value) if field.secret => secrets[field.name] = json!(value),
            Some(value) => config[field.name] = json!(value),
            None if field.required => return Err(format!("Missing {key}")),
            None => {}
        }
    }
    validate(id, &config, &secrets).map_err(|error| error.message.to_owned())?;
    Ok(json!({"config":config, "secrets":secrets}))
}

fn validate(id: &str, config: &Value, secrets: &Value) -> Result<(), Failure> {
    if !IDS.contains(&id) {
        return Err(Failure::temporary("Unknown bundled provider"));
    }
    for field in fields(id) {
        let group = if field.secret { secrets } else { config };
        let value = group.get(field.name).and_then(Value::as_str).unwrap_or("");
        if (field.required && value.is_empty())
            || !value.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(Failure::temporary("Invalid provider settings"));
        }
    }
    match id {
        "aws" => aws::validate(config, secrets),
        "azure" => azure::validate(config, secrets),
        _ => Ok(()),
    }
}

struct Mail<'a> {
    from: &'a str,
    to: &'a [String],
    raw: &'a [u8],
    relay_hostname: &'a str,
    inject_headers: bool,
    from_fallback: &'a str,
}

impl Mail<'_> {
    fn structured(&self, provider: &str) -> Value {
        mailbridge_transport::RelayMime {
            provider,
            hostname: self.relay_hostname,
            inject: self.inject_headers,
            fallback: self.from_fallback,
        }
        .payload(self.from, self.to, self.raw)
    }
}

#[derive(Debug)]
struct Accepted {
    status: u16,
    message_id: Option<String>,
}

#[derive(Debug)]
struct Failure {
    message: &'static str,
    permanent: bool,
    status_code: Option<u16>,
}

impl Failure {
    fn temporary(message: &'static str) -> Self {
        Self {
            message,
            permanent: false,
            status_code: None,
        }
    }

    fn permanent(message: &'static str) -> Self {
        Self {
            message,
            permanent: true,
            status_code: None,
        }
    }

    fn http(status: u16) -> Self {
        Self {
            message: "Provider rejected the submission",
            permanent: matches!(status, 400 | 406 | 413 | 415 | 422),
            status_code: Some(status),
        }
    }
}

type Outcome = Result<Accepted, Failure>;

/// Limit response processing to the small JSON acknowledgment or error envelope.
async fn response_json(response: Response) -> Value {
    // Providers can acknowledge in the status line, then stall sending the
    // optional JSON receipt. Keep that delay inside the host execution budget.
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        read_response_json(response),
    )
    .await
    .unwrap_or(Value::Null)
}

async fn read_response_json(mut response: Response) -> Value {
    const LIMIT: usize = 64 * 1024;
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= LIMIT - bytes.len() => bytes.extend(chunk),
            Ok(None) => return serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            _ => return Value::Null,
        }
    }
}

fn message_id(value: Option<&str>) -> Option<String> {
    value
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .map(str::to_owned)
}
