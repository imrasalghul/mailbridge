use super::{Accepted, Failure, Mail, aws, azure, resend, sendgrid, validate};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env,
    io::{self, Read},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    api_version: u8,
    request_id: String,
    operation: String,
    payload: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Delivery {
    from: String,
    to: Vec<String>,
    raw_input: String,
    context: Context,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Context {
    relay_hostname: String,
    inject_headers: bool,
    from_fallback: String,
}

fn options(key: &str) -> Result<Value, Failure> {
    let value = env::var(key).unwrap_or_else(|_| "{}".into());
    serde_json::from_str(&value).map_err(|_| Failure::temporary("Invalid provider settings"))
}

async fn handle(id: &str, request: Request) -> Result<Value, Failure> {
    let config = options("MAILBRIDGE_PLUGIN_CONFIG_JSON")?;
    let secrets = options("MAILBRIDGE_PLUGIN_SECRETS_JSON")?;
    validate(id, &config, &secrets)?;
    if request.api_version != 1 {
        return Err(Failure::permanent("Unsupported plugin API version"));
    }
    match request.operation.as_str() {
        "health" => return Ok(json!({"healthy":true})),
        "deliver" => {}
        _ => return Err(Failure::permanent("Unsupported provider operation")),
    }
    let delivery: Delivery = serde_json::from_value(request.payload)
        .map_err(|_| Failure::permanent("Invalid delivery payload"))?;
    let raw = STANDARD
        .decode(delivery.raw_input)
        .map_err(|_| Failure::permanent("Invalid encoded mail"))?;
    if delivery.to.is_empty()
        || delivery
            .to
            .iter()
            .any(|a| a.trim().is_empty() || a.chars().any(char::is_control))
        || [
            &delivery.from,
            &delivery.context.from_fallback,
            &delivery.context.relay_hostname,
        ]
        .iter()
        .any(|v| v.chars().any(char::is_control))
    {
        return Err(Failure::permanent("Invalid mail envelope or relay context"));
    }
    let mail = Mail {
        raw: &raw,
        from: &delivery.from,
        to: &delivery.to,
        relay_hostname: &delivery.context.relay_hostname,
        inject_headers: delivery.context.inject_headers,
        from_fallback: &delivery.context.from_fallback,
    };
    let client = mailbridge_transport::http_client_builder()
        .map_err(|_| Failure::temporary("Cannot initialize provider TLS"))?
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| Failure::temporary("Cannot initialize provider client"))?;
    let Accepted { status, message_id } = match id {
        "resend" => resend::deliver(&client, &config, &secrets, &mail).await,
        "sendgrid" => sendgrid::deliver(&client, &config, &secrets, &mail).await,
        "aws" => aws::deliver(&client, &config, &secrets, &mail).await,
        "azure" => azure::deliver(&client, &config, &secrets, &mail).await,
        _ => return Err(Failure::temporary("Unknown bundled provider")),
    }?;
    Ok(json!({"status":status, "messageId":message_id}))
}

/// Read one frame, write one result, then exit. Never emit upstream bodies or credentials.
pub async fn serve_stdio(id: &str) -> io::Result<()> {
    const LIMIT: usize = 4 * (64 * 1024 * 1024usize).div_ceil(3);
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut input)?;
    if input.len() > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Provider input exceeds limit",
        ));
    }
    let request: Request = serde_json::from_slice(&input)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid provider request"))?;
    drop(input);
    let request_id = request.request_id.clone();
    let result = match handle(id, request).await {
        Ok(result) => json!({"apiVersion":1,"requestId":request_id,"ok":true,"result":result}),
        Err(error) => {
            let mut reply = json!({"apiVersion":1,"requestId":request_id,"ok":false,
                "error":error.message,"permanent":error.permanent});
            if let Some(status) = error.status_code {
                reply["statusCode"] = json!(status);
            }
            reply
        }
    };
    println!("{result}");
    Ok(())
}
