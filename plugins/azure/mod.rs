//! Azure Communication Services Email REST API with an access-key signature.
use crate::{Accepted, Failure, Mail, Outcome};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::{Client, Request, Url, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const SEND_PATH: &str = "/emails:send?api-version=2025-09-01";

struct Settings {
    endpoint: Url,
    key: Vec<u8>,
}

impl Settings {
    fn read(config: &Value, secrets: &Value) -> Result<Self, Failure> {
        let invalid = || {
            Failure::temporary(
                "Azure ENDPOINT must be an HTTPS Communication Services resource origin",
            )
        };
        let endpoint =
            Url::parse(config["ENDPOINT"].as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
        let host = endpoint.domain().ok_or_else(invalid)?;
        let resource = host
            .strip_suffix(".communication.azure.com")
            .or_else(|| host.strip_suffix(".communications.azure.com"));
        if endpoint.scheme() != "https"
            || endpoint.port().is_some()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || endpoint.path() != "/"
            || !resource.is_some_and(|prefix| {
                prefix.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            })
        {
            return Err(invalid());
        }
        let key = STANDARD
            .decode(secrets["ACCESS_KEY"].as_str().unwrap_or_default())
            .ok()
            .filter(|key| !key.is_empty())
            .ok_or_else(|| {
                Failure::temporary("Azure ACCESS_KEY must be a base64-encoded access key")
            })?;
        Ok(Self { endpoint, key })
    }

    fn sign(
        &self,
        client: &Client,
        body: Vec<u8>,
        now: DateTime<Utc>,
        operation: Uuid,
    ) -> Result<Request, Failure> {
        let host = self
            .endpoint
            .host_str()
            .expect("validated Azure resource has a host");
        let date = now.format("%a, %d %b %Y %H:%M:%S GMT");
        let digest = STANDARD.encode(Sha256::digest(&body));
        let to_sign = format!("POST\n{SEND_PATH}\n{date};{host};{digest}");
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC accepts keys of any length");
        mac.update(to_sign.as_bytes());
        let signature = STANDARD.encode(mac.finalize().into_bytes());
        let auth = format!(
            "HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature={signature}"
        );
        let url = self
            .endpoint
            .join(SEND_PATH)
            .expect("constant Azure SendEmail path is valid");
        client
            .post(url)
            .body(body)
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-ms-date", date.to_string())
            .header("x-ms-content-sha256", digest)
            .header("Operation-Id", operation.to_string())
            .header(header::AUTHORIZATION, auth)
            .build()
            .map_err(|_| Failure::temporary("unable to construct Azure email request"))
    }
}

pub(crate) fn validate(config: &Value, secrets: &Value) -> Result<(), Failure> {
    Settings::read(config, secrets).map(|_| ())
}

fn payload(mail: &Mail<'_>) -> Result<Vec<u8>, Failure> {
    if mail.to.is_empty() || mail.to.iter().any(String::is_empty) {
        return Err(Failure::permanent(
            "Azure email requires envelope recipients",
        ));
    }
    let mut source = mail.structured("azure");
    let mut content = json!({ "subject": source["subject"].take() });
    for (input, output) in [("text", "plainText"), ("html", "html")] {
        if let Some(value) = source.get_mut(input) {
            content[output] = value.take();
        }
    }
    let mut recipients = json!({});
    for field in ["to", "cc", "bcc"] {
        if let Some(addresses) = source[field].as_array() {
            recipients[field] = Value::Array(
                addresses
                    .iter()
                    .map(|address| json!({"address":address}))
                    .collect(),
            );
        }
    }
    let sender = if mail.from.is_empty() {
        source["from"].as_str().unwrap_or(mail.from_fallback)
    } else {
        mail.from
    };
    let mut result =
        json!({ "senderAddress": sender, "content": content, "recipients": recipients });
    if let Some(reply_to) = source["replyTo"].as_str() {
        result["replyTo"] = json!([{ "address": reply_to }]);
    }
    if let Some(headers) = source.get_mut("headers") {
        result["headers"] = headers.take();
    }
    if let Some(attachments) = source["attachments"].as_array_mut() {
        result["attachments"] = Value::Array(attachments.iter_mut().map(|a| {
            let mut out = json!({ "name": a["filename"].take(), "contentType": a["type"].take(), "contentInBase64": a["content"].take() });
            if let Some(cid) = a.get_mut("contentId") {
                out["contentId"] = cid.take();
            }
            out
        }).collect());
    }
    Ok(result.to_string().into_bytes())
}

async fn submit(client: &Client, request: Request, operation: Uuid) -> Outcome {
    let response = client
        .execute(request)
        .await
        .map_err(|_| Failure::temporary("Azure email request failed"))?;
    let status = response.status().as_u16();
    if status != 202 {
        return Err(Failure::http(status));
    }
    // Azure accepts the client-supplied Operation-Id. Once 202 headers arrive,
    // a stalled response body or status endpoint must never trigger another send.
    Ok(Accepted {
        status,
        message_id: Some(operation.to_string()),
    })
}

pub(crate) async fn deliver(
    client: &Client,
    config: &Value,
    secrets: &Value,
    mail: &Mail<'_>,
) -> Outcome {
    let settings = Settings::read(config, secrets)?;
    let operation = Uuid::new_v4();
    let request = settings.sign(client, payload(mail)?, Utc::now(), operation)?;
    match submit(client, request, operation).await {
        // Default ACS resources allow 50 recipients. Permit accounts with a
        // raised quota to submit directly; otherwise the host queues each recipient.
        Err(e) if e.status_code == Some(400) && mail.to.len() > 50 => Err(Failure::temporary(
            "Azure rejected the large recipient list",
        )),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode, Uri},
        routing::post,
    };
    use tokio::net::TcpListener;

    const ENDPOINT: &str = "https://resource.communication.azure.com/";
    const RAW: &[u8] = b"From: author@example.org\r\nTo: visible@example.org\r\nCc: copy@example.org\r\nBcc: previously@example.org\r\nReply-To: reply@example.org\r\nSubject: fixture\r\nX-Test: kept\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=parts\r\n\r\n--parts\r\nContent-Type: text/html\r\n\r\n<img src=\"cid:logo\">\r\n--parts\r\nContent-Type: image/png; name=logo.png\r\nContent-ID: <logo>\r\nContent-Disposition: inline; filename=logo.png\r\nContent-Transfer-Encoding: base64\r\n\r\n//4=\r\n--parts--\r\n";

    fn settings() -> Settings {
        Settings::read(
            &json!({"ENDPOINT":ENDPOINT}),
            &json!({"ACCESS_KEY":"c2FtcGxlLWF6dXJlLWZpeHR1cmU="}),
        )
        .unwrap()
    }

    fn fixed_time() -> DateTime<Utc> {
        "2025-01-02T03:04:05Z".parse().unwrap()
    }

    #[test]
    fn signature_matches_independent_hmac_for_exact_path_and_bytes() {
        // Computed independently with Python hashlib.sha256 and hmac.digest.
        let request = settings()
            .sign(
                &Client::new(),
                br#"{"fixture":"mailbridge"}"#.to_vec(),
                fixed_time(),
                Uuid::nil(),
            )
            .unwrap();
        assert_eq!(
            request.headers()[header::AUTHORIZATION],
            "HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature=NSDol+wvEUOMcbruVTLA2cbHugPykLOV8AGimJA5zHI="
        );
        assert_eq!(
            request.headers()["x-ms-content-sha256"],
            "vU9dZ9OGoBK+cupsUIdXx/ZRmQ/QRzXTcklUpl1Qelc="
        );
        assert_eq!(
            request.headers()["x-ms-date"],
            "Thu, 02 Jan 2025 03:04:05 GMT"
        );
        assert_eq!(
            request.url().as_str(),
            "https://resource.communication.azure.com/emails:send?api-version=2025-09-01"
        );
    }

    #[test]
    fn credentials_and_resource_origin_are_validated_before_sending() {
        let secrets = json!({"ACCESS_KEY":"Zml4dHVyZQ=="});
        for endpoint in [
            "http://resource.communication.azure.com",
            "https://localhost",
            "https://communication.azure.com",
            "https://resource.communication.azure.com.example.org",
            "https://user@resource.communication.azure.com",
            "https://resource.communication.azure.com:8080",
            "https://resource.communication.azure.com/path",
            "https://resource.communication.azure.com/?k=v",
            "https://resource.communication.azure.com/#fragment",
            "https://example.org",
        ] {
            assert!(
                validate(&json!({"ENDPOINT":endpoint}), &secrets).is_err(),
                "{endpoint}"
            );
        }
        assert!(
            validate(
                &json!({"ENDPOINT":ENDPOINT}),
                &json!({"ACCESS_KEY":"invalid!"})
            )
            .is_err()
        );
        assert!(
            validate(
                &json!({"ENDPOINT":"https://example.westus.communications.azure.com"}),
                &secrets
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn preserves_blind_envelope_and_inline_mime_and_stops_on_azure_acceptance() {
        let app = Router::new().route("/emails:send", post(|uri: Uri, headers: HeaderMap, Json(body): Json<Value>| async move {
            assert_eq!(uri.query(), Some("api-version=2025-09-01"));
            assert_eq!(headers[header::HOST], "resource.communication.azure.com");
            assert_eq!(headers["operation-id"], Uuid::nil().to_string());
            assert!(headers[header::AUTHORIZATION].to_str().unwrap().starts_with("HMAC-SHA256 SignedHeaders="));
            assert_eq!(body["recipients"], json!({"bcc":[{"address":"blind@example.org"}]}));
            assert_eq!(body["replyTo"], json!([{"address":"reply@example.org"}]));
            assert_eq!(body["headers"]["x-test"], "kept");
            assert_eq!(body["content"]["subject"], "fixture");
            assert!(body["content"]["html"].as_str().unwrap().contains("cid:logo"));
            assert_eq!(body["attachments"], json!([{"name":"logo.png","contentInBase64":"//4=","contentType":"image/png","contentId":"logo"}]));
            let (status, text) = match body["senderAddress"].as_str().unwrap() {
                "bounce@example.org" => (StatusCode::ACCEPTED, r#"{"status":"Running","id":"00000000-0000-0000-0000-000000000000"}"#),
                "empty@example.org" => (StatusCode::ACCEPTED, ""),
                "busy@example.org" => (StatusCode::TOO_MANY_REQUESTS, ""),
                _ => (StatusCode::BAD_REQUEST, ""),
            };
            (status, [("operation-location", "https://unused.example.org/")], text)
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::new();
        let to = vec!["blind@example.org".into()];
        for sender in [
            "bounce@example.org",
            "empty@example.org",
            "busy@example.org",
            "invalid@example.org",
        ] {
            let mail = Mail {
                from: sender,
                to: &to,
                raw: RAW,
                relay_hostname: "bridge.example.org",
                inject_headers: false,
                from_fallback: "fallback@example.org",
            };
            let mut request = settings()
                .sign(&client, payload(&mail).unwrap(), fixed_time(), Uuid::nil())
                .unwrap();
            *request.url_mut() = format!("http://{address}{SEND_PATH}").parse().unwrap();
            let outcome = submit(&client, request, Uuid::nil()).await;
            match sender {
                "bounce@example.org" => {
                    let accepted = outcome.unwrap();
                    assert_eq!(accepted.status, 202);
                    assert_eq!(
                        accepted.message_id.as_deref(),
                        Some("00000000-0000-0000-0000-000000000000")
                    );
                }
                "empty@example.org" => assert_eq!(
                    outcome.unwrap().message_id.unwrap(),
                    Uuid::nil().to_string()
                ),
                "busy@example.org" => assert!(!outcome.unwrap_err().permanent),
                _ => assert!(outcome.unwrap_err().permanent),
            }
        }
        server.abort();
    }
}
