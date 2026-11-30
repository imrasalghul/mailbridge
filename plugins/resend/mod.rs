//! Resend's JSON API addresses each submission using its to/cc/bcc fields.
use crate::{Accepted, Failure, Mail, Outcome, message_id, response_json};
use reqwest::Client;
use serde_json::{Value, json};

const ENDPOINT: &str = "https://api.resend.com/emails";

pub(crate) async fn deliver(
    client: &Client,
    _config: &Value,
    secrets: &Value,
    mail: &Mail<'_>,
) -> Outcome {
    let key = secrets["API_KEY"]
        .as_str()
        .ok_or_else(|| Failure::temporary("Missing Resend API key"))?;
    submit(client, ENDPOINT, key, mail).await
}

async fn submit(client: &Client, url: &str, key: &str, mail: &Mail<'_>) -> Outcome {
    if mail.to.len() > 50 {
        return Err(Failure::temporary(
            "Resend recipient limit requires per-recipient delivery",
        ));
    }
    let body = payload(mail.structured("resend"))?;
    let response = client
        .post(url)
        .bearer_auth(key)
        .json(&body)
        .send()
        .await
        .map_err(|_| Failure::temporary("Resend request failed"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(Failure::http(status.as_u16()));
    }
    let receipt = response_json(response).await;
    Ok(Accepted {
        status: status.as_u16(),
        message_id: message_id(receipt["id"].as_str()),
    })
}

fn payload(mut message: Value) -> Result<Value, Failure> {
    let fields = message
        .as_object_mut()
        .ok_or_else(|| Failure::permanent("Invalid structured message"))?;
    if !fields.contains_key("to") {
        if let Some(Value::Array(mut cc)) = fields.remove("cc")
            && !cc.is_empty()
        {
            fields.insert("to".into(), json!([cc.remove(0)]));
            if !cc.is_empty() {
                fields.insert("cc".into(), Value::Array(cc));
            }
        } else {
            // Resend requires a visible To. A separate queued attempt for each blind
            // recipient can safely use that recipient's own address as its To.
            match fields.remove("bcc") {
                Some(Value::Array(blind)) if blind.len() == 1 => {
                    fields.insert("to".into(), Value::Array(blind));
                }
                Some(Value::Array(blind)) if blind.len() > 1 => {
                    return Err(Failure::temporary(
                        "Resend blind recipients require per-recipient delivery",
                    ));
                }
                _ => return Err(Failure::permanent("Missing envelope recipients")),
            }
        }
    }
    if let Some(reply) = fields.remove("replyTo") {
        fields.insert("reply_to".into(), reply);
    }
    if let Some(attachments) = fields.get_mut("attachments").and_then(Value::as_array_mut) {
        for part in attachments.iter_mut().filter_map(Value::as_object_mut) {
            if let Some(kind) = part.remove("type") {
                part.insert("content_type".into(), kind);
            }
            if let Some(id) = part.remove("contentId") {
                part.insert("content_id".into(), id);
            }
            // The API infers inline disposition from content_id.
            part.remove("disposition");
        }
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        routing::post,
    };

    async fn accept(headers: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
        assert_eq!(headers["authorization"], "Bearer test-key");
        assert_eq!(body["to"], json!(["blind@example.test"]));
        assert!(body.get("cc").is_none() && body.get("bcc").is_none());
        assert!(!body.to_string().contains("old@example.test"));
        assert_eq!(body["reply_to"], "reply@example.test");
        assert_eq!(body["headers"]["In-Reply-To"], "<root@example.test>");
        assert_eq!(body["headers"]["X-Mailbridge-Relay"], "smtp-to-resend");
        assert!(body["html"].as_str().unwrap().contains("cid:logo"));
        assert_eq!(
            body["attachments"],
            json!([{
                "filename": "logo.png", "content": "AQID",
                "content_type": "image/png", "content_id": "logo"
            }])
        );
        Json(json!({"id":"resend-id"}))
    }

    #[tokio::test]
    async fn posts_blind_retry_with_inline_attachment_and_handles_provider_responses() {
        let app = Router::new()
            .route("/emails", post(accept))
            .route(
                "/rate-limited",
                post(|| async { (StatusCode::TOO_MANY_REQUESTS, "sensitive upstream details") }),
            )
            .route(
                "/unreadable-receipt",
                post(|| async { "malformed receipt" }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mail = Mail {
            from: "sender@example.test",
            to: &["blind@example.test".into()],
            raw: concat!(
                "To: old@example.test\r\n",
                "Reply-To: reply@example.test\r\n",
                "In-Reply-To: <root@example.test>\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/related; boundary=x\r\n",
                "\r\n",
                "--x\r\n",
                "Content-Type: text/html\r\n",
                "\r\n",
                "<img src=\"cid:logo\">\r\n",
                "--x\r\n",
                "Content-Type: image/png\r\n",
                "Content-Disposition: inline; filename=logo.png\r\n",
                "Content-ID: <logo>\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "AQID\r\n",
                "--x--\r\n",
            )
            .as_bytes(),
            relay_hostname: "relay.test",
            inject_headers: true,
            from_fallback: "fallback@example.test",
        };
        let client = Client::new();
        let receipt = submit(&client, &format!("{url}/emails"), "test-key", &mail)
            .await
            .unwrap();
        assert_eq!(receipt.status, 200);
        assert_eq!(receipt.message_id.as_deref(), Some("resend-id"));
        let failure = submit(&client, &format!("{url}/rate-limited"), "test-key", &mail)
            .await
            .unwrap_err();
        assert_eq!(failure.status_code, Some(429));
        assert!(!failure.permanent);
        assert!(!failure.message.contains("sensitive"));
        let accepted = submit(
            &client,
            &format!("{url}/unreadable-receipt"),
            "test-key",
            &mail,
        )
        .await
        .unwrap();
        assert_eq!(accepted.status, 200);
        assert!(accepted.message_id.is_none());
        server.abort();
    }

    #[test]
    fn defers_multi_blind_mail_for_individual_queue_retries() {
        let error = payload(json!({"bcc":["a@example.test","b@example.test"]})).unwrap_err();
        assert!(!error.permanent);
    }

    #[test]
    fn promotes_visible_cc_before_blind_recipients() {
        let body = payload(
            json!({"cc":["copy@example.test","other@example.test"],"bcc":["blind@example.test"]}),
        )
        .unwrap();
        assert_eq!(body["to"], json!(["copy@example.test"]));
        assert_eq!(body["cc"], json!(["other@example.test"]));
        assert_eq!(body["bcc"], json!(["blind@example.test"]));
    }
}
