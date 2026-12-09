//! SendGrid v3 Mail Send. A personalization must always have a visible To.
use crate::{Accepted, Failure, Mail, Outcome, message_id};
use reqwest::Client;
use serde_json::{Value, json};

const ENDPOINT: &str = "https://api.sendgrid.com/v3/mail/send";

pub(crate) async fn deliver(
    client: &Client,
    _config: &Value,
    secrets: &Value,
    mail: &Mail<'_>,
) -> Outcome {
    let key = secrets["API_KEY"]
        .as_str()
        .ok_or_else(|| Failure::temporary("Missing SendGrid API key"))?;
    submit(client, ENDPOINT, key, mail).await
}

async fn submit(client: &Client, url: &str, key: &str, mail: &Mail<'_>) -> Outcome {
    if mail.to.len() > 1000 {
        return Err(Failure::temporary(
            "SendGrid recipient limit requires per-recipient delivery",
        ));
    }
    let body = payload(mail.structured("sendgrid"))?;
    let response = client
        .post(url)
        .bearer_auth(key)
        .json(&body)
        .send()
        .await
        .map_err(|_| Failure::temporary("SendGrid request failed"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(Failure::http(status.as_u16()));
    }
    let id = response
        .headers()
        .get("x-message-id")
        .and_then(|v| v.to_str().ok());
    Ok(Accepted {
        status: status.as_u16(),
        message_id: message_id(id),
    })
}

fn personalizations(message: &Value) -> Result<Value, Failure> {
    let recipients = |key: &str| -> Vec<Value> {
        message[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|email| json!({"email":email}))
            .collect()
    };
    let mut to = recipients("to");
    let mut cc = recipients("cc");
    let bcc = recipients("bcc");
    if to.is_empty() {
        if !cc.is_empty() {
            to.push(cc.remove(0));
        } else if !bcc.is_empty() {
            // Each blind recipient sees only their own address in their own copy.
            return Ok(Value::Array(
                bcc.into_iter().map(|email| json!({"to":[email]})).collect(),
            ));
        } else {
            return Err(Failure::permanent("Missing envelope recipients"));
        }
    }
    let mut envelope = json!({"to":to});
    if !cc.is_empty() {
        envelope["cc"] = cc.into();
    }
    if !bcc.is_empty() {
        envelope["bcc"] = bcc.into();
    }
    Ok(json!([envelope]))
}

fn payload(mut message: Value) -> Result<Value, Failure> {
    let envelopes = personalizations(&message)?;
    let mut content = Vec::new();
    for (key, kind) in [("text", "text/plain"), ("html", "text/html")] {
        if let Some(part) = message.get_mut(key) {
            let mut section = json!({"type": kind});
            section["value"] = part.take();
            content.push(section);
        }
    }
    let mut body = json!({
        "from": {"email": message["from"].take()},
        "subject": message["subject"].take(),
    });
    body["personalizations"] = envelopes;
    body["content"] = Value::Array(content);
    if let Some(reply) = message.get_mut("replyTo") {
        body["reply_to"] = json!({"email":reply.take()});
    }
    if let Some(Value::Object(mut headers)) = message.get_mut("headers").map(Value::take) {
        // The shared MIME renderer forwards threading and X- headers. Drop
        // SendGrid's reserved headers and the legacy SMTP control header.
        headers.retain(|name, _| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "x-sg-id" | "x-sg-eid" | "x-smtpapi"
            )
        });
        if !headers.is_empty() {
            body["headers"] = Value::Object(headers);
        }
    }
    if let Some(Value::Array(mut attachments)) = message.get_mut("attachments").map(Value::take) {
        for part in attachments.iter_mut().filter_map(Value::as_object_mut) {
            if let Some(id) = part.remove("contentId") {
                part.insert("content_id".into(), id);
            }
            let disposition = match part.get("disposition").and_then(Value::as_str) {
                Some(value) if value.eq_ignore_ascii_case("inline") => "inline",
                _ => "attachment",
            };
            part.insert("disposition".into(), json!(disposition));
        }
        body["attachments"] = Value::Array(attachments);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        routing::post,
    };

    async fn accept(
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> impl axum::response::IntoResponse {
        assert_eq!(headers["authorization"], "Bearer test-key");
        assert_eq!(
            body["personalizations"],
            json!([{
                "to":[{"email":"to@example.test"}], "cc":[{"email":"copy@example.test"}], "bcc":[{"email":"blind@example.test"}]
            }])
        );
        assert_eq!(body["from"], json!({"email":"sender@example.test"}));
        assert_eq!(body["reply_to"], json!({"email":"reply@example.test"}));
        assert_eq!(body["subject"], "A message");
        assert_eq!(
            body["content"],
            json!([{"type":"text/plain","value":"hello"}])
        );
        assert_eq!(body["headers"]["x-trace"], "fixture");
        assert_eq!(body["headers"]["X-Mailbridge-Relay"], "smtp-to-sendgrid");
        assert!(body["headers"].get("x-sg-id").is_none());
        assert!(body["headers"].get("x-smtpapi").is_none());
        assert_eq!(
            body["attachments"],
            json!([{
                "content": "AAH/", "filename": "data.bin",
                "type": "application/octet-stream", "disposition": "attachment"
            }])
        );
        assert!(!body.to_string().contains("old@example.test"));
        (StatusCode::ACCEPTED, [("X-Message-Id", "sg-id")])
    }

    #[tokio::test]
    async fn posts_authorized_envelope_and_handles_provider_responses() {
        let app = Router::new().route("/v3/mail/send", post(accept)).route(
            "/invalid",
            post(|| async { (StatusCode::BAD_REQUEST, "sensitive upstream details") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mail = Mail {
            from: "sender@example.test",
            to: &[
                "blind@example.test".into(),
                "copy@example.test".into(),
                "to@example.test".into(),
            ],
            raw: concat!(
                "To: to@example.test, old@example.test\r\n",
                "Cc: copy@example.test\r\n",
                "Subject: A message\r\n",
                "Reply-To: reply@example.test\r\n",
                "X-Trace: fixture\r\n",
                "X-SG-Id: reserved\r\n",
                "X-SMTPAPI: forbidden\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/mixed; boundary=x\r\n",
                "\r\n",
                "--x\r\n",
                "Content-Type: text/plain\r\n",
                "\r\n",
                "hello\r\n",
                "--x\r\n",
                "Content-Type: application/octet-stream\r\n",
                "Content-Disposition: attachment; filename=data.bin\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "AAH/\r\n",
                "--x--\r\n",
            )
            .as_bytes(),
            relay_hostname: "relay.test",
            inject_headers: true,
            from_fallback: "fallback@example.test",
        };
        let client = Client::new();
        let receipt = submit(&client, &format!("{url}/v3/mail/send"), "test-key", &mail)
            .await
            .unwrap();
        assert_eq!(receipt.status, 202);
        assert_eq!(receipt.message_id.as_deref(), Some("sg-id"));
        let failure = submit(&client, &format!("{url}/invalid"), "test-key", &mail)
            .await
            .unwrap_err();
        assert_eq!(failure.status_code, Some(400));
        assert!(failure.permanent);
        assert!(!failure.message.contains("sensitive"));
        server.abort();
    }

    #[test]
    fn all_blind_envelope_gets_private_personalizations_in_one_request() {
        let body =
            payload(json!({"bcc":["a@example.test","b@example.test"],"text":"hello"})).unwrap();
        assert_eq!(
            body["personalizations"],
            json!([
                {"to":[{"email":"a@example.test"}]}, {"to":[{"email":"b@example.test"}]}
            ])
        );
    }
}
