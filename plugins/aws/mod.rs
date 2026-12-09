//! SES v2 SendEmail with raw MIME and an explicit SMTP envelope.
use crate::{Accepted, Failure, Mail, Outcome, message_id, response_json};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use reqwest::{Client, Request, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SEND_PATH: &str = "/v2/email/outbound-emails";

struct Settings<'a> {
    region: &'a str,
    domain: &'static str,
    access_key: &'a str,
    secret_key: &'a str,
    token: Option<&'a str>,
}

impl<'a> Settings<'a> {
    fn read(config: &'a Value, secrets: &'a Value) -> Result<Self, Failure> {
        let region = config["REGION"].as_str().unwrap_or_default();
        // SES API endpoints from AWS's General Reference and SDK endpoint metadata.
        let domain = match region {
            "us-east-1" | "us-east-2" | "us-west-1" | "us-west-2" | "af-south-1" | "ap-east-2"
            | "ap-northeast-1" | "ap-northeast-2" | "ap-northeast-3" | "ap-south-1"
            | "ap-south-2" | "ap-southeast-1" | "ap-southeast-2" | "ap-southeast-3"
            | "ap-southeast-4" | "ap-southeast-5" | "ap-southeast-6" | "ap-southeast-7"
            | "ca-central-1" | "ca-west-1" | "eu-central-1" | "eu-central-2" | "eu-north-1"
            | "eu-south-1" | "eu-south-2" | "eu-west-1" | "eu-west-2" | "eu-west-3"
            | "il-central-1" | "me-central-1" | "me-south-1" | "mx-central-1" | "sa-east-1"
            | "us-gov-east-1" | "us-gov-west-1" => "amazonaws.com",
            "eusc-de-east-1" => "amazonaws.eu",
            _ => {
                return Err(Failure::temporary(
                    "AWS REGION must identify a supported SES region",
                ));
            }
        };
        let access_key = secrets["ACCESS_KEY_ID"]
            .as_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
            .ok_or_else(|| Failure::temporary("AWS ACCESS_KEY_ID is missing or invalid"))?;
        let secret_key = secrets["SECRET_ACCESS_KEY"]
            .as_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| Failure::temporary("AWS SECRET_ACCESS_KEY is missing or invalid"))?;
        let token = match secrets.get("SESSION_TOKEN").and_then(Value::as_str) {
            Some("") | None => None,
            Some(s) if s.bytes().all(|b| b.is_ascii_graphic()) => Some(s),
            _ => return Err(Failure::temporary("AWS SESSION_TOKEN is invalid")),
        };
        Ok(Self {
            region,
            domain,
            access_key,
            secret_key,
            token,
        })
    }

    fn sign(&self, client: &Client, body: Vec<u8>, now: DateTime<Utc>) -> Result<Request, Failure> {
        let host = format!("email.{}.{}", self.region, self.domain);
        let timestamp = now.format("%Y%m%dT%H%M%SZ");
        let day = now.format("%Y%m%d").to_string();
        let mut headers =
            format!("content-type:application/json\nhost:{host}\nx-amz-date:{timestamp}\n");
        let mut names = String::from("content-type;host;x-amz-date");
        if let Some(token) = self.token {
            headers.push_str(&format!("x-amz-security-token:{token}\n"));
            names.push_str(";x-amz-security-token");
        }

        let digest = hex::encode(Sha256::digest(&body));
        let canonical = format!("POST\n{SEND_PATH}\n\n{headers}\n{names}\n{digest}");
        let scope = format!("{day}/{}/ses/aws4_request", self.region);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical))
        );
        let day_key = hmac(format!("AWS4{}", self.secret_key).as_bytes(), &day);
        let region_key = hmac(&day_key, self.region);
        let service_key = hmac(&region_key, "ses");
        let signing_key = hmac(&service_key, "aws4_request");
        let signature = hex::encode(hmac(&signing_key, &to_sign));
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
            self.access_key
        );

        let mut request = client
            .post(format!("https://{host}{SEND_PATH}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::HOST, host)
            .header("x-amz-date", timestamp.to_string())
            .header(header::AUTHORIZATION, auth)
            .body(body);
        if let Some(token) = self.token {
            request = request.header("x-amz-security-token", token);
        }
        request
            .build()
            .map_err(|_| Failure::temporary("unable to construct AWS SES request"))
    }
}

fn hmac(key: &[u8], value: &str) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(value.as_bytes());
    mac.finalize().into_bytes().into()
}

pub(crate) fn validate(config: &Value, secrets: &Value) -> Result<(), Failure> {
    Settings::read(config, secrets).map(|_| ())
}

fn raw_message(mail: &Mail<'_>, now: DateTime<Utc>) -> Result<Vec<u8>, Failure> {
    let mut out = Vec::with_capacity(mail.raw.len());
    if mail.inject_headers {
        if mail.relay_hostname.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(Failure::temporary("invalid relay hostname"));
        }
        let timestamp = now.to_rfc3339_opts(SecondsFormat::Millis, true);
        out.extend_from_slice(format!("X-Mailbridge-Relay: smtp-to-aws\r\nX-Mailbridge-Timestamp: {timestamp}\r\nX-Mailbridge-Received-Hop: by {} with smtp-to-aws\r\n", mail.relay_hostname).as_bytes());
    }
    // Retain the original visible headers and MIME bytes, stripping only blind headers
    // (including continuations). The HTTP destination controls actual delivery.
    let mut skip = false;
    let mut rest = mail.raw;
    while let Some(end) = rest.iter().position(|&b| b == b'\n') {
        let (line, tail) = rest.split_at(end + 1);
        let name_value = line[..end].strip_suffix(b"\r").unwrap_or(&line[..end]);
        if name_value.is_empty() {
            out.extend_from_slice(rest);
            return Ok(out);
        }
        if name_value.contains(&b'\r') {
            return Err(Failure::permanent("invalid raw email header line ending"));
        }
        if !matches!(name_value.first(), Some(b' ' | b'\t')) {
            skip = name_value
                .iter()
                .position(|&b| b == b':')
                .is_some_and(|colon| {
                    let name = name_value[..colon].trim_ascii_end();
                    name.eq_ignore_ascii_case(b"Bcc") || name.eq_ignore_ascii_case(b"Resent-Bcc")
                });
        }
        if !skip {
            out.extend_from_slice(line);
        }
        rest = tail;
    }
    Err(Failure::permanent(
        "raw email needs a header and body separator",
    ))
}

fn payload(mail: &Mail<'_>, now: DateTime<Utc>) -> Result<Vec<u8>, Failure> {
    if mail.to.is_empty() || mail.to.iter().any(String::is_empty) {
        return Err(Failure::permanent("AWS SES requires envelope recipients"));
    }
    // A temporary result queues individual envelope recipients without partial sends.
    if mail.to.len() > 50 {
        return Err(Failure::temporary(
            "AWS SES accepts at most 50 recipients per request",
        ));
    }
    let mut body = json!({
        "Content": { "Raw": { "Data": STANDARD.encode(raw_message(mail, now)?) } },
        "Destination": { "BccAddresses": mail.to }
    });
    if !mail.from.is_empty() {
        body["FromEmailAddress"] = json!(mail.from);
    }
    Ok(body.to_string().into_bytes())
}

async fn submit(client: &Client, request: Request) -> Outcome {
    let response = client
        .execute(request)
        .await
        .map_err(|_| Failure::temporary("AWS SES request failed"))?;
    let status = response.status().as_u16();
    let header_code = response
        .headers()
        .get("x-amzn-errortype")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = response_json(response).await;
    if status == 200 {
        return Ok(Accepted {
            status,
            message_id: message_id(body["MessageId"].as_str()),
        });
    }
    // AWS REST-JSON can report account/configuration and rate failures as 400.
    let code = header_code
        .as_deref()
        .or_else(|| body["__type"].as_str())
        .or_else(|| body["code"].as_str());
    let code = code
        .and_then(|s| s.rsplit('#').next())
        .and_then(|s| s.split(':').next());
    if status == 400
        && matches!(
            code,
            Some(
                "AccountSuspendedException"
                    | "MailFromDomainNotVerifiedException"
                    | "LimitExceededException"
                    | "SendingPausedException"
                    | "Throttling"
                    | "ThrottlingException"
                    | "TooManyRequestsException"
                    | "ExpiredTokenException"
                    | "ExpiredToken"
                    | "RequestExpired"
                    | "UnrecognizedClientException"
                    | "InvalidClientTokenId"
                    | "RequestTimeout"
                    | "RequestTimeoutException"
            )
        )
    {
        return Err(Failure::temporary(
            "AWS SES configuration, authentication or capacity unavailable",
        ));
    }
    Err(Failure::http(status))
}

pub(crate) async fn deliver(
    client: &Client,
    config: &Value,
    secrets: &Value,
    mail: &Mail<'_>,
) -> Outcome {
    let settings = Settings::read(config, secrets)?;
    let now = Utc::now();
    let request = settings.sign(client, payload(mail, now)?, now)?;
    submit(client, request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        routing::post,
    };
    use tokio::net::TcpListener;

    const RAW: &[u8] = b"From: author@example.org\r\nTo: public@example.org\r\nCc: copy@example.org\r\nbCc: removed@example.org,\r\n other@example.org\r\nResent-Bcc: old@example.org\r\nSubject: example\r\n\r\nBcc: keep this body line\r\n\xff";
    const SANITIZED: &[u8] = b"From: author@example.org\r\nTo: public@example.org\r\nCc: copy@example.org\r\nSubject: example\r\n\r\nBcc: keep this body line\r\n\xff";

    fn fixed_time() -> DateTime<Utc> {
        "2025-01-02T03:04:05Z".parse().unwrap()
    }

    fn mail(to: &[String]) -> Mail<'_> {
        Mail {
            raw: RAW,
            from: "bounce@example.org",
            to,
            relay_hostname: "bridge.example.org",
            from_fallback: "fallback@example.org",
            inject_headers: false,
        }
    }

    #[test]
    fn signature_matches_botocore_with_long_lived_and_temporary_credentials() {
        // Generated independently by botocore 1.44.15 SigV4Auth, with its clock fixed.
        let config = json!({"REGION":"us-east-1"});
        for (token, signature) in [
            (
                Value::Null,
                "ebfdf757bc8f3772a7cb8d8b45a8b4d6c0b62662c44866ea1822c87d3e3e4512",
            ),
            (
                json!("fixture-session"),
                "8b1ccb1bb2285b0967410cb1b2f78c5dd832efd52a97db186a728e1b70f26139",
            ),
        ] {
            let secrets = json!({"ACCESS_KEY_ID":"TESTONLY","SECRET_ACCESS_KEY":"sample-secret","SESSION_TOKEN":token});
            let request = Settings::read(&config, &secrets)
                .unwrap()
                .sign(
                    &Client::new(),
                    br#"{"fixture":"mailbridge"}"#.to_vec(),
                    fixed_time(),
                )
                .unwrap();
            let names = if token.is_null() {
                "content-type;host;x-amz-date"
            } else {
                "content-type;host;x-amz-date;x-amz-security-token"
            };
            assert_eq!(
                request.headers()[header::AUTHORIZATION],
                format!(
                    "AWS4-HMAC-SHA256 Credential=TESTONLY/20250102/us-east-1/ses/aws4_request, SignedHeaders={names}, Signature={signature}"
                )
            );
            assert_eq!(
                request
                    .headers()
                    .get("x-amz-security-token")
                    .and_then(|v| v.to_str().ok()),
                token.as_str()
            );
            assert_eq!(
                request.url().as_str(),
                "https://email.us-east-1.amazonaws.com/v2/email/outbound-emails"
            );
        }
    }

    #[test]
    fn invalid_regions_or_credentials_fail_before_sending() {
        let secrets = json!({"ACCESS_KEY_ID":"TESTONLY","SECRET_ACCESS_KEY":"sample-secret"});
        for region in ["", "us-west-999", "us-east-1.example.org", "us-east-1/path"] {
            assert!(validate(&json!({"REGION":region}), &secrets).is_err());
        }
        assert!(
            validate(
                &json!({"REGION":"us-east-1"}),
                &json!({"ACCESS_KEY_ID":"TESTONLY"})
            )
            .is_err()
        );
    }

    #[test]
    fn raw_mime_strips_only_outer_blind_fields_and_rejects_invalid_headers() {
        let to = vec!["blind@example.org".to_string()];
        let mut message = mail(&to);
        assert_eq!(raw_message(&message, fixed_time()).unwrap(), SANITIZED);
        message.raw =
            b"bCc : one@example.org\n\tcontinued\nBcc: two@example.org\nSubject: x\n\n\r\xff";
        assert_eq!(
            raw_message(&message, fixed_time()).unwrap(),
            b"Subject: x\n\n\r\xff"
        );
        message.raw = b"Subject: hello\rBcc: hidden@example.org\r\n\r\n";
        assert!(raw_message(&message, fixed_time()).is_err());
        message.raw = b"Subject: x\n";
        assert!(raw_message(&message, fixed_time()).is_err());
        message.raw = RAW;
        message.inject_headers = true;
        let raw = raw_message(&message, fixed_time()).unwrap();
        assert!(raw.starts_with(b"X-Mailbridge-Relay: smtp-to-aws\r\n"));
        assert!(raw.ends_with(SANITIZED));
    }

    #[test]
    fn oversized_ses_envelope_queues_individual_retries() {
        let recipients: Vec<_> = (0..51).map(|n| format!("mail{n}@example.org")).collect();
        assert!(
            !payload(&mail(&recipients), fixed_time())
                .unwrap_err()
                .permanent
        );
        assert!(payload(&mail(&recipients[..50]), fixed_time()).is_ok());
    }

    #[tokio::test]
    async fn sends_only_current_envelope_and_maps_ses_responses() {
        let app = Router::new().route(
            SEND_PATH,
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                assert_eq!(headers[header::HOST], "email.us-east-1.amazonaws.com");
                assert_eq!(headers["x-amz-date"], "20250102T030405Z");
                assert!(
                    headers[header::AUTHORIZATION]
                        .to_str()
                        .unwrap()
                        .contains("20250102/us-east-1/ses/aws4_request")
                );
                assert_eq!(
                    STANDARD
                        .decode(body["Content"]["Raw"]["Data"].as_str().unwrap())
                        .unwrap(),
                    SANITIZED
                );
                assert_eq!(
                    body["Destination"],
                    json!({"BccAddresses":["blind@example.org"]})
                );
                let (status, response) = match body["FromEmailAddress"].as_str().unwrap() {
                    "bounce@example.org" => (StatusCode::OK, json!({"MessageId":"aws-accepted"})),
                    "busy@example.org" => (
                        StatusCode::BAD_REQUEST,
                        json!({"__type":"ses#SendingPausedException"}),
                    ),
                    _ => (StatusCode::BAD_REQUEST, json!({"__type":"MessageRejected"})),
                };
                (status, Json(response))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = json!({"REGION":"us-east-1"});
        let secrets = json!({"ACCESS_KEY_ID":"TESTONLY","SECRET_ACCESS_KEY":"sample-secret"});
        let settings = Settings::read(&config, &secrets).unwrap();
        let to = vec!["blind@example.org".to_string()];
        let client = Client::new();
        for sender in [
            "bounce@example.org",
            "busy@example.org",
            "invalid@example.org",
        ] {
            let mut mail = mail(&to);
            mail.from = sender;
            let mut request = settings
                .sign(&client, payload(&mail, fixed_time()).unwrap(), fixed_time())
                .unwrap();
            *request.url_mut() = format!("http://{address}{SEND_PATH}").parse().unwrap();
            let outcome = submit(&client, request).await;
            match sender {
                "bounce@example.org" => {
                    let accepted = outcome.unwrap();
                    assert_eq!(accepted.status, 200);
                    assert_eq!(accepted.message_id.as_deref(), Some("aws-accepted"));
                }
                "busy@example.org" => assert!(!outcome.unwrap_err().permanent),
                _ => assert!(outcome.unwrap_err().permanent),
            }
        }
        server.abort();
    }
}
