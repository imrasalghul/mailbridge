//! Translate the SMTP envelope and MIME message into the outbound Worker API.
mod filename;

use crate::{TransportError, fallback_sender, flag, optional, setting};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{SecondsFormat, Utc};
use indexmap::IndexMap;
use mail_parser::{Address, HeaderName, Message, MessageParser, MimeHeaders, PartType};
use regex::Regex;
use reqwest::{Client, redirect::Policy};
use serde_json::{Map, Value, json};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::LazyLock,
    time::Duration,
};

/// Successful Worker response.
pub struct ProviderResult {
    pub status: u16,
    pub message_id: Option<String>,
}

/// Configured outbound Worker transport. URLs and credentials are never logged.
#[derive(Clone)]
pub struct Cloudflare {
    log: crate::TransportLog,
    client: Client,
    url: Option<String>,
    secret: Option<String>,
    hostname: String,
    inject: bool,
    fallback: String,
}

impl Cloudflare {
    /// Read the Worker configuration. Missing URL or secret are detected at delivery time.
    pub fn from_env(allow_redirects: bool) -> Result<Self, TransportError> {
        let client = crate::http_client_builder()?
            .timeout(Duration::from_secs(15))
            .redirect(if allow_redirects {
                Policy::limited(21)
            } else {
                Policy::none()
            })
            .build()
            .map_err(TransportError::temporary)?;
        Ok(Self {
            client,
            url: optional("CLOUDFLARE_SEND_WORKER_URL"),
            secret: optional("CLOUDFLARE_SEND_WEBHOOK_SECRET")
                .or_else(|| optional("WEBHOOK_SECRET")),
            hostname: setting("MAILBRIDGE_HOSTNAME", "mailbridge.example.com"),
            inject: flag("SMTP_RELAY_INJECT_HEADERS", true),
            fallback: fallback_sender(),
            log: crate::TransportLog::new("[Cloudflare]".into(), false),
        })
    }

    /// Submit only envelope recipients, preserving the privacy of per-recipient retries.
    pub async fn deliver(
        &self,
        from: &str,
        to: &[String],
        raw: &[u8],
    ) -> Result<ProviderResult, TransportError> {
        let url = self.url.as_ref().ok_or_else(|| {
            TransportError::temporary(
                "CLOUDFLARE_SEND_WORKER_URL is not configured for Cloudflare Email Service",
            )
        })?;
        let secret = self.secret.as_ref().ok_or_else(|| TransportError::temporary("CLOUDFLARE_SEND_WEBHOOK_SECRET or WEBHOOK_SECRET is not configured for Cloudflare Email Service"))?;
        let payload = self.payload(from, to, raw);
        self.log.event(|| format!("Prepared Worker Email Service payload from={} to={} hasHtml={} hasText={} attachmentCount={} customHeaderCount={}",
            payload["from"].as_str().unwrap_or_default(), to.join(","),payload.get("html").is_some(),payload.get("text").is_some(),
            payload["attachments"].as_array().map_or(0, Vec::len),payload["headers"].as_object().map_or(0, Map::len)));
        let failed = |status: Option<u16>, reason: &str| {
            self.log.event(|| {
                format!(
                    "Worker Email Service request failed status={} error={reason}",
                    status.map_or_else(|| "timeout".to_owned(), |s| s.to_string())
                )
            });
            worker_error(status, reason)
        };
        let reply = self
            .client
            .post(url)
            .header("X-Webhook-Secret", secret)
            .json(&payload)
            .send()
            .await
            .map_err(|e| failed(None, &e.without_url().to_string()))?;
        let status = reply.status();
        let bytes = reply
            .bytes()
            .await
            .map_err(|e| failed(None, &e.without_url().to_string()))?;
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if !status.is_success() {
            let default = format!("Request failed with status code {}", status.as_u16());
            let reason = body["error"]
                .as_str()
                .or_else(|| body["message"].as_str())
                .unwrap_or(&default);
            return Err(failed(Some(status.as_u16()), reason));
        }
        self.log.event(|| {
            format!(
                "Worker Email Service request accepted status={}{}",
                status.as_u16(),
                body["messageId"]
                    .as_str()
                    .map_or_else(String::new, |id| format!(" messageId={id}"))
            )
        });
        Ok(ProviderResult {
            status: status.as_u16(),
            message_id: body["messageId"]
                .as_str()
                .filter(|id| !id.is_empty())
                .map(str::to_owned),
        })
    }

    fn payload(&self, from: &str, to: &[String], raw: &[u8]) -> Value {
        RelayMime {
            provider: "cloudflare",
            hostname: &self.hostname,
            inject: self.inject,
            fallback: &self.fallback,
        }
        .payload(from, to, raw)
    }
}

/// Settings for translating an SMTP envelope and MIME body into provider fields.
pub struct RelayMime<'a> {
    pub provider: &'a str,
    pub hostname: &'a str,
    pub inject: bool,
    pub fallback: &'a str,
}

impl RelayMime<'_> {
    /// Limit every recipient field to the current SMTP transaction, including on retry.
    pub fn payload(&self, from: &str, to: &[String], raw: &[u8]) -> Value {
        let msg = MessageParser::default().parse(raw);
        let msg = msg.as_ref();
        let sender = msg
            .and_then(Message::from)
            .and_then(|from| match from {
                Address::List(list) => list.first(),
                // The first top-level entry may be a named group. Its members
                // are not the sender selected by the original message builder.
                Address::Group(groups) => groups
                    .first()
                    .filter(|group| group.name.is_none())?
                    .addresses
                    .first(),
            })
            .and_then(|addr| addr.address())
            .filter(|v| !v.is_empty())
            .map(header_mailbox)
            .unwrap_or_else(|| Cow::Borrowed(if from.is_empty() { self.fallback } else { from }));
        let subject = msg
            .into_iter()
            .flat_map(|m| m.header_values(HeaderName::Subject))
            .filter_map(|v| v.as_text())
            .find(|subject| !subject.is_empty())
            .unwrap_or("(no subject)");
        let mut data = json!({ "from": sender, "subject": subject });
        let mut remaining: IndexMap<String, &str> = to
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (s.to_lowercase(), s.as_str()))
            .collect();
        for (key, header) in [("to", HeaderName::To), ("cc", HeaderName::Cc)] {
            // mailparser exposes repeated To/Cc as an array instead of an AddressObject;
            // the JS builder therefore treats their envelope recipients as Bcc.
            let mut headers = msg
                .into_iter()
                .flat_map(|m| m.header_values(header.clone()));
            let addresses = headers
                .next()
                .and_then(|v| v.as_address())
                .filter(|_| headers.next().is_none());
            let visible: Vec<_> = addresses
                .into_iter()
                .flat_map(Address::iter)
                .filter_map(|a| {
                    remaining.shift_remove(&header_mailbox(a.address()?).to_lowercase())
                })
                .collect();
            if !visible.is_empty() {
                data[key] = json!(visible);
            }
        }
        if !remaining.is_empty() {
            data["bcc"] = json!(remaining.into_values().collect::<Vec<_>>());
        }
        if let Some(reply) = msg
            .and_then(|m| m.reply_to()?.first()?.address())
            .filter(|s| !s.is_empty())
        {
            data["replyTo"] = json!(header_mailbox(reply));
        }
        let mut headers = Map::new();
        if self.inject {
            headers.insert(
                "X-Mailbridge-Relay".into(),
                json!(format!("smtp-to-{}", self.provider)),
            );
            headers.insert(
                "X-Mailbridge-Timestamp".into(),
                json!(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
            );
            headers.insert(
                "X-Mailbridge-Received-Hop".into(),
                json!(format!(
                    "by {} with smtp-to-{}",
                    self.hostname, self.provider
                )),
            );
        }
        if let Some(message) = msg {
            copy_headers(message, &mut headers);
        }
        if !headers.is_empty() {
            data["headers"] = headers.into();
        }
        let mut text = String::new();
        let mut html = String::new();
        if let Some(message) = msg {
            let (plain, rich) = body_parts(message);
            text = plain;
            html = rich;
            let attachments = attachments(message);
            if !attachments.is_empty() {
                if self.provider == "cloudflare" {
                    html = inline_images(&html, &attachments);
                }
                data["attachments"] = Value::Array(attachments);
            }
        }
        if !text.is_empty() {
            data["text"] = json!(text);
        } else if html.is_empty() {
            data["text"] = json!("(empty message)");
        }
        if !html.is_empty() {
            data["html"] = json!(html);
        }
        data
    }
}

// mailparser exposes A-label domains in Unicode, as does the SMTP relay envelope.
fn header_mailbox(address: &str) -> Cow<'_, str> {
    if let Some((local, domain)) = address.rsplit_once('@')
        && domain.starts_with("xn--")
    {
        let (unicode, result) = idna::domain_to_unicode(domain);
        if result.is_ok() {
            return Cow::Owned(format!("{local}@{unicode}"));
        }
    }
    Cow::Borrowed(address)
}

fn worker_error(status: Option<u16>, reason: &str) -> TransportError {
    let label = status.map_or_else(|| "timeout".into(), |s| s.to_string());
    TransportError {
        message: format!("Cloudflare Email Service Worker error ({label}): {reason}"),
        status,
        permanent: matches!(status, Some(400 | 406 | 413 | 422)),
        code: None,
    }
}

fn format_id(s: &str) -> String {
    let mut result = String::new();
    if !s.starts_with('<') {
        result.push('<');
    }
    result.push_str(s);
    if !s.ends_with('>') {
        result.push('>');
    }
    result
}

fn copy_headers(msg: &Message<'_>, out: &mut Map<String, Value>) {
    let mut seen = HashSet::new();
    let mut refs = Vec::new();
    for (name, value) in msg.headers_raw() {
        let name = name.to_ascii_lowercase();
        let value = value
            .trim()
            .lines()
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(" ");
        if value.is_empty() {
            continue;
        }
        match name.as_str() {
            "in-reply-to" => {
                out.entry("In-Reply-To")
                    .or_insert_with(|| json!(format_id(&value)));
            }
            "references" => refs.extend(value.split_whitespace().map(format_id)),
            "x-priority" | "x-msmail-priority" => {}
            name if name.starts_with("x-") => {
                if seen.insert(name.to_string()) {
                    out.insert(
                        name.to_string(),
                        json!(value.chars().take(998).collect::<String>()),
                    );
                } else {
                    out.remove(name);
                }
            }
            _ => {}
        }
    }
    if !refs.is_empty() {
        out.insert("References".into(), json!(refs.join(" ")));
    }
}

fn attachments(msg: &Message<'_>) -> Vec<Value> {
    msg.parts.iter().filter(|part| is_attachment(part)).map(|part| {
        let filename = filename::attachment_name(msg, part);
        let mut kind = part.content_type().and_then(|t| t.subtype().map(|s| format!("{}/{s}", t.ctype()))).unwrap_or_else(|| "application/octet-stream".into());
        if kind == "application/octet-stream" && let Some(filename) = filename.as_deref() {
            kind = mime_guess::from_path(filename).first_or_octet_stream().essence_str().to_owned();
        }
        // A text attachment is transferred as bytes; charset decoding is only for bodies.
        let encoded = if matches!(part.body, PartType::Text(_) | PartType::Html(_)) {
            let raw = msg.raw_message().get(part.offset_body as usize..part.offset_end as usize).unwrap_or_default();
            let decoded = match part.encoding {
                mail_parser::Encoding::Base64 => mail_parser::decoders::base64::base64_decode(raw),
                mail_parser::Encoding::QuotedPrintable => mail_parser::decoders::quoted_printable::quoted_printable_decode(raw),
                mail_parser::Encoding::None => None,
            };
            STANDARD.encode(decoded.as_deref().unwrap_or(raw))
        } else { STANDARD.encode(part.contents()) };
        let mut data = json!({"filename": filename.as_deref().unwrap_or("attachment.bin"), "type": kind,
            "content": encoded, "disposition": part.content_disposition().map(|d| d.ctype()).unwrap_or("attachment")});
        if let Some(cid) = part.content_id() { data["contentId"] = json!(cid); }
        data
    }).collect()
}

fn is_attachment(part: &mail_parser::MessagePart<'_>) -> bool {
    if part.is_multipart()
        || part
            .content_type()
            .is_some_and(|t| t.ctype() == "multipart")
    {
        return false;
    }
    let inline = part.content_disposition().is_none_or(|d| d.is_inline());
    let text = part.content_type().is_none_or(|t| {
        matches!(
            (t.ctype(), t.subtype()),
            ("text", Some("plain" | "html")) | ("message", Some("delivery-status"))
        )
    });
    !(text && inline)
}

fn inline_images(html: &str, attachments: &[Value]) -> String {
    static CID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?-u:\b)cid:([^'"\s]{1,256})"#).expect("constant CID expression")
    });
    const LIMIT: usize = 20 * 1024 * 1024;
    let mut images = HashMap::new();
    for a in attachments {
        let (Some(cid), Some(kind), Some(content)) = (
            a["contentId"].as_str(),
            a["type"].as_str(),
            a["content"].as_str(),
        ) else {
            continue;
        };
        if kind.strip_prefix("image/").is_some_and(|t| {
            !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            images.entry(cid).or_insert((kind, content));
        }
    }
    let mut used = 0;
    let mut output = String::with_capacity(html.len());
    let mut end = 0;
    for captures in CID.captures_iter(html) {
        let Some((kind, content)) = images.get(&captures[1]) else {
            continue;
        };
        let length = "data:;base64,".len() + kind.len() + content.len();
        if length > LIMIT - used {
            continue;
        }
        used += length;
        let full = captures.get(0).expect("full regex match exists");
        output.push_str(&html[end..full.start()]);
        output.push_str("data:");
        output.push_str(kind);
        output.push_str(";base64,");
        output.push_str(content);
        end = full.end();
    }
    output.push_str(&html[end..]);
    output
}

fn unfold_flowed(text: &str, delsp: bool) -> String {
    let mut result = String::with_capacity(text.len());
    let mut paragraph = String::new();
    let mut depth = 0;
    let mut prefix_len = 0;
    for (index, line) in text.split('\n').enumerate() {
        let next_depth = line.bytes().take_while(|b| *b == b'>').count();
        let next_prefix = next_depth
            + usize::from(next_depth > 0 && line.as_bytes().get(next_depth) == Some(&b' '));
        let content = &paragraph[prefix_len..];
        if depth == next_depth && content.ends_with(' ') && content != "-- " {
            if delsp {
                paragraph.pop();
            }
            let next = &line[next_prefix..];
            paragraph.push_str(if depth == 0 && !delsp {
                next.strip_prefix(' ').unwrap_or(next)
            } else {
                next
            });
        } else {
            if index != 0 {
                result.push_str(paragraph.strip_prefix(' ').unwrap_or(&paragraph));
                result.push('\n');
            }
            depth = next_depth;
            prefix_len = next_prefix;
            paragraph.clear();
            paragraph.push_str(line);
        }
    }
    if paragraph.is_empty() {
        result.pop();
    } else {
        result.push_str(paragraph.strip_prefix(' ').unwrap_or(&paragraph));
    }
    result
}

fn body_parts(msg: &Message<'_>) -> (String, String) {
    // Traverse in MIME tree order. mail-parser's body_text()/body_html() convert missing
    // alternatives automatically, which would introduce a text part on related-only HTML.
    let mut body = Vec::new();
    let mut stack = vec![(0usize, false)];
    while let Some((id, alternative)) = stack.pop() {
        let Some(part) = msg.parts.get(id) else {
            continue;
        };
        if let PartType::Multipart(children) = &part.body {
            let alt =
                alternative || part.content_type().and_then(|t| t.subtype()) == Some("alternative");
            stack.extend(children.iter().rev().map(|&c| (c as usize, alt)));
        } else if !is_attachment(part)
            && !part
                .content_type()
                .is_some_and(|t| t.ctype() == "multipart")
        {
            let html = part
                .content_type()
                .is_some_and(|t| t.ctype() == "text" && t.subtype() == Some("html"));
            let mut content = String::from_utf8_lossy(part.contents()).replace("\r\n", "\n");
            if let Some(mime) = part.content_type()
                && mime
                    .attribute("format")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("flowed"))
            {
                let delsp = mime
                    .attribute("delsp")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("yes"));
                content = unfold_flowed(&content, delsp);
            }
            body.push((id == 0, html, alternative, content));
        }
    }
    let has_text = body.iter().any(|(_, html, _, _)| !html);
    let has_html = body.iter().any(|(_, html, _, _)| *html);
    let (mut text, mut html) = (Vec::new(), Vec::new());
    for (root, rich, alternative, content) in body {
        if content.is_empty() {
            continue;
        }
        if rich {
            if (!alternative && has_text) || (root && !has_text) {
                text.push(crate::html::to_text(&content));
            }
            html.push(content);
        } else {
            if !alternative && has_html {
                html.push(crate::html::from_text(&content));
            }
            text.push(content);
        }
    }
    (text.join("\n"), html.join("<br/>\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    fn transport(redirects: bool) -> Cloudflare {
        let mut transport = Cloudflare::from_env(redirects).unwrap();
        transport.inject = false;
        transport.secret = Some("fixture-only".into());
        transport
    }
    const RAW: &[u8] = b"From: Sender <sender@example.com>\r\nTo: Friends: Visible <visible@example.com>;\r\nCc: Copy <copy@example.com>\r\nReply-To: replies@example.com\r\nIn-Reply-To: <parent@example.com>\r\nReferences: <root@example.com>\r\n <parent@example.com>\r\nSubject: =?UTF-8?Q?M=C3=BCnchen?=\r\nX-Trace: hello\r\n\r\nbody";
    #[test]
    fn filters_envelope_case_insensitively_and_preserves_addresses_on_retry() {
        let service = transport(false);
        let payload = service.payload(
            "another@example.invalid",
            &[
                "Visible@example.com".into(),
                "copy@example.com".into(),
                "hidden@example.com".into(),
            ],
            RAW,
        );
        assert_eq!(
            payload,
            json!({"from":"sender@example.com","to":["Visible@example.com"],"cc":["copy@example.com"],"bcc":["hidden@example.com"],"replyTo":"replies@example.com","subject":"München","text":"body","headers":{"In-Reply-To":"<parent@example.com>","References":"<root@example.com> <parent@example.com>","x-trace":"hello"}})
        );
        let retry = service.payload("", &["hidden@example.com".into()], RAW);
        assert_eq!(retry["bcc"], json!(["hidden@example.com"]));
        assert!(retry.get("to").is_none());
        assert!(retry.get("cc").is_none());
    }

    #[test]
    fn related_html_keeps_existing_data_urls_and_inlines_cids_without_creating_text() {
        let raw = ["From: sender@example.invalid", "To: dest@example.invalid", "Subject: related", "MIME-Version: 1.0",
            "Content-Type: multipart/related; boundary=M", "", "--M", "Content-Type: text/html; charset=utf-8","",
            "<p>Hello <b>there</b></p><img src=\"cid:logo\"><img src=\"data:image/jpeg;base64,AQ==\">", "--M",
            "Content-Type: image/png", "Content-ID: <logo>", "Content-Disposition: inline; filename=logo.png",
            "Content-Transfer-Encoding: base64", "", "AQID", "--M--", ""].join("\r\n");
        let payload =
            transport(false).payload("", &["dest@example.invalid".into()], raw.as_bytes());
        assert_eq!(
            payload["html"],
            "<p>Hello <b>there</b></p><img src=\"data:image/png;base64,AQID\"><img src=\"data:image/jpeg;base64,AQ==\">"
        );
        assert_eq!(
            payload["attachments"],
            json!([{"filename":"logo.png","content":"AQID","type":"image/png","disposition":"inline","contentId":"logo"}])
        );
        assert!(payload.get("text").is_none());
    }

    #[test]
    fn preserves_multipart_alternatives_and_fallbacks() {
        let raw = [
            "Content-Type: multipart/alternative; boundary=a",
            "",
            "--a",
            "Content-Type: text/plain; charset=ISO-8859-1",
            "Content-Transfer-Encoding: quoted-printable",
            "",
            "R=E9sum=E9",
            "--a",
            "Content-Type: text/html",
            "",
            "<p>Résumé</p>",
            "--a--",
            "",
        ]
        .join("\r\n");
        let service = transport(false);
        let payload = service.payload(
            "from@example.invalid",
            &["dest@example.invalid".into()],
            raw.as_bytes(),
        );
        assert_eq!(payload["text"], "Résumé");
        assert_eq!(payload["html"], "<p>Résumé</p>");
        assert_eq!(payload["subject"], "(no subject)");
        assert_eq!(payload["from"], "from@example.invalid");
        assert_eq!(
            service.payload("from@example.invalid", &[], b"")["text"],
            "(empty message)"
        );
    }

    #[test]
    fn only_content_rejections_are_permanent() {
        for status in [301, 400, 401, 403, 404, 406, 408, 413, 422, 429, 500, 502] {
            assert_eq!(
                worker_error(Some(status), "fixture").permanent,
                [400, 406, 413, 422].contains(&status)
            );
        }
        assert!(!worker_error(None, "fixture").permanent);
    }

    #[tokio::test]
    async fn post_credentials_body_redirect_and_errors_roundtrip_over_loopback() {
        async fn request(listener: &TcpListener, response: &str) -> (String, Value) {
            let mut sock = BufReader::new(listener.accept().await.unwrap().0);
            let mut headers = String::new();
            loop {
                let mut line = String::new();
                sock.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
                headers.push_str(&line);
            }
            let size: usize = headers
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .unwrap()
                .1
                .trim()
                .parse()
                .unwrap();
            let mut data = vec![0u8; size];
            sock.read_exact(&mut data).await.unwrap();
            sock.get_mut().write_all(response.as_bytes()).await.unwrap();
            (headers, serde_json::from_slice(&data).unwrap())
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/redirect", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let redirect = "HTTP/1.1 307 Temporary Redirect\r\nLocation: /api/send/email\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
            request(&listener, redirect).await;
            request(&listener, redirect).await;
            let (headers, payload) = request(&listener, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 18\r\n\r\n{\"messageId\":\"ok\"}").await;
            assert!(headers.starts_with("POST /api/send/email "));
            assert!(
                headers
                    .to_lowercase()
                    .contains("x-webhook-secret: fixture-only")
            );
            assert_eq!(payload["bcc"], json!(["hidden@example.com"]));
            request(&listener, "HTTP/1.1 422 Unprocessable Entity\r\nConnection: close\r\nContent-Length: 19\r\n\r\n{\"error\":\"failure\"}").await;
        });
        let to = vec!["hidden@example.com".into()];
        let mut strict = transport(false);
        strict.url = Some(url.clone());
        let err = strict.deliver("", &to, RAW).await.err().unwrap();
        assert_eq!((err.status, err.permanent), (Some(307), false));
        let mut legacy = transport(true);
        legacy.url = Some(url);
        let result = legacy.deliver("", &to, RAW).await.unwrap();
        assert_eq!(
            (result.status, result.message_id.as_deref()),
            (200, Some("ok"))
        );
        let err = strict.deliver("", &to, RAW).await.err().unwrap();
        assert_eq!((err.status, err.permanent), (Some(422), true));
        assert!(err.message.ends_with("failure"));
        server.await.unwrap();
    }
}

#[cfg(test)]
mod oracle {
    use super::*;
    #[test]
    #[ignore = "requires npm ci in the repository for the Node MIME oracle"]
    fn differential_corpus_matches_node_worker_payloads() {
        let script =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cloudflare-oracle.cjs");
        let node = std::process::Command::new("node")
            .arg(script)
            .output()
            .expect("Node MIME oracle");
        assert!(
            node.status.success(),
            "{}",
            String::from_utf8_lossy(&node.stderr)
        );
        let cases: Vec<Value> = serde_json::from_slice(&node.stdout).unwrap();
        let mut service = Cloudflare::from_env(false).unwrap();
        service.inject = false;
        let mut differences = Vec::new();
        for case in cases {
            let to: Vec<String> = serde_json::from_value(case["to"].clone()).unwrap();
            let actual = service.payload(
                "fallback@example.com",
                &to,
                case["raw"].as_str().unwrap().as_bytes(),
            );
            if actual != case["payload"] {
                differences.push(format!(
                    "{}\nNode {}\nRust {}",
                    case["name"], case["payload"], actual
                ));
            }
        }
        assert!(differences.is_empty(), "{}", differences.join("\n"));
    }
}
