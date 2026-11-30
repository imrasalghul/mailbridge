//! Wire compatibility with the v1.4.5 Express routes and global JSON parser.
use super::{Bridge, Reply, health, status, webhook};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use axum::{
    body::{Body, Bytes},
    extract::{FromRequest, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use serde_json::{Value, json};
use std::{borrow::Cow, fmt::Write, sync::Arc};

const TEXT: &str = "text/plain; charset=utf-8";
pub(super) const JSON: &str = "application/json; charset=utf-8";

pub(super) fn send(status: StatusCode, content_type: &'static str, body: String) -> Response {
    // Express uses a weak SHA-1 entity tag over the response bytes, unrelated to authentication.
    let hash = STANDARD_NO_PAD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, body.as_bytes()).as_ref());
    let tag = format!("W/\"{:x}-{}\"", body.len(), hash);
    (
        status,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::ETAG,
                HeaderValue::from_str(&tag).expect("ASCII entity tag"),
            ),
            (header::CONTENT_LENGTH, HeaderValue::from(body.len())),
        ],
        body,
    )
        .into_response()
}

pub(super) fn plain(reply: Reply) -> Response {
    let code = StatusCode::from_u16(reply.0).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    send(code, TEXT, reply.1)
}

pub(super) fn text(reply: Reply) -> Response {
    let mut response = plain(reply);
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Node joins repeated custom headers and exposes their bytes as Latin-1.
pub(super) fn header_text<'a>(headers: &'a HeaderMap, key: &'static str) -> Option<Cow<'a, str>> {
    let decode = |value: &'a HeaderValue| -> Cow<'a, str> {
        value.to_str().map_or_else(
            |_| Cow::Owned(value.as_bytes().iter().map(|b| char::from(*b)).collect()),
            Cow::Borrowed,
        )
    };
    let mut values = headers.get_all(key).iter();
    let first = decode(values.next()?);
    let Some(second) = values.next() else {
        return Some(first);
    };
    let mut joined = first.into_owned();
    for value in std::iter::once(second).chain(values) {
        joined.push_str(", ");
        joined.push_str(&decode(value));
    }
    Some(Cow::Owned(joined))
}

fn finish(method: &Method, headers: &HeaderMap, mut response: Response) -> Response {
    let read = matches!(*method, Method::GET | Method::HEAD);
    let stale = header_text(headers, "cache-control")
        .is_some_and(|s| s.split(',').any(|v| v.trim() == "no-cache"));
    if read
        && response.status().is_success()
        && !stale
        && let Some(condition) = header_text(headers, "if-none-match")
        && (condition == "*"
            || response
                .headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|tag| {
                    condition.split(',').map(str::trim).any(|candidate| {
                        candidate.strip_prefix("W/").unwrap_or(candidate)
                            == tag.strip_prefix("W/").unwrap_or(tag)
                    })
                }))
    {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        response.headers_mut().remove(header::CONTENT_TYPE);
        response.headers_mut().remove(header::CONTENT_LENGTH);
        *response.body_mut() = Body::empty();
    } else if method == Method::HEAD {
        *response.body_mut() = Body::empty();
    }
    response
}

#[derive(Clone, Copy)]
enum Charset {
    Utf8,
    Utf16(Option<bool>),
    Utf32(Option<bool>),
    Utf7(bool),
}
impl Charset {
    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "utf-8" => Some(Self::Utf8),
            "utf-16" => Some(Self::Utf16(None)),
            "utf-16le" => Some(Self::Utf16(Some(false))),
            "utf-16be" => Some(Self::Utf16(Some(true))),
            "utf-32" => Some(Self::Utf32(None)),
            "utf-32le" => Some(Self::Utf32(Some(false))),
            "utf-32be" => Some(Self::Utf32(Some(true))),
            "utf-7" => Some(Self::Utf7(false)),
            "utf-7-imap" => Some(Self::Utf7(true)),
            _ => None,
        }
    }
    fn decode(self, bytes: &[u8]) -> Cow<'_, str> {
        match self {
            Self::Utf8 => String::from_utf8_lossy(bytes),
            Self::Utf16(order) => {
                let be = order.unwrap_or_else(|| {
                    bytes.starts_with(&[0xfe, 0xff])
                        || (!bytes.starts_with(&[0xff, 0xfe]) && bytes.first() == Some(&0))
                });
                Cow::Owned(utf16(bytes, be))
            }
            Self::Utf32(order) => {
                let be = order.unwrap_or_else(|| bytes.starts_with(&[0, 0]));
                let text = bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|b| {
                        let word = *b;
                        char::from_u32(if be {
                            u32::from_be_bytes(word)
                        } else {
                            u32::from_le_bytes(word)
                        })
                        .unwrap_or(char::REPLACEMENT_CHARACTER)
                    })
                    .collect();
                Cow::Owned(text)
            }
            Self::Utf7(imap) => Cow::Owned(utf7(bytes, imap)),
        }
    }
}

fn utf16(bytes: &[u8], big_endian: bool) -> String {
    let words = bytes.as_chunks::<2>().0.iter().map(|b| {
        if big_endian {
            u16::from_be_bytes(*b)
        } else {
            u16::from_le_bytes(*b)
        }
    });
    char::decode_utf16(words)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn utf7(bytes: &[u8], imap: bool) -> String {
    let shift = if imap { b'&' } else { b'+' };
    let mut text = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        i += 1;
        if byte != shift {
            text.push(char::from(byte & 0x7f));
            continue;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric()
                || matches!(bytes[i], b'+' | b'/')
                || (imap && bytes[i] == b','))
        {
            i += 1;
        }
        if i == start && bytes.get(i) == Some(&b'-') {
            text.push(char::from(shift));
        } else {
            let mut encoded = bytes[start..i].to_vec();
            if imap {
                for byte in &mut encoded {
                    if *byte == b',' {
                        *byte = b'/';
                    }
                }
            }
            if let Ok(data) = STANDARD_NO_PAD.decode(encoded) {
                text.push_str(&utf16(&data, true));
            }
        }
        if bytes.get(i) == Some(&b'-') {
            i += 1;
        }
    }
    text
}

pub(super) async fn prepare(mut req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let headers = req.headers().clone();
    let has_body = headers.contains_key(header::CONTENT_LENGTH)
        || headers.contains_key(header::TRANSFER_ENCODING);
    let media = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<mime::Mime>().ok());
    if let Some(media) = media.filter(|m| {
        has_body
            && m.type_() == mime::APPLICATION
            && m.subtype() == mime::JSON
            && m.suffix().is_none()
    }) {
        let Some(charset) = Charset::parse(
            media
                .get_param(mime::CHARSET)
                .map_or("utf-8", |p| p.as_str()),
        ) else {
            return finish(&method, &headers, text(Reply::unavailable()));
        };
        req.extensions_mut().insert(charset);
        if let Some(encoding) = header_text(&headers, "content-encoding") {
            let normalized = encoding.to_ascii_lowercase();
            match normalized.as_str() {
                "" | "identity" => {
                    req.headers_mut().remove(header::CONTENT_ENCODING);
                }
                "gzip" | "br" | "deflate" | "zstd" => {
                    req.headers_mut().insert(
                        header::CONTENT_ENCODING,
                        HeaderValue::from_str(&normalized).expect("known encoding"),
                    );
                }
                _ => return finish(&method, &headers, text(Reply::unavailable())),
            }
        }
    } else {
        req.headers_mut().remove(header::CONTENT_ENCODING); // Express skips bodies of other media types.
    }
    finish(&method, &headers, next.run(req).await)
}

async fn json_body(request: Request) -> Result<(Value, Option<String>), Reply> {
    let Some(charset) = request.extensions().get::<Charset>().copied() else {
        return Ok((Value::Null, None));
    };
    let bytes = Bytes::from_request(request, &()).await.map_err(|e| {
        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            Reply::new(413, "Payload too large")
        } else {
            Reply::unavailable()
        }
    })?;
    tokio::task::spawn_blocking(move || {
        let decoded = charset.decode(&bytes);
        let json = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
        if json.is_empty() {
            return Ok((json!({}), None));
        }
        mailbridge_store::parse_js_json(json)
            .ok()
            .filter(|(v, _)| v.is_object() || v.is_array())
            .ok_or_else(|| Reply::new(400, "Invalid JSON"))
    })
    .await
    .map_err(|_| Reply::unavailable())?
}

#[derive(PartialEq)]
enum Route {
    Health,
    Plugins,
    Email,
    Recovery,
    Missing,
}
impl Route {
    fn for_path(path: &str) -> Self {
        match path.strip_suffix('/').unwrap_or(path) {
            s if s.eq_ignore_ascii_case("/health") => Self::Health,
            s if s.eq_ignore_ascii_case("/api/plugins/status") => Self::Plugins,
            s if s.eq_ignore_ascii_case("/api/webhook/email") => Self::Email,
            s if s.eq_ignore_ascii_case("/api/webhook/email/recovery") => Self::Recovery,
            _ => Self::Missing,
        }
    }
}

fn not_found(method: &Method, path: &str) -> Response {
    let mut escaped = String::with_capacity(path.len());
    for (index, b) in path.bytes().enumerate() {
        match b {
            b'&' => escaped.push_str("&amp;"),
            b'\'' => escaped.push_str("&#39;"),
            b'%' if !path
                .as_bytes()
                .get(index + 1..index + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit)) =>
            {
                escaped.push_str("%25")
            }
            0x21 | 0x23..=0x3b | 0x3d | 0x3f..=0x5f | 0x61..=0x7a | 0x7c | 0x7e => {
                escaped.push(char::from(b))
            }
            _ => write!(escaped, "%{b:02X}").expect("writing to String"),
        }
    }
    // HTTP methods are tokens and can also contain '&' or an apostrophe.
    let verb = method.as_str().replace('&', "&amp;").replace('\'', "&#39;");
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot {verb} {escaped}</pre>\n</body>\n</html>\n"
    );
    (
        StatusCode::NOT_FOUND,
        [
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CONTENT_LENGTH, HeaderValue::from(html.len())),
        ],
        html,
    )
        .into_response()
}

pub(super) async fn dispatch(State(state): State<Arc<Bridge>>, request: Request) -> Response {
    let method = request.method().clone();
    let uri = request.uri().clone();
    let headers = request.headers().clone();
    let (body, wire_json) = match json_body(request).await {
        Ok(body) => body,
        Err(reply) => return text(reply),
    };
    let route = Route::for_path(uri.path());
    match (method, route) {
        (Method::GET | Method::HEAD, Route::Health) => health(&state, uri.query(), &headers).await,
        (Method::GET | Method::HEAD, Route::Plugins) => status(&state, &headers).await,
        (Method::POST, route @ (Route::Email | Route::Recovery)) => {
            webhook(state, &headers, route == Route::Recovery, body, wire_json).await
        }
        (Method::OPTIONS, route) if route != Route::Missing => {
            let allow = if matches!(route, Route::Health | Route::Plugins) {
                "GET, HEAD"
            } else {
                "POST"
            };
            (
                [
                    (header::ALLOW, allow),
                    (header::CONTENT_TYPE, "text/plain"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                allow,
            )
                .into_response()
        }
        (method, _) => not_found(&method, uri.path()),
    }
}
