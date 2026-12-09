use anyhow::{Context, Result, bail};
use memchr::memmem;
use regex::Regex;
use serde_json::{Value, json};
use std::{
    sync::LazyLock,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

use crate::config::{integer, string, switch};

static STATUS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^SPAMD/[\d.-]+\s+(\d+)\s+[A-Z0-9_]+").unwrap());
static SCORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)^Spam:\s*(?:True|False|Yes|No)\s*;\s*([+-]?\d+(?:\.\d+)?)\s*/\s*[+-]?\d+(?:\.\d+)?",
    )
    .unwrap()
});
static PREFIX_FLOAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?").unwrap());

fn threshold(name: &str, fallback: &str) -> f64 {
    let value = string(name, fallback);
    let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if value.starts_with("Infinity") || value.starts_with("+Infinity") {
        return f64::INFINITY;
    }
    if value.starts_with("-Infinity") {
        return f64::NEG_INFINITY;
    }
    PREFIX_FLOAT
        .find(value)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(f64::NAN)
}

pub struct Screening {
    backend: Backend,
    timeout: Duration,
    pub hard: f64,
    pub questionable: f64,
    pub fail_open: bool,
    scl: i32,
    subject_tag: String,
}
enum Backend {
    Local(String, u16),
    Postmark(reqwest::Client, String),
}
impl Screening {
    pub fn new() -> Result<Self> {
        let backend = match string("SPAMASSASSIN_MODE", "local").to_lowercase().as_str() {
            "local" => Backend::Local(
                string("SPAMD_HOST", "127.0.0.1"),
                integer("SPAMD_PORT", 783)?,
            ),
            "postmark" => Backend::Postmark(
                mailbridge_transport::http_client_builder()?.build()?,
                string(
                    "POSTMARK_SPAMCHECK_URL",
                    "https://spamcheck.postmarkapp.com/filter",
                ),
            ),
            _ => bail!("Unsupported SpamAssassin mode"),
        };
        Ok(Self {
            backend,
            timeout: Duration::from_millis(integer("SPAMC_TIMEOUT_MS", 10000)?),
            hard: threshold("SA_BLOCK_THRESHOLD", "12"),
            questionable: threshold("SA_QUESTIONABLE_THRESHOLD", "5"),
            fail_open: switch("SPAMC_FAIL_OPEN", false),
            scl: integer("SPAM_SCL_SCORE", 9)?,
            subject_tag: string("SPAM_SUBJECT_TAG", "[SPAM]"),
        })
    }
    pub async fn check(&self, raw: &[u8]) -> Result<f64> {
        let (client, url) = match &self.backend {
            Backend::Local(host, port) => return check_spamd(host, *port, raw, self.timeout).await,
            Backend::Postmark(client, url) => (client, url),
        };
        let run = async {
            let response = client
                .post(url)
                .header("Accept", "application/json")
                .json(&json!({"email":String::from_utf8_lossy(raw),"options":"short"}))
                .send()
                .await?;
            if !response.status().is_success() {
                bail!("Postmark SpamCheck returned {}", response.status())
            }
            let payload: Value = response.json().await?;
            if payload["success"] == false {
                bail!("Postmark SpamCheck failed")
            }
            let score = payload["score"].as_f64().or_else(|| {
                PREFIX_FLOAT
                    .find(payload["score"].as_str()?.trim_start())?
                    .as_str()
                    .parse()
                    .ok()
            });
            score
                .filter(|x| x.is_finite())
                .context("Invalid Postmark score")
        };
        if self.timeout.is_zero() {
            run.await
        } else {
            timeout(self.timeout, run)
                .await
                .context("SpamAssassin timed out")?
        }
    }
    pub fn annotate(&self, raw: &[u8], binary: bool, verdict: Verdict<'_>) -> Vec<u8> {
        let source = verdict
            .source_ip
            .filter(|ip| !ip.is_empty())
            .map(|ip| format!("[{ip}]"))
            .unwrap_or_else(|| "unknown".into());
        let timestamp = httpdate::fmt_http_date(SystemTime::now());
        let mut headers = format!(
            "Received: from {source}\r\n        by {} with ESMTP (Node.js Bridge);\r\n        {timestamp}\r\nX-Mailbridge-Reason: {}\r\n",
            verdict.hostname,
            sanitize_reason(
                verdict.reason,
                if verdict.spam { "spam" } else { "not_spam" }
            )
        );
        if let Some(score) = verdict.probability {
            headers.push_str(&format!("X-Mailbridge-PS: {score}\r\n"))
        }
        if let Some(score) = verdict.spam_score {
            headers.push_str(&format!("X-Mailbridge-SpamAssassin-Score: {score}\r\n"))
        }
        if verdict.spam {
            let scl = self.scl;
            headers.push_str(&format!("X-Spam-Flag: YES\r\nX-Spam-Status: Yes\r\nX-MS-Exchange-Organization-SCL: {scl}\r\nX-Forefront-Antispam-Report: SCL:{scl};\r\nX-Microsoft-Antispam: BCL:9;PCL:8;SCL:{scl};\r\nX-MS-Exchange-Organization-BypassSpamFiltering: 0\r\n"));
            if verdict.plugin_spam {
                headers.push_str("X-AI-Confirmed-Spam: YES\r\n")
            }
        } else {
            headers.push_str(
                "X-Spam-Flag: NO\r\nX-Spam-Status: No\r\nX-MS-Exchange-Organization-SCL: 1\r\n",
            )
        }
        let tag = verdict
            .spam
            .then_some(self.subject_tag.as_str())
            .filter(|s| !s.is_empty());
        let mut result = headers.into_bytes();
        if binary {
            // Latin-1 is only a reversible view for editing the original headers.
            let boundary = [(b"\r\n\r\n".as_slice(), 4), (b"\n\n", 2)]
                .into_iter()
                .filter_map(|(sep, len)| memmem::find(raw, sep).map(|i| (i, len)))
                .min();
            let head = &raw[..boundary.map_or(raw.len(), |(i, _)| i)];
            let header: String = head.iter().copied().map(char::from).collect();
            let encoded_tag = tag.map(|s| s.bytes().map(char::from).collect::<String>());
            let tagged = tag_subject(&header, encoded_tag.as_deref(), true);
            result.extend(normalize_lines(&tagged).chars().map(|c| c as u8));
            if let Some((i, len)) = boundary {
                result.extend_from_slice(b"\r\n\r\n");
                result.extend_from_slice(&raw[i + len..]);
            }
        } else {
            let tagged = tag_subject(&String::from_utf8_lossy(raw), tag, false);
            result.extend_from_slice(normalize_lines(&tagged).as_bytes());
        }
        result
    }
}

fn normalize_lines(input: &str) -> String {
    input.replace("\r\n", "\n").replace('\n', "\r\n")
}

// JS applies string replacement templates to the configured tag, including the
// special $$, $&, $` and $' substitutions. $1 exists only for a text subject.
fn replacement(
    template: &str,
    value: &str,
    matched: std::ops::Range<usize>,
    capture: Option<&str>,
) -> String {
    let mut out = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('$') => out.push('$'),
            Some('&') => out.push_str(&value[matched.clone()]),
            Some('`') => out.push_str(&value[..matched.start]),
            Some('\'') => out.push_str(&value[matched.end..]),
            Some('1') if capture.is_some() => out.push_str(capture.unwrap_or_default()),
            _ => {
                out.push('$');
                continue;
            }
        }
        chars.next();
    }
    out
}

fn tag_subject(message: &str, tag: Option<&str>, binary_headers: bool) -> String {
    let Some(tag) = tag else {
        return message.to_owned();
    };
    // ECMAScript multiline anchors also match CR and the two Unicode line separators.
    const START: &str = r"(?i)(?:^|[\r\n\u{2028}\u{2029}])";
    let tagged_prefix = Regex::new(&format!(
        r"{START}Subject:[\s\u{{feff}}]*{}",
        regex::escape(tag)
    ))
    .unwrap();
    let already = tagged_prefix.find_iter(message).any(|m| {
        let next = message[m.end()..].chars().next();
        if binary_headers {
            next.is_none_or(|c| c.is_whitespace() || c == '\u{feff}')
        } else {
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
            tag.chars().last().is_some_and(word) != next.is_some_and(word)
        }
    });
    if already {
        return message.to_owned();
    }
    static TEXT_SUBJECT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            r"{START}(Subject:[\s\u{{feff}}]*([^\r\n\u{{2028}}\u{{2029}}]*))"
        ))
        .unwrap()
    });
    static BINARY_SUBJECT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r"{START}(Subject:[ \t]*)")).unwrap());
    let pattern = if binary_headers {
        &BINARY_SUBJECT
    } else {
        &TEXT_SUBJECT
    };
    if let Some(caps) = pattern.captures(message) {
        let m = caps.get(1).unwrap().range();
        let template = if binary_headers {
            format!("Subject: {tag} ")
        } else {
            format!("Subject: {tag} $1")
        };
        let mut output = message.to_owned();
        output.replace_range(
            m.clone(),
            &replacement(&template, message, m, caps.get(2).map(|s| s.as_str())),
        );
        output
    } else if binary_headers {
        format!("{message}\r\nSubject: {tag}")
    } else {
        let mut normalized = normalize_lines(message);
        if let Some(i) = normalized.find("\r\n\r\n") {
            normalized.insert_str(i, &format!("\r\nSubject: {tag}"));
            normalized
        } else {
            format!("Subject: {tag}\r\n{normalized}")
        }
    }
}
pub struct Verdict<'a> {
    pub hostname: &'a str,
    pub source_ip: Option<&'a str>,
    pub spam: bool,
    pub plugin_spam: bool,
    pub probability: Option<f64>,
    pub spam_score: Option<f64>,
    pub reason: &'a str,
}
// Each successful connect, write or read starts a fresh idle interval.
async fn socket_io<T>(
    idle: Duration,
    operation: impl Future<Output = std::io::Result<T>>,
) -> Result<T> {
    if idle.is_zero() {
        Ok(operation.await?)
    } else {
        Ok(timeout(idle, operation)
            .await
            .context("SpamAssassin timed out")??)
    }
}

async fn check_spamd(host: &str, port: u16, raw: &[u8], idle: Duration) -> Result<f64> {
    let mut socket = socket_io(idle, TcpStream::connect((host, port))).await?;
    let header = format!("CHECK SPAMC/1.5\r\nContent-length: {}\r\n\r\n", raw.len());
    for mut chunk in [header.as_bytes(), raw] {
        while !chunk.is_empty() {
            let n = socket_io(idle, socket.write(chunk)).await?;
            if n == 0 {
                bail!("SpamAssassin closed the connection while writing")
            }
            chunk = &chunk[n..];
        }
    }
    socket_io(idle, socket.shutdown()).await?;
    let mut input = socket.take(1 << 20);
    let mut response = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = socket_io(idle, input.read(&mut buf)).await?;
        if n == 0 {
            break;
        }
        response.extend_from_slice(&buf[..n]);
    }
    parse_spamd(&String::from_utf8_lossy(&response))
}

fn parse_spamd(response: &str) -> Result<f64> {
    let response = response.trim_start_matches(['\r', '\n']);
    if !STATUS
        .captures(response)
        .is_some_and(|c| c[1].parse::<u16>() == Ok(0))
    {
        bail!("Invalid spamd response")
    }
    SCORE
        .captures(response)
        .and_then(|c| c[1].parse::<f64>().ok())
        .filter(|x| x.is_finite())
        .context("Invalid spamd score")
}
fn sanitize_reason(value: &str, fallback: &str) -> String {
    let words = value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .take(4)
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("_");
    if words.is_empty() {
        fallback.to_owned()
    } else {
        words
    }
}
pub fn gtube(raw: &[u8]) -> bool {
    [
        b"XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X".as_slice(),
        b"XJS*C4JDBQOVP6L3KBFR01.G5WUM8GPRP_45LPHDW863F_GW9E_2BAX_G.761D-103",
    ]
    .iter()
    .any(|pattern| memmem::find(raw, pattern).is_some())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_spamd_score() {
        assert_eq!(
            parse_spamd("SPAMD/1.5 0 EX_OK\r\nSpam: False ; -2.30 / 5.0\r\n").unwrap(),
            -2.3
        );
        assert!(parse_spamd("SPAMD/1.5 1 ERROR\r\nSpam: True ; 8 / 5").is_err())
    }
    #[test]
    fn subject_and_body_octets_match_node_for_both_encodings() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let oracle =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("test-support/spam-fixtures.cjs");
        let output = std::process::Command::new("node")
            .arg(oracle)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
        for case in cases {
            let screening = Screening {
                backend: Backend::Local(String::new(), 0),
                timeout: Duration::ZERO,
                hard: 12.,
                questionable: 5.,
                fail_open: false,
                scl: 9,
                subject_tag: case["tag"].as_str().unwrap().into(),
            };
            let verdict = Verdict {
                hostname: "mx",
                source_ip: None,
                spam: true,
                plugin_spam: false,
                probability: None,
                spam_score: None,
                reason: "gtube",
            };
            let raw = STANDARD.decode(case["raw"].as_str().unwrap()).unwrap();
            let annotated = screening.annotate(&raw, case["binary"].as_bool().unwrap(), verdict);
            let marker = b"X-MS-Exchange-Organization-BypassSpamFiltering: 0\r\n";
            let start = memmem::find(&annotated, marker).unwrap() + marker.len();
            assert_eq!(
                STANDARD.encode(&annotated[start..]),
                case["expected"],
                "{case}"
            );
        }
    }

    #[test]
    fn binary_body_and_legacy_text() {
        let s = Screening {
            backend: Backend::Local("localhost".into(), 783),
            timeout: Duration::ZERO,
            hard: 12.,
            questionable: 5.,
            fail_open: false,
            scl: 9,
            subject_tag: "[SPAM]".into(),
        };
        let verdict = || Verdict {
            hostname: "mx",
            source_ip: None,
            spam: true,
            plugin_spam: false,
            probability: None,
            spam_score: Some(13.),
            reason: "spam_score",
        };
        for source_ip in [None, Some("")] {
            let headers = s.annotate(
                b"body",
                false,
                Verdict {
                    source_ip,
                    ..verdict()
                },
            );
            assert!(headers.starts_with(b"Received: from unknown\r\n"));
        }
        assert!(
            s.annotate(b"Subject: one\n\n\xff\x80\n", true, verdict())
                .ends_with(b"Subject: [SPAM] one\r\n\r\n\xff\x80\n")
        );
        assert!(
            s.annotate(b"X: one\n\nbody\n", false, verdict())
                .ends_with(b"X: one\r\nSubject: [SPAM]\r\n\r\nbody\r\n")
        );
    }
}
