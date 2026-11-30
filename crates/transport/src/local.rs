//! Pooled raw SMTP delivery to the configured local mail server.
use crate::{TransportError, flag, optional, setting, tls, wire::Wire};
use indexmap::IndexSet;
use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKET_TIMEOUT: Duration = Duration::from_secs(600);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// A cloneable connection pool shared by direct delivery and queue retries.
#[derive(Clone)]
pub struct LocalMail(Arc<Pool>);

struct Pool {
    host: String,
    port: Option<u16>,
    servername: ServerName<'static>,
    secure: bool,
    require_tls: bool,
    tls: TlsConnector,
    idle: Mutex<Vec<Session>>,
    slots: Semaphore,
}

struct Session {
    wire: Wire,
    extensions: Vec<String>,
    used: usize,
    last_used: Instant,
}

fn socket_error(e: std::io::Error) -> TransportError {
    use std::io::ErrorKind;
    let code = match e.kind() {
        ErrorKind::TimedOut => "ETIMEDOUT",
        ErrorKind::ConnectionRefused => "ECONNREFUSED",
        ErrorKind::ConnectionReset => "ECONNRESET",
        _ => "ECONNECTION",
    };
    TransportError::smtp(code, None, e)
}

// The v1 configuration uses parseInt(value, 10), then Nodemailer selects
// its secure/plain default for zero or NaN. Range errors happen on delivery.
fn local_port(input: &str, secure: bool) -> Option<u16> {
    let text =
        input.trim_start_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}');
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let length = unsigned.bytes().take_while(u8::is_ascii_digit).count();
    let digits = unsigned[..length].trim_start_matches('0');
    if digits.is_empty() {
        Some(if secure { 465 } else { 587 })
    } else if text.starts_with('-') {
        None
    } else {
        digits.parse().ok()
    }
}

// An international domain alone does not require SMTPUTF8. Nodemailer sends its
// ASCII form unless the local part already needs UTF-8.
fn smtp_mailbox(address: &str) -> Cow<'_, str> {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return Cow::Borrowed(address);
    };
    if address.is_ascii() && !domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Cow::Borrowed(address);
    }
    if domain.starts_with('[') && domain.ends_with(']') {
        return Cow::Owned(format!("{local}@{}", domain.to_ascii_lowercase()));
    }
    let Ok(ascii) = idna::domain_to_ascii_strict(domain) else {
        return Cow::Borrowed(address);
    };
    let normalized = if local.is_ascii() {
        ascii
    } else {
        idna::domain_to_unicode(&ascii).0
    };
    if normalized == domain {
        Cow::Borrowed(address)
    } else {
        Cow::Owned(format!("{local}@{normalized}"))
    }
}

fn invalid_envelope() -> TransportError {
    TransportError::smtp("EENVELOPE", None, "invalid SMTP envelope")
}

fn append_mailbox(
    addresses: &mut IndexSet<String>,
    value: &str,
    bracketed: bool,
) -> Result<(), TransportError> {
    let mut address = value.trim();
    if address.is_empty() {
        return Ok(());
    }
    // A bare display phrase has no mailbox. With an unbracketed addr-spec,
    // the other words are display text (the legacy explicit-envelope parser).
    if !bracketed && !address.starts_with('"') && address.contains(char::is_whitespace) {
        let mut candidates = address.split_whitespace().filter(|word| word.contains('@'));
        let Some(candidate) = candidates.next() else {
            return Ok(());
        };
        if candidates.next().is_some() {
            return Err(invalid_envelope());
        }
        address = candidate;
    }
    if address.contains(['<', '>', '\t']) {
        return Err(invalid_envelope());
    }
    addresses.insert(smtp_mailbox(address).into_owned());
    Ok(())
}

// Middleware and old queue rows may contain a formatted mailbox list. Keep
// quoted local parts and domain literals intact while discarding display names.
fn envelope_mailboxes(input: &str) -> Result<IndexSet<String>, TransportError> {
    let mut addresses = IndexSet::new();
    let mut entry = String::new();
    let mut closing = None;
    let mut comments = 0usize;
    let mut escaped = false;
    let mut angled = false;
    let mut closed = false;
    for c in input.chars().chain(std::iter::once(',')) {
        if c.is_control() && c != '\t' {
            return Err(invalid_envelope());
        }
        if comments != 0 {
            if escaped {
                escaped = false;
            } else {
                match c {
                    '\\' => escaped = true,
                    '(' => comments += 1,
                    ')' => comments -= 1,
                    _ => {}
                }
            }
        } else if let Some(end) = closing {
            entry.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == end {
                closing = None;
            }
        } else {
            match c {
                '(' => comments = 1,
                ',' | ';' if !angled => {
                    append_mailbox(&mut addresses, &entry, closed)?;
                    entry.clear();
                    closed = false;
                }
                _ if closed && c.is_whitespace() => {}
                _ if closed => return Err(invalid_envelope()),
                '"' | '[' => {
                    closing = Some(if c == '"' { '"' } else { ']' });
                    entry.push(c);
                }
                '<' if !angled => {
                    entry.clear();
                    angled = true;
                }
                '>' if angled => {
                    angled = false;
                    closed = true;
                }
                '<' | '>' => return Err(invalid_envelope()),
                ':' if !angled && !entry.contains('@') => entry.clear(), // group name
                _ => entry.push(c),
            }
        }
    }
    if comments != 0 || closing.is_some() || angled {
        return Err(invalid_envelope());
    }
    Ok(addresses)
}

impl LocalMail {
    /// Load the local SMTP and TLS settings.
    pub fn from_env() -> Result<Self, TransportError> {
        let host = setting("LOCAL_MAIL_HOST", "127.0.0.1");
        let secure = flag("LOCAL_MAIL_SECURE", false);
        let port = local_port(&setting("LOCAL_MAIL_PORT", "25"), secure);
        let name = setting("LOCAL_MAIL_TLS_SERVERNAME", &host);
        Self::new(
            host,
            port,
            name,
            secure,
            flag("LOCAL_MAIL_REQUIRE_TLS", true),
            flag("LOCAL_MAIL_TLS_REJECT_UNAUTHORIZED", true),
            optional("LOCAL_MAIL_TLS_CA_FILE").as_deref(),
        )
    }

    fn new(
        host: String,
        port: impl Into<Option<u16>>,
        name: String,
        secure: bool,
        require_tls: bool,
        verify: bool,
        ca: Option<&str>,
    ) -> Result<Self, TransportError> {
        let servername = ServerName::try_from(name).map_err(TransportError::temporary)?;
        Ok(Self(Arc::new(Pool {
            host,
            port: port.into(),
            servername,
            secure,
            require_tls,
            tls: tls::connector(verify, ca)?,
            idle: Mutex::new(Vec::new()),
            slots: Semaphore::new(10),
        })))
    }

    /// Deliver to the envelope recipients. An empty sender is a valid return path.
    pub async fn deliver(&self, from: &str, to: &str, raw: &[u8]) -> Result<(), TransportError> {
        let from = envelope_mailboxes(from)?
            .into_iter()
            .next()
            .unwrap_or_default();
        let recipients = envelope_mailboxes(to)?;
        if recipients.is_empty() {
            return Err(invalid_envelope());
        }
        let _slot = self
            .0
            .slots
            .acquire()
            .await
            .map_err(TransportError::temporary)?;
        let mut session = loop {
            let pooled = self.0.idle.lock().map_err(TransportError::temporary)?.pop();
            match pooled {
                // Check stale sockets before beginning the next message. Once DATA starts,
                // retry belongs to the caller so a lost final reply cannot cause a silent resend.
                Some(mut s) if s.last_used.elapsed() < IDLE_TIMEOUT => {
                    if s.command("NOOP", 2, "ECONNECTION").await.is_ok() {
                        break s;
                    }
                }
                Some(_) => continue,
                None => break self.connect().await?,
            }
        };
        let utf8 = session.has("SMTPUTF8")
            && (!from.is_ascii() || recipients.iter().any(|to| !to.is_ascii()));
        session
            .command(
                &format!("MAIL FROM:<{from}>{}", if utf8 { " SMTPUTF8" } else { "" }),
                2,
                "EENVELOPE",
            )
            .await?;
        let mut accepted = false;
        let mut rejection: Option<TransportError> = None;
        for to in recipients {
            match session
                .command(&format!("RCPT TO:<{to}>"), 2, "EENVELOPE")
                .await
            {
                Ok(_) => accepted = true,
                Err(error) if error.status.is_none() || error.status == Some(421) => {
                    return Err(error);
                }
                Err(error) => {
                    // Nodemailer reports the first deferral if every RCPT failed.
                    // Otherwise the last permanent rejection decides the result.
                    if rejection.as_ref().is_none_or(|previous| previous.permanent) {
                        rejection = Some(error);
                    }
                }
            }
        }
        if !accepted {
            return Err(rejection.unwrap_or_else(invalid_envelope));
        }
        session.command("DATA", 3, "EMESSAGE").await?;
        session
            .wire
            .write(&smtp_data(raw))
            .await
            .map_err(socket_error)?;
        session.response(2, "EMESSAGE").await?;
        session.used += 1;
        session.last_used = Instant::now();
        if session.used < 100 {
            // The message has already been accepted. Losing a pool entry cannot change that result.
            if let Ok(mut idle) = self.0.idle.lock() {
                idle.push(session);
            }
        }
        Ok(())
    }

    async fn connect(&self) -> Result<Session, TransportError> {
        let cfg = &self.0;
        let port = cfg
            .port
            .ok_or_else(|| TransportError::smtp("ESOCKET", None, "Invalid local SMTP port"))?;
        let socket = timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((cfg.host.as_str(), port)),
        )
        .await
        .map_err(|_| TransportError::smtp("ETIMEDOUT", None, "SMTP connection timeout"))?
        .map_err(socket_error)?;
        socket.set_nodelay(true).map_err(socket_error)?;
        let mut wire = Wire::new(socket, SOCKET_TIMEOUT);
        if cfg.secure {
            wire = self.upgrade(wire).await?;
        }
        let mut session = Session {
            wire,
            extensions: Vec::new(),
            used: 0,
            last_used: Instant::now(),
        };
        timeout(CONNECT_TIMEOUT, session.response(2, "ECONNECTION"))
            .await
            .map_err(|_| TransportError::smtp("ETIMEDOUT", None, "SMTP greeting timeout"))??;
        session.hello(cfg.require_tls).await?;
        if !cfg.secure && (session.has("STARTTLS") || cfg.require_tls) {
            session.command("STARTTLS", 2, "ETLS").await?;
            session.wire = self.upgrade(session.wire).await?;
            session.hello(cfg.require_tls).await?;
        }
        Ok(session)
    }

    async fn upgrade(&self, wire: Wire) -> Result<Wire, TransportError> {
        let sock = timeout(
            CONNECT_TIMEOUT,
            self.0
                .tls
                .connect(self.0.servername.clone(), wire.into_stream()),
        )
        .await
        .map_err(|_| TransportError::smtp("ETIMEDOUT", None, "SMTP TLS handshake timeout"))?
        .map_err(|e| TransportError::smtp("ETLS", None, e))?;
        Ok(Wire::new(sock, SOCKET_TIMEOUT))
    }
}

impl Session {
    fn has(&self, extension: &str) -> bool {
        self.extensions.iter().any(|e| e == extension)
    }

    async fn hello(&mut self, require_tls: bool) -> Result<(), TransportError> {
        let helo = crate::hostname::client_helo(&crate::hostname::local());
        match self
            .command(&format!("EHLO {helo}"), 2, "ECONNECTION")
            .await
        {
            Ok(lines) => {
                self.extensions = lines
                    .iter()
                    .filter_map(|line| line.get(4..)?.split_ascii_whitespace().next())
                    .map(str::to_ascii_uppercase)
                    .collect();
            }
            Err(err) if !require_tls && err.status.is_some_and(|n| n != 421) => {
                self.extensions.clear();
                self.command(&format!("HELO {helo}"), 2, "ECONNECTION")
                    .await?;
            }
            Err(err) => return Err(err),
        }
        Ok(())
    }

    async fn command(
        &mut self,
        command: &str,
        class: u16,
        code: &str,
    ) -> Result<Vec<String>, TransportError> {
        self.wire
            .write(format!("{command}\r\n").as_bytes())
            .await
            .map_err(socket_error)?;
        self.response(class, code).await
    }

    async fn response(&mut self, class: u16, code: &str) -> Result<Vec<String>, TransportError> {
        let mut lines = Vec::new();
        let mut previous = None;
        loop {
            let line = self.wire.line(8192).await.map_err(socket_error)?;
            if line.overflow || lines.len() >= 128 {
                return Err(TransportError::smtp(code, None, "SMTP reply too long"));
            }
            let text = String::from_utf8_lossy(&line.bytes).trim_end().to_owned();
            let status = text.get(..3).and_then(|p| p.parse::<u16>().ok());
            let Some(status) = status.filter(|s| previous.is_none_or(|p| p == *s)) else {
                return Err(TransportError::smtp(code, None, "malformed SMTP reply"));
            };
            previous = Some(status);
            let continuation = text.as_bytes().get(3) == Some(&b'-');
            lines.push(text);
            if !continuation {
                if status / 100 == class {
                    return Ok(lines);
                }
                return Err(TransportError::smtp(code, Some(status), lines.join("\n")));
            }
        }
    }
}

/// Normalize bare CR/LF, dot-stuff and append the SMTP DATA terminator.
/// Bytes above 127 remain untouched even when 8BITMIME is absent.
fn smtp_data(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 5);
    let mut line_start = true;
    let mut bytes = raw.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\r' | b'\n' => {
                if byte == b'\r' && bytes.peek() == Some(&b'\n') {
                    bytes.next();
                }
                out.extend_from_slice(b"\r\n");
                line_start = true;
            }
            _ => {
                if line_start && byte == b'.' {
                    out.push(b'.');
                }
                out.push(byte);
                line_start = false;
            }
        }
    }
    if !line_start || raw.is_empty() {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[test]
    fn local_port_accepts_decimal_prefixes_and_uses_nodemailer_defaults() {
        assert_eq!(local_port("\u{feff} +025/tcp", false), Some(25));
        assert_eq!(local_port("-0", false), Some(587));
        assert_eq!(local_port("default", true), Some(465));
        assert_eq!(local_port("-1", false), None);
        assert_eq!(local_port("65536", false), None);
    }

    #[test]
    fn canonicalizes_newlines_and_dot_stuffs_while_preserving_binary_octets() {
        assert_eq!(
            smtp_data(b".a\r.b\n.c\r\n\xff"),
            b"..a\r\n..b\r\n..c\r\n\xff\r\n.\r\n"
        );
        assert_eq!(smtp_data(b""), b"\r\n.\r\n");
    }

    #[tokio::test]
    #[ignore = "requires npm ci for the Nodemailer SMTP comparison"]
    async fn formatted_envelopes_and_partial_rejections_match_nodemailer() {
        let sender = r#""Bridge, Admin" <sender@bücher.example>"#;
        for (recipients, status) in [
            ("Help Desk <dest@example.invalid>", 250),
            (
                "Help Desk dest@example.invalid, postmaster, old@[IPv6:2001:db8::1]",
                250,
            ),
            (
                r#"Team: "Last, First" <good@example.invalid>, good@example.invalid, "A, B"@example.invalid;"#,
                250,
            ),
            (
                "Old Desk <reject@example.invalid>, New Desk <deliver@example.invalid>",
                250,
            ),
            ("deliver@example.invalid, defer@example.invalid", 250),
            ("defer@example.invalid, reject@example.invalid", 450),
            ("reject@example.invalid, gone@example.invalid", 551),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let mut transcripts = Vec::new();
                for _ in 0..2 {
                    let mut wire =
                        Wire::new(listener.accept().await.unwrap().0, Duration::from_secs(5));
                    wire.write(b"220 ready\r\n").await.unwrap();
                    let mut commands = Vec::new();
                    while let Ok(line) = wire.line(2048).await {
                        let command = String::from_utf8(line.bytes).unwrap();
                        let reply = if command.starts_with("EHLO ") || command == "RSET\r\n" {
                            "250 ready"
                        } else if command == "QUIT\r\n" {
                            break;
                        } else {
                            commands.push(command.clone());
                            match command.as_str() {
                                "RCPT TO:<reject@example.invalid>\r\n" => "550 No mailbox",
                                "RCPT TO:<gone@example.invalid>\r\n" => "551 Gone",
                                "RCPT TO:<defer@example.invalid>\r\n" => "450 Busy",
                                "DATA\r\n" => {
                                    wire.write(b"354 continue\r\n").await.unwrap();
                                    while wire.line(2048).await.unwrap().bytes != b".\r\n" {}
                                    wire.write(b"250 accepted\r\n").await.unwrap();
                                    break;
                                }
                                _ => "250 OK",
                            }
                        };
                        wire.write(format!("{reply}\r\n").as_bytes()).await.unwrap();
                    }
                    transcripts.push(commands);
                }
                transcripts
            });
            let node = tokio::task::spawn_blocking(move || {
                std::process::Command::new("node")
                    .arg(
                        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("tests/local-oracle.cjs"),
                    )
                    .args([&port.to_string(), sender, recipients])
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            assert!(
                node.status.success(),
                "{}",
                String::from_utf8_lossy(&node.stderr)
            );
            assert_eq!(
                String::from_utf8(node.stdout).unwrap().trim(),
                status.to_string()
            );

            let local = LocalMail::new(
                "127.0.0.1".into(),
                port,
                "localhost".into(),
                false,
                false,
                false,
                None,
            )
            .unwrap();
            let result = local
                .deliver(sender, recipients, b"Subject: fixture\r\n\r\nbody")
                .await;
            assert_eq!(
                result.map(|_| 250).unwrap_or_else(|e| e.status.unwrap()),
                status,
                "{recipients}"
            );
            let transcripts = server.await.unwrap();
            assert_eq!(transcripts[0], transcripts[1], "{recipients}");
        }
    }

    #[tokio::test]
    async fn reuses_socket_for_null_sender_and_8bit_data_without_extension() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut sock = BufReader::new(listener.accept().await.unwrap().0);
            sock.get_mut().write_all(b"220 test\r\n").await.unwrap();
            let mut seen = 0;
            while seen < 2 {
                let mut command = Vec::new();
                sock.read_until(b'\n', &mut command).await.unwrap();
                match command.as_slice() {
                    c if c.starts_with(b"EHLO ") => {
                        let host = crate::hostname::client_helo(&crate::hostname::local());
                        assert_eq!(c, format!("EHLO {host}\r\n").as_bytes());
                        sock.get_mut().write_all(b"250 test\r\n").await.unwrap()
                    }
                    b"MAIL FROM:<>\r\n"
                    | b"RCPT TO:<dest@example.invalid>\r\n"
                    | b"MAIL FROM:<sender@xn--bcher-kva.example>\r\n"
                    | b"RCPT TO:<dest@xn--bcher-kva.example>\r\n"
                    | b"NOOP\r\n" => sock.get_mut().write_all(b"250 test\r\n").await.unwrap(),
                    b"DATA\r\n" => {
                        sock.get_mut().write_all(b"354 ready\r\n").await.unwrap();
                        let mut lines = Vec::new();
                        loop {
                            let mut line = Vec::new();
                            sock.read_until(b'\n', &mut line).await.unwrap();
                            if line == b".\r\n" {
                                break;
                            }
                            lines.extend(line);
                        }
                        assert_eq!(lines, b"Subject: binary\r\n\r\n..\xff\r\n");
                        sock.get_mut()
                            .write_all(b"250 Delivered\r\n")
                            .await
                            .unwrap();
                        seen += 1;
                    }
                    _ => panic!("unexpected command"),
                };
            }
        });
        let local = LocalMail::new(
            "127.0.0.1".into(),
            port,
            "localhost".into(),
            false,
            false,
            false,
            None,
        )
        .unwrap();
        for (from, to) in [
            ("", "dest@example.invalid"),
            ("sender@bücher.example", "dest@bücher.example"),
        ] {
            timeout(
                Duration::from_secs(3),
                local.deliver(from, to, b"Subject: binary\r\n\r\n.\xff\r\n"),
            )
            .await
            .unwrap()
            .unwrap();
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn limits_concurrent_connections_to_ten_and_reuses_them_for_waiters() {
        use tokio::sync::{mpsc, watch};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (start, mut ready) = mpsc::unbounded_channel();
        let (release, gate) = watch::channel(false);
        let server = tokio::spawn(async move {
            let mut connections = 0usize;
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                connections += 1;
                let (start, mut gate) = (start.clone(), gate.clone());
                tokio::spawn(async move {
                    let mut wire = Wire::new(sock, CONNECT_TIMEOUT);
                    wire.write(b"220 ready\r\n").await.unwrap();
                    while let Ok(line) = wire.line(512).await {
                        if line.bytes == b"DATA\r\n" {
                            wire.write(b"354 continue\r\n").await.unwrap();
                            while wire.line(512).await.unwrap().bytes != b".\r\n" {}
                            start.send(connections).unwrap();
                            gate.wait_for(|go| *go).await.unwrap();
                        }
                        wire.write(b"250 OK\r\n").await.unwrap();
                    }
                });
            }
        });
        let service = LocalMail::new(
            "127.0.0.1".into(),
            port,
            "localhost".into(),
            false,
            false,
            false,
            None,
        )
        .unwrap();
        let mut senders = tokio::task::JoinSet::new();
        for _ in 0..11 {
            let service = service.clone();
            senders
                .spawn(async move { service.deliver("", "dest@example.invalid", b"body").await });
        }
        let mut ids = std::collections::HashSet::new();
        for _ in 0..10 {
            ids.insert(
                timeout(CONNECT_TIMEOUT, ready.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        assert_eq!(ids.len(), 10);
        assert!(
            timeout(Duration::from_millis(100), ready.recv())
                .await
                .is_err()
        );
        release.send(true).unwrap();
        assert!(
            ids.contains(
                &timeout(CONNECT_TIMEOUT, ready.recv())
                    .await
                    .unwrap()
                    .unwrap()
            )
        );
        while let Some(result) = senders.join_next().await {
            result.unwrap().unwrap();
        }
        server.abort();
    }

    #[tokio::test]
    async fn classifies_smtp_replies_for_queue_decisions() {
        for (status, permanent) in [(450, false), (550, true)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut sock = BufReader::new(listener.accept().await.unwrap().0);
                sock.get_mut().write_all(b"220 ready\r\n").await.unwrap();
                for reply in [
                    "250 OK".to_string(),
                    "250 OK".into(),
                    format!("{status} rejected"),
                ] {
                    let mut command = String::new();
                    sock.read_line(&mut command).await.unwrap();
                    sock.get_mut()
                        .write_all(format!("{reply}\r\n").as_bytes())
                        .await
                        .unwrap();
                }
            });
            let local = LocalMail::new(
                "127.0.0.1".into(),
                port,
                "localhost".into(),
                false,
                false,
                false,
                None,
            )
            .unwrap();
            let err = local
                .deliver("", "dest@example.invalid", b"raw")
                .await
                .unwrap_err();
            assert_eq!(
                (err.status, err.permanent, err.code.as_deref()),
                (Some(status), permanent, Some("EENVELOPE"))
            );
        }
    }

    #[tokio::test]
    async fn custom_ca_and_override_name_work_in_implicit_and_starttls_modes() {
        use rcgen::{CertifiedKey, generate_simple_self_signed};
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["mx.example.invalid".to_owned()]).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let cert_path = temp.path().join("cert.pem");
        let key_path = temp.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, signing_key.serialize_pem()).unwrap();
        for (implicit, require_tls) in [(true, true), (false, true), (false, false)] {
            let acceptor = tls::acceptor(cert_path.to_str(), key_path.to_str(), None)
                .unwrap()
                .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let socket = listener.accept().await.unwrap().0;
                let mut wire = Wire::new(socket, CONNECT_TIMEOUT);
                if !implicit {
                    wire.write(b"220 ready\r\n").await.unwrap();
                    assert!(wire.line(256).await.unwrap().bytes.starts_with(b"EHLO "));
                    wire.write(b"250-hello\r\n250 STARTTLS\r\n").await.unwrap();
                    assert_eq!(wire.line(256).await.unwrap().bytes, b"STARTTLS\r\n");
                    wire.write(b"220 Begin TLS\r\n").await.unwrap();
                }
                let encrypted = acceptor.accept(wire.into_stream()).await.unwrap();
                assert_eq!(
                    encrypted.get_ref().1.server_name(),
                    Some("mx.example.invalid")
                );
                let mut wire = Wire::new(encrypted, CONNECT_TIMEOUT);
                if implicit {
                    wire.write(b"220 ready\r\n").await.unwrap();
                }
                for (prefix, reply) in [
                    ("EHLO ", "250 Hello"),
                    ("MAIL FROM:", "250 Accepted"),
                    ("RCPT TO:", "250 Accepted"),
                    ("DATA", "354 Continue"),
                ] {
                    assert!(
                        wire.line(256)
                            .await
                            .unwrap()
                            .bytes
                            .starts_with(prefix.as_bytes())
                    );
                    wire.write(format!("{reply}\r\n").as_bytes()).await.unwrap();
                }
                assert_eq!(wire.line(256).await.unwrap().bytes, b"body\r\n");
                assert_eq!(wire.line(256).await.unwrap().bytes, b".\r\n");
                wire.write(b"250 Accepted\r\n").await.unwrap();
            });
            let local = LocalMail::new(
                "127.0.0.1".into(),
                port,
                "mx.example.invalid".into(),
                implicit,
                require_tls,
                true,
                cert_path.to_str(),
            )
            .unwrap();
            local
                .deliver("", "dest@example.invalid", b"body")
                .await
                .unwrap();
            server.await.unwrap();
        }
    }
}
