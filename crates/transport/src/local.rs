//! Pooled raw SMTP delivery to the configured local mail server.
use crate::{TransportError, flag, optional, setting, tls, wire::Wire};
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
    port: u16,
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

// An international domain alone does not require SMTPUTF8. Nodemailer sends its
// ASCII form unless the local part already needs UTF-8.
fn smtp_mailbox(address: &str) -> Cow<'_, str> {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return Cow::Borrowed(address);
    };
    if address.is_ascii() && !domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Cow::Borrowed(address);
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

impl LocalMail {
    /// Load the local SMTP and TLS settings. Invalid ports or CA files fail startup.
    pub fn from_env() -> Result<Self, TransportError> {
        let host = setting("LOCAL_MAIL_HOST", "127.0.0.1");
        let port = setting("LOCAL_MAIL_PORT", "25")
            .parse()
            .map_err(TransportError::temporary)?;
        let name = setting("LOCAL_MAIL_TLS_SERVERNAME", &host);
        Self::new(
            host,
            port,
            name,
            flag("LOCAL_MAIL_SECURE", false),
            flag("LOCAL_MAIL_REQUIRE_TLS", true),
            flag("LOCAL_MAIL_TLS_REJECT_UNAUTHORIZED", true),
            optional("LOCAL_MAIL_TLS_CA_FILE").as_deref(),
        )
    }

    fn new(
        host: String,
        port: u16,
        name: String,
        secure: bool,
        require_tls: bool,
        verify: bool,
        ca: Option<&str>,
    ) -> Result<Self, TransportError> {
        let servername = ServerName::try_from(name).map_err(TransportError::temporary)?;
        Ok(Self(Arc::new(Pool {
            host,
            port,
            servername,
            secure,
            require_tls,
            tls: tls::connector(verify, ca)?,
            idle: Mutex::new(Vec::new()),
            slots: Semaphore::new(10),
        })))
    }

    /// Deliver exactly one envelope recipient. An empty sender is a valid return path.
    pub async fn deliver(&self, from: &str, to: &str, raw: &[u8]) -> Result<(), TransportError> {
        let (from, to) = (from.trim(), to.trim());
        if to.is_empty()
            || [from, to]
                .iter()
                .any(|s| s.contains(['\r', '\n', '<', '>', '\0']))
        {
            return Err(TransportError::smtp(
                "EENVELOPE",
                None,
                "invalid SMTP envelope",
            ));
        }
        let (from, to) = (smtp_mailbox(from), smtp_mailbox(to));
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
        let utf8 = (!from.is_ascii() || !to.is_ascii()) && session.has("SMTPUTF8");
        session
            .command(
                &format!("MAIL FROM:<{from}>{}", if utf8 { " SMTPUTF8" } else { "" }),
                2,
                "EENVELOPE",
            )
            .await?;
        session
            .command(&format!("RCPT TO:<{to}>"), 2, "EENVELOPE")
            .await?;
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
        let socket = timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((cfg.host.as_str(), cfg.port)),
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
    fn canonicalizes_newlines_and_dot_stuffs_while_preserving_binary_octets() {
        assert_eq!(
            smtp_data(b".a\r.b\n.c\r\n\xff"),
            b"..a\r\n..b\r\n..c\r\n\xff\r\n.\r\n"
        );
        assert_eq!(smtp_data(b""), b"\r\n.\r\n");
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
