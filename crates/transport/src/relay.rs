//! Trusted, CIDR-restricted SMTP submission.
use crate::{TransportError, fallback_sender, flag, optional, setting, tls, wire::Wire};
use indexmap::IndexMap;
use ipnet::IpNet;
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

/// Completed SMTP DATA transaction. The caller owns enqueueing and auditing.
pub struct RelayMessage {
    pub session_id: String,
    pub source_ip: String,
    pub secure: bool,
    pub from: String,
    pub to: Vec<String>,
    pub raw: Vec<u8>,
}

/// SMTP error reply returned by the acceptance callback.
pub struct RelayReply {
    pub code: u16,
    pub message: String,
}

/// Listening policy and certificate material for the trusted SMTP relay.
pub struct Relay {
    name: String,
    peer_names: crate::hostname::PeerNames,
    log: crate::TransportLog,
    cidrs: Vec<IpNet>,
    tls: Option<TlsAcceptor>,
    require_tls: bool,
    size: usize,
    idle: Duration,
    fallback: String,
}

#[derive(Default)]
struct Envelope {
    from: Option<String>,
    to: IndexMap<String, String>,
}

impl Relay {
    /// Read the relay policy, rejecting invalid CIDRs and missing required TLS configuration.
    pub fn from_env() -> Result<Self, TransportError> {
        let cidrs = setting("SMTP_RELAY_ALLOWED_CIDRS", "127.0.0.1/32,::1/128")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_cidr)
            .collect::<Result<_, _>>()?;
        let require_tls =
            flag("SMTP_RELAY_REQUIRE_TLS", true) && !flag("SMTP_RELAY_ALLOW_INSECURE", false);
        let tls = tls::acceptor(
            optional("SMTP_RELAY_TLS_CERT_FILE").as_deref(),
            optional("SMTP_RELAY_TLS_KEY_FILE").as_deref(),
            optional("SMTP_RELAY_TLS_CA_FILE").as_deref(),
        )?;
        if require_tls && tls.is_none() {
            return Err(TransportError::temporary(
                "SMTP relay TLS is required but SMTP_RELAY_TLS_CERT_FILE and SMTP_RELAY_TLS_KEY_FILE are not configured",
            ));
        }
        let size = setting("SMTP_RELAY_MAX_MESSAGE_BYTES", "52428800")
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                TransportError::temporary(
                    "SMTP relay maximum message size must be a positive integer",
                )
            })?;
        let idle = setting("SMTP_RELAY_SOCKET_TIMEOUT_MS", "120000")
            .parse()
            .map_err(TransportError::temporary)?;
        Ok(Self {
            cidrs,
            tls,
            require_tls,
            size,
            idle: Duration::from_millis(if idle == 0 { 60_000 } else { idle }),
            fallback: fallback_sender(),
            name: crate::hostname::local(),
            peer_names: crate::hostname::PeerNames::system(),
            log: crate::TransportLog::new(
                format!(
                    "[SMTP->{}]",
                    setting("RELAY_UPSTREAM_PROVIDER", "cloudflare")
                        .trim()
                        .to_lowercase()
                ),
                true,
            ),
        })
    }

    /// Handle SMTP until the listener closes. Each accepted DATA waits for the callback's result.
    pub async fn serve<F, Fut>(self, listener: TcpListener, accept: F) -> io::Result<()>
    where
        F: Fn(RelayMessage) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), RelayReply>> + Send + 'static,
    {
        let relay = Arc::new(self);
        let accept = Arc::new(accept);
        loop {
            let (sock, remote) = listener.accept().await?;
            let (relay, accept) = (Arc::clone(&relay), Arc::clone(&accept));
            tokio::spawn(async move {
                if let Err(e) = relay
                    .session(sock, remote.ip().to_canonical(), &*accept)
                    .await
                {
                    // Normal disconnects need no logging. Stream errors contain no mail body.
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                    ) {
                        eprintln!("[SMTP] relay session ended: {e}");
                    }
                }
            });
        }
    }

    async fn session<F, Fut>(&self, sock: TcpStream, ip: IpAddr, accept: &F) -> io::Result<()>
    where
        F: Fn(RelayMessage) -> Fut,
        Fut: Future<Output = Result<(), RelayReply>>,
    {
        sock.set_nodelay(true)?;
        let mut wire = Wire::new(sock, self.idle);
        let id = Uuid::new_v4().to_string();
        self.log
            .event(|| format!("Connection opened sessionId={id} remoteAddress={ip}"));
        if !self.cidrs.iter().any(|c| c.contains(&ip)) {
            return wire
                .write(format!("554 SMTP relay connection from {ip} is not allowed\r\n").as_bytes())
                .await;
        }
        let peer_name = self.peer_names.reverse(ip).await;
        let hello = format!("{} Nice to meet you, {peer_name}", self.name);
        wire.write(format!("220 {} ESMTP\r\n", self.name).as_bytes())
            .await?;
        let mut secure = false;
        let mut greeted = false;
        let mut env = Envelope::default();
        let mut unrecognized = 0u8;
        loop {
            let line = match wire.line(16 * 1024).await {
                Ok(line) => line,
                Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                    return wire.write(b"421 Timeout - closing connection\r\n").await;
                }
                Err(err) => return Err(err),
            };
            if line.overflow {
                wire.write(b"500 SMTP command too long\r\n").await?;
                return Ok(());
            }
            let Ok(line) = std::str::from_utf8(&line.bytes) else {
                wire.write(b"501 Invalid command encoding\r\n").await?;
                continue;
            };
            let line = line
                .trim_end_matches('\n')
                .strip_suffix('\r')
                .unwrap_or(line.trim_end_matches('\n'));
            if line.chars().any(char::is_control) {
                wire.write(b"501 Invalid command syntax\r\n").await?;
                continue;
            }
            let (verb, args) = line.split_once(' ').unwrap_or((line, ""));
            let response = match verb.to_ascii_uppercase().as_str() {
                "EHLO" | "HELO" => {
                    if args.split_ascii_whitespace().count() != 1
                        || args.trim().encode_utf16().count() > 300
                    {
                        "501 A hostname is required"
                    } else {
                        greeted = true;
                        env = Envelope::default();
                        if verb.eq_ignore_ascii_case("EHLO") {
                            let extension = if !secure && self.tls.is_some() {
                                "250-STARTTLS\r\n"
                            } else {
                                ""
                            };
                            wire.write(format!("250-{hello}\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n{extension}250 SIZE {}\r\n",self.size).as_bytes()).await?;
                            continue;
                        }
                        wire.write(format!("250 {hello}\r\n").as_bytes()).await?;
                        continue;
                    }
                }
                "NOOP" => "250 OK",
                "RSET" => {
                    env = Envelope::default();
                    "250 Flushed"
                }
                "QUIT" => {
                    wire.write(b"221 Bye\r\n").await?;
                    return Ok(());
                }
                "HELP" => "214 See https://tools.ietf.org/html/rfc5321 for details",
                "VRFY" if args.trim().is_empty() => "501 VRFY requires an address",
                "VRFY" => "252 Cannot verify user",
                "STARTTLS" if !secure && self.tls.is_some() => {
                    if !args.is_empty() {
                        "501 STARTTLS takes no arguments"
                    } else {
                        let acceptor = self.tls.as_ref().expect("matched enabled TLS");
                        wire.write(b"220 Ready to start TLS\r\n").await?;
                        let sock =
                            timeout(self.idle, acceptor.accept(wire.into_stream())).await??;
                        wire = Wire::new(sock, self.idle);
                        env = Envelope::default();
                        secure = true;
                        greeted = false;
                        continue;
                    }
                }
                "MAIL" | "RCPT" | "DATA" if !greeted => "503 Send EHLO or HELO first",
                "MAIL" | "RCPT" | "DATA" if self.require_tls && !secure => {
                    "530 SMTP relay requires STARTTLS before message submission"
                }
                "MAIL" => match path(args, true, self.size, secure, env.from.is_some()) {
                    Err(reply) => reply,
                    Ok(address) => {
                        self.log.event(|| {
                            format!(
                                "MAIL FROM accepted sessionId={id} sender={}",
                                if address.is_empty() {
                                    "unknown"
                                } else {
                                    &address
                                }
                            )
                        });
                        env.from = Some(address);
                        "250 Accepted"
                    }
                },
                "RCPT" => match path(args, false, self.size, secure, env.from.is_some()) {
                    Err(reply) => reply,
                    Ok(address) => {
                        self.log
                            .event(|| format!("RCPT accepted sessionId={id} recipient={address}"));
                        env.to.insert(address.to_lowercase(), address);
                        "250 Accepted"
                    }
                },
                "DATA" if !args.is_empty() => "501 DATA takes no arguments",
                "DATA" if env.to.is_empty() => "503 Need RCPT command",
                "DATA" => {
                    wire.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await?;
                    let envelope = std::mem::take(&mut env);
                    let result = match receive_data(&mut wire, self.size).await {
                        Ok(raw) => raw,
                        Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                            return wire.write(b"421 Timeout - closing connection\r\n").await;
                        }
                        Err(err) => return Err(err),
                    };
                    unrecognized = 0;
                    let Some(raw) = result else {
                        wire.write(
                            format!(
                                "552 Message exceeds SMTP relay size limit of {} bytes\r\n",
                                self.size
                            )
                            .as_bytes(),
                        )
                        .await?;
                        continue;
                    };
                    let message = RelayMessage {
                        session_id: id.clone(),
                        source_ip: ip.to_string(),
                        secure,
                        from: envelope
                            .from
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| self.fallback.clone()),
                        to: envelope.to.into_values().collect(),
                        raw,
                    };
                    self.log.event(|| format!("Received message from local relay client sessionId={id} from={} to={} rcptCount={} rawSizeBytes={} secure={secure}",
                        message.from,message.to.join(","),message.to.len(),message.raw.len()));
                    match accept(message).await {
                        Ok(()) => "250 Message accepted",
                        Err(err) => {
                            let code = if (400..600).contains(&err.code) {
                                err.code
                            } else {
                                451
                            };
                            let clean: String = err
                                .message
                                .chars()
                                .map(|c| if c.is_control() { ' ' } else { c })
                                .take(450)
                                .collect();
                            wire.write(format!("{code} {clean}\r\n").as_bytes()).await?;
                            continue;
                        }
                    }
                }
                _ => {
                    unrecognized += 1;
                    if unrecognized >= 10 {
                        return wire.write(b"421 Too many unrecognized commands\r\n").await;
                    }
                    "500 Command unrecognized"
                }
            };
            wire.write(format!("{response}\r\n").as_bytes()).await?;
        }
    }
}

fn parse_cidr(value: &str) -> Result<IpNet, TransportError> {
    // Node treats mapped dotted IPv4 literals as IPv4, including its prefix length.
    let address = value
        .strip_prefix("::ffff:")
        .or_else(|| value.strip_prefix("::FFFF:"))
        .unwrap_or(value);
    address
        .parse::<IpNet>()
        .or_else(|_| address.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| TransportError::temporary(format!("Invalid SMTP relay CIDR: {value}")))
}

async fn receive_data(wire: &mut Wire, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let mut raw = Vec::new();
    let mut oversized = false;
    let mut boundary = true;
    loop {
        let remaining = if oversized { 0 } else { limit - raw.len() };
        let line = wire.line(remaining.saturating_add(1).max(3)).await?;
        if boundary && !line.overflow && line.bytes == b".\r\n" {
            return Ok((!oversized).then_some(raw));
        }
        boundary = line.crlf;
        let data = line
            .bytes
            .strip_prefix(b"..")
            .map_or(&line.bytes[..], |_| &line.bytes[1..]);
        if line.overflow || data.len() > remaining {
            oversized = true;
        } else if !oversized {
            raw.extend_from_slice(data);
        }
    }
}

fn path(
    args: &str,
    sender: bool,
    limit: usize,
    secure: bool,
    has_sender: bool,
) -> Result<String, &'static str> {
    const BAD: &str = "501 Bad envelope address syntax";
    let (kind, args) = args.split_once(':').ok_or(BAD)?;
    if !kind
        .trim()
        .eq_ignore_ascii_case(if sender { "FROM" } else { "TO" })
    {
        return Err(BAD);
    }
    let mut words = args.split_ascii_whitespace();
    let address = words
        .next()
        .and_then(|s| s.strip_prefix('<'))
        .and_then(|s| s.strip_suffix('>'))
        .ok_or(BAD)?;
    let address = if address.starts_with('@') {
        address.split_once(':').map_or(address, |(_, s)| s)
    } else {
        address
    };
    let address = normalize_address(address, sender).ok_or(BAD)?;
    let mut parameters = IndexMap::new();
    for param in words {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let key = key.to_ascii_uppercase();
        if value.is_empty()
            && matches!(
                (sender, key.as_str()),
                (true, "SIZE" | "BODY" | "RET" | "ENVID") | (false, "NOTIFY" | "ORCPT")
            )
        {
            return Err("501 Missing ESMTP parameter value");
        }
        let value = decode_xtext(value).ok_or(BAD)?;
        if parameters.insert(key, value).is_some() {
            return Err("501 Duplicate ESMTP parameter");
        }
    }
    if sender && has_sender {
        return Err("503 Nested MAIL command");
    }
    if !sender && !has_sender {
        return Err("503 Need MAIL command");
    }
    for (key, value) in parameters {
        let upper = value.to_ascii_uppercase();
        match (sender, key.as_str()) {
            (true, "SIZE") => {
                if value.len() > 20
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err("501 Bad message size syntax");
                }
                if value.parse::<u128>().unwrap_or(u128::MAX) > limit as u128 {
                    return Err("552 Message exceeds fixed maximum message size");
                }
            }
            (true, "BODY") if !matches!(upper.as_str(), "7BIT" | "8BITMIME") => {
                return Err("501 Unsupported BODY");
            }
            (true, "REQUIRETLS") if !secure => return Err("530 REQUIRETLS requires TLS"),
            (true, "SMTPUTF8" | "REQUIRETLS") if !value.is_empty() => {
                return Err("501 Unexpected parameter value");
            }
            _ => {}
        }
    }
    Ok(address)
}

/// Decode RFC 3461 uppercase +XX parameter escapes before validation.
fn decode_xtext(value: &str) -> Option<String> {
    let mut chars = value.chars().peekable();
    let mut out = String::new();
    while let Some(mut c) = chars.next() {
        if c == '+' {
            let mut peek = chars.clone();
            if let (Some(a), Some(b)) = (peek.next(), peek.next()) {
                let hex = |ch: char| {
                    if ch.is_ascii_lowercase() {
                        None
                    } else {
                        ch.to_digit(16)
                    }
                };
                if let (Some(hi), Some(lo)) = (hex(a), hex(b)) {
                    c = char::from_u32((hi << 4) | lo)?;
                    chars = peek;
                }
            }
        }
        if c.is_control() {
            return None;
        }
        out.push(c);
    }
    Some(out)
}

fn normalize_address(address: &str, sender: bool) -> Option<String> {
    if (sender && address.is_empty()) || (!sender && address.eq_ignore_ascii_case("postmaster")) {
        return Some(address.to_owned());
    }
    if address.len() > 253
        || address.contains(['<', '>', '\u{200b}', '\u{2060}', '\u{feff}'])
        || address.chars().any(char::is_control)
    {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    if local.is_empty() || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return None;
    }
    let domain = if let Some(ip) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        if let Some((_, addr)) = ip
            .split_once(':')
            .filter(|(kind, _)| kind.eq_ignore_ascii_case("ipv6"))
        {
            format!("[IPv6:{}]", addr.parse::<Ipv6Addr>().ok()?)
        } else {
            format!("[{}]", ip.parse::<Ipv4Addr>().ok()?)
        }
    } else {
        if domain.is_empty()
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
            || domain.contains(".-")
            || domain.contains("-.")
            || !domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || !c.is_ascii() || matches!(c, '.' | '-'))
        {
            return None;
        }
        idna::domain_to_unicode(domain).0
    };
    Some(format!("{local}@{domain}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;
    fn relay(size: usize) -> Relay {
        Relay {
            cidrs: vec![parse_cidr("127.0.0.1/32").unwrap()],
            tls: None,
            require_tls: false,
            size,
            idle: Duration::from_secs(5),
            fallback: "bounce@example.invalid".into(),
            name: crate::hostname::local(),
            peer_names: crate::hostname::PeerNames::unavailable(),
            log: crate::TransportLog::new("[SMTP->test]".into(), true),
        }
    }

    #[test]
    fn validates_envelope_and_cidr_policy() {
        assert!(
            parse_cidr("::ffff:127.0.0.1/32")
                .unwrap()
                .contains(&"127.0.0.1".parse::<IpAddr>().unwrap())
        );
        assert!(parse_cidr("bad-prefix/129").is_err());
        assert_eq!(
            path("from:<> SIZE=12", true, 10, true, false),
            Err("552 Message exceeds fixed maximum message size")
        );
        assert!(path("to:<a..b@example.invalid>", false, 10, true, true).is_err());
        assert!(path("to:<postmaster>", false, 10, false, true).is_ok());
        assert!(path("from:<x@example.invalid> SIZE", true, 10, true, false).is_err());
    }

    async fn start(relay: Relay) -> (Wire, mpsc::UnboundedReceiver<RelayMessage>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, receiver) = mpsc::unbounded_channel();
        tokio::spawn(relay.serve(listener, move |m| {
            let reject = m.from == "reject@example.invalid";
            sender.send(m).unwrap();
            async move {
                if reject {
                    Err(RelayReply {
                        code: 550,
                        message: "Rejected".into(),
                    })
                } else {
                    Ok(())
                }
            }
        }));
        (
            Wire::new(
                TcpStream::connect(address).await.unwrap(),
                Duration::from_secs(3),
            ),
            receiver,
        )
    }

    async fn expect_response(wire: &mut Wire, code: &[u8]) {
        loop {
            let line = wire.line(512).await.unwrap().bytes;
            assert_eq!(&line[..3], code, "{}", String::from_utf8_lossy(&line));
            if line[3] != b'-' {
                break;
            }
        }
    }

    #[tokio::test]
    async fn enforces_remote_and_tls_policy_before_acceptance() {
        let mut config = relay(128);
        config.cidrs.clear();
        let (mut wire, _) = start(config).await;
        expect_response(&mut wire, b"554").await;
        let mut config = relay(128);
        config.require_tls = true;
        let (mut wire, _) = start(config).await;
        expect_response(&mut wire, b"220").await;
        wire.write(b"EHLO test\r\nMAIL FROM:<a@example.invalid>\r\n")
            .await
            .unwrap();
        expect_response(&mut wire, b"250").await;
        expect_response(&mut wire, b"530").await;
    }

    #[tokio::test]
    async fn relay_drains_oversize_and_accepts_next_transaction_with_fallback_and_binary() {
        let (mut wire, mut events) = start(relay(8)).await;
        expect_response(&mut wire, b"220").await;
        wire.write(b"EHLO test\r\nMAIL FROM:<>\r\nRCPT TO:<a@example.invalid>\r\nDATA\r\n0123456789012345\r\n.\r\n").await.unwrap();
        for code in [b"250", b"250", b"250", b"354", b"552"] {
            expect_response(&mut wire, code).await;
        }
        assert!(events.try_recv().is_err());
        wire.write(b"MAIL FROM:<>\r\nRCPT TO:<a@example.invalid>\r\nRCPT TO:<A@example.invalid>\r\nRCPT TO:<b@example.invalid>\r\nDATA\r\n..\xff\r\n.\r\n").await.unwrap();
        for code in [b"250", b"250", b"250", b"250", b"354", b"250"] {
            expect_response(&mut wire, code).await;
        }
        let event = events.recv().await.unwrap();
        assert_eq!(event.raw, b".\xff\r\n");
        assert_eq!(event.to, ["A@example.invalid", "b@example.invalid"]);
        assert_eq!(event.from, "bounce@example.invalid");
        assert_eq!(event.source_ip, "127.0.0.1");
        wire.write(
            b"MAIL FROM:<reject@example.invalid>\r\nRCPT TO:<a@example.invalid>\r\nDATA\r\n.\r\n",
        )
        .await
        .unwrap();
        for code in [b"250", b"250", b"354", b"550"] {
            expect_response(&mut wire, code).await;
        }
        assert_eq!(events.recv().await.unwrap().session_id, event.session_id);
    }
}

#[cfg(test)]
mod oracle {
    use super::*;
    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use serde_json::{Value, json};
    use tokio_rustls::rustls::pki_types::ServerName;

    #[tokio::test]
    #[ignore = "requires npm ci in the repository for the Node SMTP oracle"]
    async fn differential_capabilities_and_envelope_codes_match_smtp_server() {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["mx.example.invalid".to_owned()]).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let cert_path = temp.path().join("cert.pem");
        let key_path = temp.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, signing_key.serialize_pem()).unwrap();
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/smtp-oracle.cjs");
        async fn read(wire: &mut Wire) -> Vec<String> {
            let mut lines = Vec::new();
            loop {
                let line = String::from_utf8(wire.line(512).await.unwrap().bytes).unwrap();
                let end = line.as_bytes()[3] != b'-';
                lines.push(line.trim_end().to_owned());
                if end {
                    return lines;
                }
            }
        }
        async fn capabilities(wire: &mut Wire) -> Vec<String> {
            wire.write(b"EHLO example.invalid\r\n").await.unwrap();
            read(wire).await
        }
        for encrypted in [false, true] {
            let mut node = std::process::Command::new("node");
            node.arg(&script);
            if encrypted {
                node.args([&cert_path, &key_path]);
            }
            let result = node.output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let expected: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(
                format!(
                    "EHLO {}",
                    crate::hostname::client_helo(&crate::hostname::local())
                ),
                expected["clientGreeting"]
            );
            let tls = encrypted.then(|| {
                tls::acceptor(cert_path.to_str(), key_path.to_str(), None)
                    .unwrap()
                    .unwrap()
            });
            let server = Relay {
                cidrs: vec![parse_cidr("127.0.0.1").unwrap()],
                tls,
                require_tls: false,
                size: 32,
                idle: Duration::from_secs(5),
                fallback: "postmaster@localhost".into(),
                name: crate::hostname::local(),
                peer_names: crate::hostname::PeerNames::system(),
                log: crate::TransportLog::new("[SMTP->test]".into(), true),
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(server.serve(listener, |_| async { Ok(()) }));
            let mut wire = Wire::new(
                TcpStream::connect(address).await.unwrap(),
                Duration::from_secs(5),
            );
            assert_eq!(json!(read(&mut wire).await), expected["greeting"]);
            wire.write(b"HELO example.invalid\r\n").await.unwrap();
            assert_eq!(json!(read(&mut wire).await), expected["helo"]);
            assert_eq!(json!(capabilities(&mut wire).await), expected["clear"]);
            if encrypted {
                wire.write(b"STARTTLS\r\n").await.unwrap();
                assert!(read(&mut wire).await[0].starts_with("220"));
                let stream = tls::connector(true, cert_path.to_str())
                    .unwrap()
                    .connect(
                        ServerName::try_from("mx.example.invalid").unwrap(),
                        wire.into_stream(),
                    )
                    .await
                    .unwrap();
                wire = Wire::new(stream, Duration::from_secs(5));
                assert_eq!(json!(capabilities(&mut wire).await), expected["secure"]);
            }
            for (command, code) in expected["commands"]
                .as_array()
                .unwrap()
                .iter()
                .zip(expected["codes"].as_array().unwrap())
            {
                wire.write(format!("{}\r\n", command.as_str().unwrap()).as_bytes())
                    .await
                    .unwrap();
                let reply = read(&mut wire).await;
                assert_eq!(
                    reply[0][..3].parse::<u16>().unwrap(),
                    code.as_u64().unwrap() as u16,
                    "{command} {reply:?}"
                );
            }
        }
    }
}
