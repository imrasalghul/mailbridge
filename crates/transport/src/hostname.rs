//! SMTP greetings use operating-system and peer names independently of injected mail headers.
use hickory_resolver::{
    name_server::{NameServerPool, TokioConnectionProvider},
    proto::{
        DnsHandle,
        op::Query,
        rr::{RData, RecordType},
        xfer::{DnsRequestOptions, FirstAnswer},
    },
};
use std::{net::IpAddr, time::Duration};

pub(super) fn local() -> String {
    gethostname::gethostname()
        .to_string_lossy()
        .replace(['\r', '\n'], "")
}

pub(super) fn client_helo(host: &str) -> String {
    if !host.contains('.') {
        return "[127.0.0.1]".into();
    }
    let parts: Vec<_> = host.split('.').collect();
    if parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty() && part.len() <= 3 && part.bytes().all(|c| c.is_ascii_digit())
        })
    {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

pub(super) struct PeerNames {
    pool: Option<NameServerPool<TokioConnectionProvider>>,
    hosts: std::collections::HashMap<IpAddr, Option<String>>,
}

fn hosts_aliases(contents: &str) -> std::collections::HashMap<IpAddr, Option<String>> {
    use std::collections::HashMap;
    let mut names = HashMap::new();
    let mut aliases = HashMap::new();
    for line in contents.lines() {
        let mut words = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let Some(ip) = words.next().and_then(|ip| ip.parse::<IpAddr>().ok()) else {
            continue;
        };
        let Some(canonical) = words.next() else {
            continue;
        };
        let canonical = canonical.to_ascii_lowercase();
        names
            .entry(ip.to_canonical())
            .or_insert_with(|| canonical.clone());
        // c-ares merges hosts-file records with the same canonical hostname.
        // Debian commonly puts the aliases for both loopbacks on the ::1 line.
        if let Some(alias) = words.next() {
            aliases
                .entry(canonical)
                .or_insert_with(|| valid_peer_name(alias));
        }
    }
    names
        .into_iter()
        .map(|(ip, name)| (ip, aliases.get(&name).cloned().flatten()))
        .collect()
}

impl PeerNames {
    pub fn system() -> Self {
        let pool =
            hickory_resolver::system_conf::read_system_conf()
                .ok()
                .map(|(config, options)| {
                    NameServerPool::from_config(
                        config.name_servers().to_vec().into(),
                        options,
                        TokioConnectionProvider::default(),
                    )
                });
        #[cfg(windows)]
        let path = std::path::PathBuf::from(
            std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
        )
        .join(r"System32\drivers\etc\hosts");
        #[cfg(not(windows))]
        let path = "/etc/hosts";
        let hosts = std::fs::read_to_string(path)
            .ok()
            .map_or_else(Default::default, |s| hosts_aliases(&s));
        Self { pool, hosts }
    }

    #[cfg(test)]
    pub fn unavailable() -> Self {
        Self {
            pool: None,
            hosts: Default::default(),
        }
    }

    pub async fn reverse(&self, ip: IpAddr) -> String {
        let fallback = || format!("[{ip}]");
        if let Some(alias) = self.hosts.get(&ip) {
            return alias.clone().unwrap_or_else(fallback);
        }
        let Some(pool) = &self.pool else {
            return fallback();
        };
        // smtp-server asks its configured DNS resolver for a PTR and waits up to
        // 1500 ms. getnameinfo also consults /etc/hosts and can give another answer.
        let query = Query::query(ip.into(), RecordType::PTR);
        let response = pool
            .lookup(query, DnsRequestOptions::default())
            .first_answer();
        let Ok(Ok(response)) = tokio::time::timeout(Duration::from_millis(1500), response).await
        else {
            return fallback();
        };
        response
            .answers()
            .iter()
            .find_map(|rr| match rr.data() {
                RData::PTR(ptr) => Some(ptr.0.to_utf8()),
                _ => None,
            })
            .and_then(|name| valid_peer_name(&name))
            .unwrap_or_else(fallback)
    }
}

fn valid_peer_name(name: &str) -> Option<String> {
    if name.len() > 255 {
        return None;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let valid = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    valid.then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_helo_uses_node_fqdn_and_ip_fallbacks() {
        assert_eq!(client_helo("workstation"), "[127.0.0.1]");
        assert_eq!(client_helo("example.invalid"), "example.invalid");
        assert_eq!(client_helo("10.1.2.3"), "[10.1.2.3]");
        assert_eq!(
            valid_peer_name("MAIL.EXAMPLE.INVALID."),
            Some("mail.example.invalid".into())
        );
        assert_eq!(valid_peer_name("-invalid.example"), None);
        let dual_stack =
            hosts_aliases("127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback");
        assert_eq!(
            dual_stack[&"127.0.0.1".parse::<IpAddr>().unwrap()].as_deref(),
            Some("ip6-localhost")
        );
        let aliases =
            hosts_aliases("127.0.0.1 localhost\n192.0.2.1 server server.example # comment");
        assert_eq!(aliases[&"127.0.0.1".parse::<IpAddr>().unwrap()], None);
        assert_eq!(
            aliases[&"192.0.2.1".parse::<IpAddr>().unwrap()].as_deref(),
            Some("server.example")
        );
    }
}
