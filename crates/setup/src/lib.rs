//! Interactive operator setup for a Compose checkout or a Debian installation.

mod config;
mod deploy;
mod files;
mod plugins;

use anyhow::{Context, Result, bail, ensure};
use config::{Env, Worker, bool_setting, env_value, prior_worker, render_env, setting};
use deploy::Deployment;
use files::{ensure_pair, host_path, load_pair, mkdir, public_from, read, secret, write};
use mailbridge_env::parse_env;
use plugins::Registry;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};

struct Prompt<'a> {
    input: &'a mut dyn BufRead,
    output: &'a mut dyn Write,
}
impl Prompt<'_> {
    fn ask(&mut self, label: &str, default: &str) -> Result<String> {
        write!(self.output, "{label}")?;
        if !default.is_empty() {
            write!(self.output, " [{default}]")?;
        }
        write!(self.output, ": ")?;
        self.output.flush()?;
        let mut answer = String::new();
        if self.input.read_line(&mut answer)? == 0 {
            bail!("Setup input ended before all questions were answered");
        }
        let answer = answer.trim();
        Ok(if answer.is_empty() { default } else { answer }.into())
    }
    fn yes(&mut self, label: &str, default: bool) -> Result<bool> {
        let answer = self.ask(
            &format!("{label} [{}]", if default { "Y/n" } else { "y/N" }),
            "",
        )?;
        Ok(if answer.is_empty() {
            default
        } else {
            matches!(
                answer.to_ascii_lowercase().as_str(),
                "y" | "yes" | "true" | "1"
            )
        })
    }
    fn choice(&mut self, label: &str, choices: &[&str], default: &str) -> Result<String> {
        loop {
            let answer = self
                .ask(&format!("{label} ({})", choices.join("/")), default)?
                .to_ascii_lowercase();
            if choices.contains(&answer.as_str()) {
                return Ok(answer);
            }
            writeln!(self.output, "Choose one of: {}", choices.join(", "))?;
        }
    }
}

struct Paths {
    env: PathBuf,
    toml: PathBuf,
    key_dir: PathBuf,
    queue: PathBuf,
    plugin_dir: PathBuf,
    lock: PathBuf,
    config: PathBuf,
    runtime: Env,
}
impl Paths {
    fn new(cwd: &Path, system: bool, existing: &Env) -> Self {
        let data = setting(
            existing,
            "DATA_DIR",
            if system {
                "/var/lib/mailbridge"
            } else {
                "/app/data"
            },
        );
        let key = setting(
            existing,
            "MAILBRIDGE_PRIVATE_KEY_PATH",
            if system {
                "/etc/mailbridge/keys/mailbridge-r2-private.pem"
            } else {
                "/app/secrets/mailbridge-r2-private.pem"
            },
        );
        let env_file = if system { "mailbridge.env" } else { ".env" };
        let plugin_dir = setting(
            existing,
            "MAILBRIDGE_PLUGIN_DIR",
            &if system {
                "/var/lib/mailbridge/plugins".into()
            } else {
                format!("{data}/plugins")
            },
        )
        .to_owned();
        let lock = setting(
            existing,
            "MAILBRIDGE_PLUGIN_LOCKFILE",
            &if system {
                "/etc/mailbridge/plugins.lock.json".into()
            } else {
                format!("{data}/plugins.lock.json")
            },
        )
        .to_owned();
        let config = setting(
            existing,
            "MAILBRIDGE_PLUGIN_CONFIG_FILE",
            &if system {
                "/etc/mailbridge/plugins.config.json".into()
            } else {
                format!("{data}/plugins.config.json")
            },
        )
        .to_owned();
        let runtime = Env::from([
            ("DATA_DIR".into(), data.into()),
            (
                "SECRETS_DB_PATH".into(),
                setting(
                    existing,
                    "SECRETS_DB_PATH",
                    if system {
                        "/var/lib/mailbridge/secrets.db"
                    } else {
                        "/app/secrets/secrets.db"
                    },
                )
                .into(),
            ),
            ("MAILBRIDGE_PLUGIN_DIR".into(), plugin_dir.clone()),
            ("MAILBRIDGE_PLUGIN_LOCKFILE".into(), lock.clone()),
            ("MAILBRIDGE_PLUGIN_CONFIG_FILE".into(), config.clone()),
            ("MAILBRIDGE_PRIVATE_KEY_PATH".into(), key.into()),
        ]);
        Self {
            env: cwd.join(env_file),
            toml: cwd.join("wrangler.toml"),
            key_dir: cwd.join(if system { "keys" } else { "secrets" }),
            queue: host_path(cwd, data, system).join("queue"),
            plugin_dir: host_path(cwd, &plugin_dir, system),
            lock: host_path(cwd, &lock, system),
            config: host_path(cwd, &config, system),
            runtime,
        }
    }
}

struct PluginChoices {
    config: Value,
    selections: Vec<Value>,
    required: Option<String>,
}
impl PluginChoices {
    fn select(
        &mut self,
        registry: &Registry,
        prompt: &mut Prompt<'_>,
        env: &mut Env,
        label: &str,
        provider: Option<&str>,
    ) -> Result<Option<String>> {
        let spec = prompt.ask(&format!("Exact npm package/version for {label}"), "")?;
        let candidate = registry.candidate(&spec)?;
        let manifest = &candidate["manifest"];
        let id = manifest["id"]
            .as_str()
            .context("Invalid candidate plugin ID")?;
        if let Some(expected) = provider {
            ensure!(
                manifest["type"] == "provider" && (expected == "community" || expected == id),
                "{spec} does not declare the requested {expected} provider"
            );
        }
        for kind in ["config", "secrets"] {
            let fields: Vec<(&str, &Value)> = match &manifest[kind] {
                Value::Array(names) => names
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(|n| (n, &Value::Null))
                            .context("Invalid plugin field")
                    })
                    .collect::<Result<_>>()?,
                Value::Object(map) => map.iter().map(|(k, v)| (k.as_str(), v)).collect(),
                _ => bail!("Invalid plugin fields"),
            };
            let mut values = json!({});
            for (name, schema) in fields {
                if kind == "config" {
                    let default = self.config[id]
                        .get(name)
                        .filter(|v| !v.is_null())
                        .or_else(|| schema.get("default"));
                    let default = default
                        .map(|v| {
                            v.as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| v.to_string())
                        })
                        .unwrap_or_default();
                    values[name] = json!(prompt.ask(&format!("{id} {name}"), &default)?);
                } else {
                    let answer =
                        prompt.ask(&format!("{id} {name} (secret, blank keeps existing)"), "")?;
                    if !answer.is_empty() {
                        env.insert(
                            format!(
                                "MAILBRIDGE_PLUGIN_{}_{}",
                                id.to_ascii_uppercase().replace('-', "_"),
                                name
                            ),
                            answer,
                        );
                    }
                }
            }
            if kind == "config" && values.as_object().is_some_and(|o| !o.is_empty()) {
                self.config[id] = values;
            }
        }
        registry.validate(Some(manifest), None, &self.config, env)?;
        self.selections
            .push(json!({"id":id,"npmRelease":candidate["npmRelease"]}));
        Ok(Some(id.into()))
    }
}
fn config_file(path: &Path, links: bool) -> Result<Value> {
    let value = match read(path, links)? {
        Some(s) => serde_json::from_str(&s)
            .context("Invalid plugin configuration; check its file and settings")?,
        None => json!({}),
    };
    ensure!(
        value
            .as_object()
            .is_some_and(|o| o.values().all(Value::is_object)),
        "Invalid plugin configuration; check its file and settings"
    );
    Ok(value)
}
fn ensure_queue_key(env: &Env, dir: &Path) -> Result<()> {
    if !setting(env, "QUEUE_MASTER_KEY", "").is_empty() {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for item in entries {
        if item?.file_name().to_string_lossy().ends_with(".eml") {
            bail!(
                "Existing queued mail requires its original QUEUE_MASTER_KEY. Restore the configuration before rerunning setup."
            );
        }
    }
    Ok(())
}
fn defaults() -> Env {
    [
        ("PORT", "3090"),
        ("SMTP_RELAY_PORT", "2525"),
        ("SMTP_RELAY_SOCKET_TIMEOUT_MS", "120000"),
        ("SMTP_RELAY_MAX_MESSAGE_BYTES", "52428800"),
        ("MAILBRIDGE_VERBOSE_LOGGING", "true"),
        ("QUEUE_MAX_ATTEMPTS", "20"),
        ("AUDIT_LOG_RETENTION_DAYS", "1"),
        ("CLOUDFLARED_LOGLEVEL", "info"),
        ("LOCAL_MAIL_SECURE", "false"),
        ("LOCAL_MAIL_TLS_REJECT_UNAUTHORIZED", "true"),
        ("SMTP_RELAY_VERBOSE_LOGGING", "true"),
        ("SMTP_RELAY_INJECT_HEADERS", "true"),
        (
            "POSTMARK_SPAMCHECK_URL",
            "https://spamcheck.postmarkapp.com/filter",
        ),
        ("SPAMD_HOST", "127.0.0.1"),
        ("SPAMD_PORT", "783"),
        ("SPAMD_STARTUP_ATTEMPTS", "30"),
        ("SPAMC_TIMEOUT_MS", "10000"),
        ("SPAMC_FAIL_OPEN", "false"),
        ("SA_BLOCK_THRESHOLD", "12"),
        ("SA_QUESTIONABLE_THRESHOLD", "5"),
        ("SPAM_SCL_SCORE", "9"),
        ("SPAM_SUBJECT_TAG", "[SPAM]"),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value.into()))
    .collect()
}

fn wizard(cwd: &Path, app: &Path, system: bool, p: &mut Prompt<'_>) -> Result<()> {
    let env_file = if system { "mailbridge.env" } else { ".env" };
    let original = read(&cwd.join(env_file), true)?;
    let existing = parse_env(original.as_deref().unwrap_or_default());
    let profile = setting(
        &existing,
        "MAILBRIDGE_BEHAVIOR_PROFILE",
        if original.is_some() {
            "legacy"
        } else {
            "modern"
        },
    )
    .to_ascii_lowercase();
    ensure!(
        matches!(profile.as_str(), "modern" | "legacy"),
        "Invalid MAILBRIDGE_BEHAVIOR_PROFILE"
    );
    let modern = profile == "modern";
    if modern {
        for v in existing.values() {
            env_value(v)?;
        }
    }
    let strict = bool_setting(&existing, "MAILBRIDGE_PLUGIN_STRICT", modern)?;
    let links = !bool_setting(&existing, "MAILBRIDGE_STRICT_FILE_READS", modern)?;
    let receipt = bool_setting(&existing, "MAILBRIDGE_DELIVERY_RECEIPTS", modern)?;
    bool_setting(&existing, "MAILBRIDGE_KEEP_FAILED", modern)?;
    bool_setting(&existing, "MAILBRIDGE_HTTP_ALLOW_REDIRECTS", !modern)?;
    ensure!(
        matches!(
            setting(
                &existing,
                "MAILBRIDGE_LOG_FORMAT",
                if modern { "json" } else { "text" }
            ),
            "text" | "json"
        ),
        "Invalid MAILBRIDGE_LOG_FORMAT"
    );
    let paths = Paths::new(cwd, system, &existing);
    if !links {
        read(&paths.env, false)?;
    }
    let original_worker = read(&paths.toml, links)?;
    let prior = |key| prior_worker(original_worker.as_deref(), key);
    let dlq = bool_setting(
        &existing,
        "MAILBRIDGE_DEAD_LETTER_QUEUE",
        original.is_none() || prior("dead_letter_queue").is_some(),
    )?;
    let sweep = bool_setting(
        &existing,
        "MAILBRIDGE_SWEEP",
        (original.is_none() && receipt) || prior("MAILBRIDGE_SWEEP") == Some("true"),
    )?;
    let registry = Registry::new(app, &paths.plugin_dir, &paths.lock, strict);
    let installed = registry.providers(&paths.plugin_dir, &paths.lock)?;
    writeln!(
        p.output,
        "\nMailbridge interactive setup{}\nPress Enter to accept the value shown in brackets.\n",
        if system { " (system package)" } else { "" }
    )?;
    let mut env = defaults();
    env.extend(paths.runtime.clone());
    env.extend(existing.clone());
    env.insert("MAILBRIDGE_BEHAVIOR_PROFILE".into(), profile);
    let mut set = |name: &str, value: String| {
        env.insert(name.into(), value);
    };
    let hostname = p.ask(
        "Public Mailbridge hostname",
        setting(&existing, "MAILBRIDGE_HOSTNAME", "mailbridge.example.com"),
    )?;
    set("MAILBRIDGE_HOSTNAME", hostname.clone());
    let worker_name = p.ask(
        "Cloudflare Worker name",
        prior("name").unwrap_or("mailbridge-worker"),
    )?;
    set(
        "LOCAL_MAIL_HOST",
        p.ask(
            "Local/private SMTP host",
            setting(&existing, "LOCAL_MAIL_HOST", "mail.internal.example"),
        )?,
    );
    let port = p
        .ask(
            "Local/private SMTP port",
            setting(&existing, "LOCAL_MAIL_PORT", "25"),
        )?
        .parse::<u16>()
        .ok()
        .filter(|n| *n > 0)
        .context("SMTP port must be between 1 and 65535")?;
    set("LOCAL_MAIL_PORT", port.to_string());
    let local_tls = p.yes(
        "Require STARTTLS for local mail delivery",
        bool_setting(&existing, "LOCAL_MAIL_REQUIRE_TLS", true)?,
    )?;
    set("LOCAL_MAIL_REQUIRE_TLS", local_tls.to_string());
    let context = if system {
        "on this host"
    } else {
        "inside container"
    };
    set(
        "LOCAL_MAIL_TLS_SERVERNAME",
        if local_tls {
            p.ask(
                "TLS server name (blank uses SMTP host)",
                setting(&existing, "LOCAL_MAIL_TLS_SERVERNAME", ""),
            )?
        } else {
            String::new()
        },
    );
    set(
        "LOCAL_MAIL_TLS_CA_FILE",
        if local_tls {
            p.ask(
                &format!("Custom CA file {context} (optional)"),
                setting(&existing, "LOCAL_MAIL_TLS_CA_FILE", ""),
            )?
        } else {
            String::new()
        },
    );
    set(
        "SPAMASSASSIN_MODE",
        p.choice(
            "Spam filtering mode",
            &["local", "postmark"],
            setting(&existing, "SPAMASSASSIN_MODE", "local"),
        )?,
    );
    let bundled: Vec<_> = mailbridge_providers::IDS
        .iter()
        .map(|id| format!("bundled:{id}"))
        .collect();
    let mut choices: Vec<_> = bundled.iter().map(String::as_str).collect();
    choices.extend(["sendgrid", "resend", "mailgun", "cloudflare", "community"]);
    for id in &installed {
        if !choices.contains(&id.as_str()) {
            choices.push(id);
        }
    }
    let selected = setting(&existing, "RELAY_UPSTREAM_PROVIDER", "cloudflare");
    let mut provider = p.choice(
        "Outbound provider",
        &choices,
        if choices.contains(&selected) {
            selected
        } else {
            "cloudflare"
        },
    )?;
    let targets = [
        original.as_ref().map(|_| env_file),
        original_worker.as_ref().map(|_| "wrangler.toml"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    if !targets.is_empty() && !p.yes(&format!("Overwrite {}", targets.join(" and ")), false)? {
        writeln!(p.output, "No files changed.")?;
        return Ok(());
    }
    ensure_queue_key(&existing, &paths.queue)?;
    let default_key = paths.key_dir.join("mailbridge-r2-private.pem");
    let private = host_path(cwd, &paths.runtime["MAILBRIDGE_PRIVATE_KEY_PATH"], system);
    let custom = private != default_key;
    let public_path = paths.key_dir.join(if custom {
        "mailbridge-active-public.pem"
    } else {
        "mailbridge-r2-public.pem"
    });
    let active = if !setting(&existing, "MAILBRIDGE_PRIVATE_KEY_PATH", "").is_empty() {
        Some(if custom {
            public_from(&private, links)?
        } else {
            load_pair(&private, &public_path, links)?
        })
    } else {
        None
    };
    let original_config = config_file(&paths.config, links && !strict)?;
    let mut plugins = PluginChoices {
        selections: Vec::new(),
        required: None,
        config: original_config.clone(),
    };
    for label in ["Spamhaus", "Codex AI scanning"] {
        if p.yes(&format!("Enable {label} plugin"), false)? {
            plugins.select(&registry, p, &mut env, label, None)?;
        }
    }
    if let Some(id) = mailbridge_providers::name(&provider) {
        for field in mailbridge_providers::fields(id) {
            let key = mailbridge_providers::env_key(id, field);
            let prompt = if field.secret {
                format!("{provider} {} (secret, blank keeps existing)", field.name)
            } else {
                format!("{provider} {}", field.name)
            };
            let default = if field.secret {
                ""
            } else {
                setting(&env, &key, "")
            };
            let answer = p.ask(&prompt, default)?;
            if !answer.is_empty() {
                env.insert(key, answer);
            }
        }
        let effective = env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        mailbridge_providers::settings(id, &effective).map_err(anyhow::Error::msg)?;
    } else if ["sendgrid", "resend", "mailgun", "community"].contains(&provider.as_str())
        && (!installed.contains(&provider) || provider == "community")
    {
        let label = if provider == "community" {
            "provider plugin".into()
        } else {
            let mut s = provider.clone();
            s[..1].make_ascii_uppercase();
            s
        };
        provider = plugins
            .select(&registry, p, &mut env, &label, Some(&provider))?
            .context("Candidate provider missing")?;
    } else if provider != "cloudflare" && installed.contains(&provider) {
        registry.validate(None, Some(&provider), &plugins.config, &env)?;
        plugins.required = Some(provider.clone());
    }
    while p.yes("Install an additional community plugin", false)? {
        plugins.select(&registry, p, &mut env, "community plugin", None)?;
    }
    env.insert("RELAY_UPSTREAM_PROVIDER".into(), provider.clone());
    env.insert(
        "RELAY_FROM_FALLBACK".into(),
        p.ask(
            "Fallback outbound From address",
            setting(
                &existing,
                "RELAY_FROM_FALLBACK",
                &format!("postmaster@{hostname}"),
            ),
        )?,
    );
    env.insert(
        "CLOUDFLARE_SEND_WORKER_URL".into(),
        if provider == "cloudflare" {
            p.ask(
                "Deployed Worker send URL",
                setting(&existing, "CLOUDFLARE_SEND_WORKER_URL", ""),
            )?
        } else {
            String::new()
        },
    );
    relay(p, &mut env, &existing, context)?;
    let tunnel = !system
        && p.yes(
            "Run an in-container Cloudflare Tunnel",
            bool_setting(&existing, "CLOUDFLARED_ENABLED", false)?,
        )?;
    let token = if tunnel {
        let v = p.ask("Cloudflare Tunnel token (blank keeps existing)", "")?;
        if v.is_empty() {
            setting(&existing, "CLOUDFLARED_TUNNEL_TOKEN", "").to_owned()
        } else {
            v
        }
    } else {
        String::new()
    };
    ensure!(
        !tunnel || !token.is_empty(),
        "A tunnel token is required when the in-container tunnel is enabled"
    );
    env.insert("CLOUDFLARED_ENABLED".into(), tunnel.to_string());
    env.insert("CLOUDFLARED_TUNNEL_TOKEN".into(), token);
    let bucket = p.ask(
        "R2 bucket name",
        prior("bucket_name").unwrap_or("mailbridge-inbound"),
    )?;
    let queue = p.ask(
        "Cloudflare Queue name",
        prior("queue").unwrap_or("mailbridge-inbound"),
    )?;
    let dead_letter = dlq.then(|| {
        prior("dead_letter_queue")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{queue}-dead-letter"))
    });
    let worker = Worker {
        name: worker_name,
        main: if system {
            "/opt/mailbridge/app/worker.js"
        } else {
            "worker.js"
        }
        .into(),
        date: prior("compatibility_date").unwrap_or("2026-10-21").into(),
        bucket,
        queue,
        dead_letter,
        sweep,
    };
    for (name, length) in [
        ("QUEUE_MASTER_KEY", 32),
        ("WEBHOOK_SECRET", 48),
        ("CLOUDFLARE_SEND_WEBHOOK_SECRET", 48),
    ] {
        if setting(&existing, name, "").is_empty() {
            let fallback = if name == "CLOUDFLARE_SEND_WEBHOOK_SECRET" {
                existing
                    .get("WEBHOOK_SECRET")
                    .filter(|s| !s.is_empty())
                    .cloned()
            } else {
                None
            };
            env.insert(
                name.into(),
                match fallback {
                    Some(v) => v,
                    None => secret(length)?,
                },
            );
        }
    }
    let env_text = render_env(&env, original.as_deref(), modern)?;
    let worker_text = worker.render(&env);
    let mut public = String::new();
    let save = || -> Result<()> {
        let unchanged = read(&paths.env, links)? == original
            && read(&paths.toml, links)? == original_worker
            && config_file(&paths.config, links && !strict)? == original_config;
        ensure!(
            unchanged,
            "Configuration changed while setup was running. Rerun setup to use the latest settings."
        );
        public = match &active {
            Some(previous) => {
                let current = if custom {
                    public_from(&private, links)?
                } else {
                    load_pair(&private, &public_path, links)?
                };
                ensure!(
                    current == *previous,
                    "Mailbridge key changed while setup was running. Rerun setup."
                );
                current
            }
            None => ensure_pair(&paths.key_dir, links)?,
        };
        if custom {
            mkdir(&paths.key_dir, 0o700)?;
            write(&public_path, &public, 0o644, links)?;
        }
        let config_parent = paths
            .config
            .parent()
            .context("Plugin config parent missing")?;
        mkdir(config_parent, 0o700)?;
        let plugin_config = format!("{}\n", serde_json::to_string_pretty(&plugins.config)?);
        write(&paths.config, &plugin_config, 0o644, links)?;
        mkdir(&paths.queue, 0o700)?;
        write(&paths.env, &env_text, 0o600, links)?;
        write(&paths.toml, &worker_text, 0o600, links)?;
        Ok(())
    };
    registry.commit(
        &plugins.selections,
        plugins.required.as_deref(),
        &plugins.config,
        &env,
        save,
    )?;
    writeln!(
        p.output,
        "\nConfiguration generated. Secrets were written to {env_file}."
    )?;
    if !plugins.selections.is_empty() {
        writeln!(
            p.output,
            "Enabled plugins: {}",
            plugins
                .selections
                .iter()
                .filter_map(|v| v["id"].as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )?;
    }
    let deploy = Deployment {
        package: deploy::package(app)?,
        cwd,
        npx: if system {
            "/opt/mailbridge/node/bin/npx"
        } else if cfg!(windows) {
            "npx.cmd"
        } else {
            "npx"
        },
        worker: &worker,
        env: &env,
        public_key: &public,
        public_path: &public_path,
    };
    if p.yes("Deploy the Cloudflare Worker automatically now", false)? {
        match deploy.deploy(p.output) {
            Ok(()) => writeln!(p.output, "Worker deployed successfully.")?,
            Err(e) => {
                writeln!(
                    p.output,
                    "Automatic Worker deployment failed: {e}\nThe generated configuration is preserved. Use the manual commands below."
                )?;
                deploy.manual(p.output)?;
            }
        }
    } else {
        writeln!(
            p.output,
            "Worker deployment skipped. Read webhook secrets privately from {env_file} when Wrangler prompts; the private key stays on this host."
        )?;
        deploy.manual(p.output)?;
    }
    writeln!(
        p.output,
        "  {}",
        if system {
            "systemctl enable --now mailbridge"
        } else {
            "docker compose up -d --build"
        }
    )?;
    Ok(())
}
fn relay(p: &mut Prompt<'_>, env: &mut Env, existing: &Env, context: &str) -> Result<()> {
    let enabled = p.yes(
        "Enable the trusted outbound SMTP relay",
        bool_setting(existing, "SMTP_RELAY_ENABLED", false)?,
    )?;
    let loopback = "127.0.0.1/32,::1/128";
    let cidrs = if enabled {
        p.ask(
            "Allowed relay CIDRs",
            setting(existing, "SMTP_RELAY_ALLOWED_CIDRS", loopback),
        )?
    } else {
        loopback.to_owned()
    };
    let tls = !enabled
        || p.yes(
            "Require STARTTLS for relay clients",
            bool_setting(existing, "SMTP_RELAY_REQUIRE_TLS", true)?,
        )?;
    let insecure = enabled
        && !tls
        && p.yes(
            "Explicitly allow plaintext relay traffic",
            bool_setting(existing, "SMTP_RELAY_ALLOW_INSECURE", false)?,
        )?;
    ensure!(
        tls || insecure,
        "Relay setup stopped: enable STARTTLS or explicitly allow plaintext relay traffic"
    );
    for (name, label) in [
        (
            "SMTP_RELAY_TLS_CERT_FILE",
            format!("Relay TLS certificate file {context}"),
        ),
        (
            "SMTP_RELAY_TLS_KEY_FILE",
            format!("Relay TLS private-key file {context}"),
        ),
        (
            "SMTP_RELAY_TLS_CA_FILE",
            format!("Relay TLS CA file {context} (optional)"),
        ),
    ] {
        env.insert(
            name.into(),
            if enabled && tls {
                p.ask(&label, setting(existing, name, ""))?
            } else {
                String::new()
            },
        );
    }
    ensure!(
        !enabled
            || !tls
            || (!env["SMTP_RELAY_TLS_CERT_FILE"].is_empty()
                && !env["SMTP_RELAY_TLS_KEY_FILE"].is_empty()),
        "Relay TLS certificate and key paths are required when STARTTLS is required"
    );
    env.insert("SMTP_RELAY_ENABLED".into(), enabled.to_string());
    env.insert("SMTP_RELAY_ALLOWED_CIDRS".into(), cidrs);
    env.insert("SMTP_RELAY_REQUIRE_TLS".into(), tls.to_string());
    env.insert("SMTP_RELAY_ALLOW_INSECURE".into(), insecure.to_string());
    Ok(())
}

/// Run the interactive Mailbridge configuration wizard. The system profile
/// uses the Debian installation paths and requires root. All other invocations
/// write to the caller's current working directory.
pub fn run_setup(args: &[String], app_dir: &Path) -> Result<()> {
    ensure!(
        args.is_empty() || args == ["--system"],
        "Usage: mailbridge setup [--system]"
    );
    let system = !args.is_empty();
    #[cfg(unix)]
    if system {
        // SAFETY: getuid reads the process identity and takes no arguments.
        ensure!(
            unsafe { libc::getuid() } == 0,
            "--system must be run as root"
        );
    }
    let cwd = if system {
        PathBuf::from("/etc/mailbridge")
    } else {
        std::env::current_dir()?
    };
    wizard(
        &cwd,
        app_dir,
        system,
        &mut Prompt {
            input: &mut io::stdin().lock(),
            output: &mut io::stdout().lock(),
        },
    )
}

#[cfg(test)]
mod tests;
