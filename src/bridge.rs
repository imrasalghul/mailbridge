mod http;
use self::http::{header_text, plain, send, text};
use crate::{
    config::{self, Config, integer},
    message::{DecryptError, Decryptor, Mail, envelope},
    receipt::{ReceiptResult, Receipts, Reply, database},
    spam::Screening,
};
use anyhow::{Context, Result};
use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::Response,
};
use mailbridge_plugins::{Plugins, Readiness};
use mailbridge_store::{InboundReceipt, Store};
use mailbridge_transport::{Cloudflare, LocalMail, Relay};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Mutex, RwLock},
    time::Instant,
};
use tower_http::decompression::RequestDecompressionLayer;
use uuid::Uuid;

pub struct Bridge {
    pub config: Config,
    pub store: Arc<Store>,
    pub plugins: Plugins,
    pub screen: Screening,
    pub local: LocalMail,
    pub cloudflare: Cloudflare,
    decryptor: Decryptor,
    receipts: Arc<Receipts>,
    health: RwLock<Option<(Instant, Readiness)>>,
    refresh: Mutex<()>,
}
impl Bridge {
    fn authenticated(&self, headers: &HeaderMap) -> bool {
        !self.config.webhook_secret.is_empty()
            && header_text(headers, "x-webhook-secret").as_deref()
                == Some(self.config.webhook_secret.as_str())
    }
    fn plugin_status(&self, status: &Readiness) -> Value {
        json!({"profile":self.config.profile,"ready":status.ready,"plugins":status.plugins,"execution":self.plugins.execution_status()})
    }
    async fn refresh_health(&self) -> Value {
        let requested = Instant::now();
        let _refresh = self.refresh.lock().await;
        if let Some((checked, status)) = self.health.read().await.as_ref()
            && *checked >= requested
        {
            // A concurrent refresh has already inspected the same installed releases.
            return self.plugin_status(status);
        }
        let provider = (self.config.relay_enabled && self.config.provider != "cloudflare")
            .then_some(self.config.provider.as_str());
        let status = self.plugins.readiness(provider).await;
        let result = self.plugin_status(&status);
        *self.health.write().await = Some((Instant::now(), status));
        result
    }
    async fn process(self: Arc<Self>, payload: Payload, receipt: Option<InboundReceipt>) -> Reply {
        let mail = match payload {
            Payload::Mail(mail) => mail,
            Payload::Encrypted(env) => {
                let state = self.clone();
                match tokio::task::spawn_blocking(move || state.decryptor.open(&env)).await {
                    Ok(Ok(mail)) => mail,
                    Ok(Err(DecryptError::Invalid)) => {
                        return Reply::new(400, "Invalid encrypted payload");
                    }
                    _ => return Reply::new(503, "Encrypted mail processing unavailable"),
                }
            }
        };
        let id = Uuid::new_v4().to_string();
        if self.config.verbose {
            self.config.log(&format!(
                "[Webhook] Inbound payload accepted requestId={id} rawSizeBytes={}",
                mail.raw.len()
            ))
        }
        self.inbound(mail, id, receipt).await.unwrap_or_else(|e| {
            self.config
                .log(&format!("[Webhook] Processing failed: {e}"));
            Reply::unavailable()
        })
    }
    async fn tracked(
        self: Arc<Self>,
        payload: Payload,
        fingerprint: String,
        object_id: Option<String>,
    ) -> ReceiptResult {
        let cipher_id =
            matches!(&payload, Payload::Encrypted(_)).then(|| format!("encrypted:{fingerprint}"));
        let state = self.clone();
        let inner_fingerprint = fingerprint.clone();
        let deliver = move |object_receipt: Option<InboundReceipt>| async move {
            if let Some(id) = cipher_id {
                state
                    .receipts
                    .clone()
                    .once(
                        state.store.clone(),
                        id,
                        inner_fingerprint,
                        move |lease| async move {
                            ReceiptResult::Response(state.process(payload, Some(lease)).await)
                        },
                    )
                    .await
            } else {
                ReceiptResult::Response(state.process(payload, object_receipt).await)
            }
        };
        if let Some(id) = object_id {
            self.receipts
                .once(
                    self.store.clone(),
                    format!("object:{id}"),
                    fingerprint,
                    move |lease| deliver(Some(lease)),
                )
                .await
        } else {
            deliver(None).await
        }
    }
}
enum Payload {
    Mail(Mail),
    Encrypted(Value),
}
fn receipt_header(response: &mut Response) {
    response
        .headers_mut()
        .insert("x-mailbridge-delivery-receipts", "active".parse().unwrap());
}
async fn health(state: &Bridge, query: Option<&str>, headers: &HeaderMap) -> Response {
    // Node's simple query parser produces an array for repeated keys.
    let mut scopes = url::form_urlencoded::parse(query.unwrap_or("").as_bytes())
        .take(1000)
        .filter(|(k, _)| k == "scope");
    let inbound = scopes.next().is_some_and(|(_, v)| v == "inbound") && scopes.next().is_none();
    let authed = state.authenticated(headers);
    let ready = !state.config.strict
        || state
            .health
            .read()
            .await
            .as_ref()
            .is_some_and(|(ts, status)| {
                ts.elapsed() <= Duration::from_secs(60)
                    && if inbound {
                        status.inbound_ready
                    } else {
                        status.ready
                    }
            });
    let mut res = if inbound && !authed {
        plain(Reply::new(403, "Forbidden"))
    } else if ready {
        plain(Reply::new(200, "OK"))
    } else {
        plain(Reply::new(503, "Required plugin unavailable"))
    };
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    if ready && authed && state.config.receipts {
        receipt_header(&mut res)
    }
    res
}
async fn status(state: &Bridge, headers: &HeaderMap) -> Response {
    let (code, value) = if state.authenticated(headers) {
        (StatusCode::OK, state.refresh_health().await)
    } else {
        (StatusCode::FORBIDDEN, json!({"error":"Forbidden"}))
    };
    send(code, http::JSON, mailbridge_store::js_stringify(&value))
}

fn plaintext_mail(body: &Value) -> Option<Mail> {
    let mut mail = Mail::parse(body, false)?;
    // v1.4.5 webhook intake passes an empty string to plugins when a
    // plaintext handoff omits sender metadata. Encrypted mail uses null.
    let ip = mail.source_ip.as_deref().unwrap_or_default();
    let ip = if ip
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("::ffff:"))
    {
        &ip[7..]
    } else {
        ip
    };
    mail.source_ip = Some(ip.trim().to_owned());
    Some(mail)
}

async fn webhook(
    state: Arc<Bridge>,
    headers: &HeaderMap,
    recovery: bool,
    mut body: Value,
    wire_json: Option<String>,
) -> Response {
    let receipts = state.config.receipts;
    if state.config.webhook_secret.is_empty() {
        return text(Reply::new(500, "Server misconfiguration"));
    }
    if !state.authenticated(headers) {
        return text(Reply::new(403, "Invalid Secret"));
    }
    let encrypted = envelope(&body["encryptedPayload"]);
    let mail = if encrypted {
        None
    } else {
        let Some(mail) = plaintext_mail(&body) else {
            return text(Reply::new(400, "Missing payload"));
        };
        Some(mail)
    };
    if recovery && !receipts {
        return text(Reply::new(503, "Delivery receipts unavailable"));
    }
    let object = if receipts {
        match header_text(headers, "x-mailbridge-delivery-id") {
            Some(id) if id.trim().is_empty() || id.encode_utf16().count() > 512 => {
                return text(Reply::new(400, "Invalid delivery identity"));
            }
            id => id.map(|s| s.into_owned()),
        }
    } else {
        None
    };
    if recovery && (object.is_none() || !encrypted) {
        return text(Reply::new(
            400,
            "Recovery requires an encrypted payload and delivery identity",
        ));
    }
    let (fingerprint, env) = match tokio::task::spawn_blocking(move || {
        let fingerprint = if receipts {
            hex::encode(Sha256::digest(
                wire_json
                    .unwrap_or_else(|| mailbridge_store::js_stringify(&body))
                    .as_bytes(),
            ))
        } else {
            String::new()
        };
        (
            fingerprint,
            if encrypted {
                body["encryptedPayload"].take()
            } else {
                Value::Null
            },
        )
    })
    .await
    {
        Ok(v) => v,
        Err(_) => return text(Reply::unavailable()),
    };
    if let Some(id) = object.as_ref().filter(|id| id.starts_with("failed/")) {
        let key = format!("object:{id}");
        let fp = fingerprint.clone();
        if database(&state.store, move |s| {
            s.forget_rejection(&key, &fp)?;
            if encrypted {
                s.forget_rejection(&format!("encrypted:{fp}"), &fp)?
            }
            Ok(())
        })
        .await
        .is_err()
        {
            return text(Reply::unavailable());
        }
    }
    let payload = mail.map_or_else(|| Payload::Encrypted(env), Payload::Mail);
    let reply = if receipts && (encrypted || object.is_some()) {
        match state.tracked(payload, fingerprint, object).await {
            ReceiptResult::Response(reply) => reply,
            ReceiptResult::Unavailable => return text(Reply::unavailable()),
        }
    } else {
        tokio::spawn(state.process(payload, None))
            .await
            .unwrap_or_else(|_| Reply::unavailable())
    };
    let mut res = text(reply);
    if recovery {
        receipt_header(&mut res)
    }
    res
}

#[cfg(unix)]
fn shutdown_signal() -> std::io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! { _=term.recv()=>(), _=interrupt.recv()=>() }
    })
}
#[cfg(not(unix))]
fn shutdown_signal() -> std::io::Result<impl Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

fn open_bridge(config: Config, legacy_queue: &std::path::Path) -> Result<Arc<Bridge>> {
    let master = std::env::var("QUEUE_MASTER_KEY")
        .context("QUEUE_MASTER_KEY is required to protect queued mail at rest")?;
    let retention = integer("AUDIT_LOG_RETENTION_DAYS", 1_i64)
        .unwrap_or(1)
        .max(1);
    let store = Store::open(
        &config.data_dir,
        &config.secrets_db,
        legacy_queue,
        &master,
        retention,
    )?;
    if config.receipts {
        store.init_receipts()?;
    }
    Ok(Arc::new(Bridge {
        decryptor: Decryptor::new(config.private_key.clone()),
        local: LocalMail::from_env()?,
        cloudflare: Cloudflare::from_env(config.allow_redirects)?,
        plugins: Plugins::new(&config.data_dir)?,
        config,
        store: Arc::new(store),
        receipts: Arc::default(),
        health: RwLock::new(None),
        refresh: Mutex::new(()),
        screen: Screening::new()?,
    }))
}

pub async fn serve() -> Result<()> {
    serve_with_queue_timer(
        Duration::from_secs(300),
        &config::app_dir().join("mail_queue.sqlite"),
    )
    .await
}

async fn serve_with_queue_timer(period: Duration, legacy_queue: &std::path::Path) -> Result<()> {
    let stopping = shutdown_signal()?;
    let state = open_bridge(Config::load()?, legacy_queue)?;
    let listener = TcpListener::bind(("0.0.0.0", integer("PORT", 3090_u16)?)).await?;
    let relay = if state.config.relay_enabled {
        let relay = Relay::from_env()?;
        let listener = TcpListener::bind(("0.0.0.0", integer("SMTP_RELAY_PORT", 2525u16)?)).await?;
        Some((relay, listener))
    } else {
        None
    };
    if state.config.strict {
        state.refresh_health().await;
    }
    let app = Router::new()
        .fallback(http::dispatch)
        .layer(DefaultBodyLimit::max(50 * 1024 * 1024))
        .layer(RequestDecompressionLayer::new())
        .layer(middleware::from_fn(http::prepare))
        .with_state(state.clone());
    let (stop_queue, mut stopping_queue) = tokio::sync::watch::channel(false);
    let tick = state.clone();
    let queue = tokio::spawn(async move {
        let mut timer = tokio::time::interval_at(Instant::now() + period, period);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = stopping_queue.changed() => break,
                _ = timer.tick() => {}
            }
            if tick.drain_queue(&stopping_queue).await.is_err() {
                eprintln!("[Queue] Processing failed")
            }
        }
    });
    let refresh_state = state.clone();
    let health_task = state.config.strict.then(|| {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                refresh_state.refresh_health().await;
            }
        })
    });
    println!(
        "Mail Bridge HTTP listener running on port {}",
        listener.local_addr()?.port()
    );
    let relay_state = state.clone();
    let serve_relay = async move {
        if let Some((relay, listener)) = relay {
            println!(
                "Mail Bridge SMTP relay running on port {}",
                listener.local_addr()?.port()
            );
            relay
                .serve(listener, move |message| {
                    relay_state.clone().accept_relay(message)
                })
                .await
        } else {
            println!(
                "Mail Bridge SMTP relay disabled. Set SMTP_RELAY_ENABLED=true to enable outbound relay."
            );
            std::future::pending().await
        }
    };
    let result = tokio::select! {
        result=axum::serve(listener,app)=>result,
        result=serve_relay=>result,
        ()=stopping=>Ok(())
    };
    stop_queue.send_replace(true);
    state.config.verbose_log("[Queue] Stopping queue worker");
    if let Some(task) = health_task {
        task.abort()
    }
    // An active retry must record its upstream response before its plugin is stopped.
    let drained = queue.await;
    state.plugins.shutdown().await;
    drained?;
    Ok(result?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_source_ip_matches_the_handoff_format() {
        let mut body = json!({"from":"", "to":"dest@example.test", "raw":"body"});
        assert_eq!(
            plaintext_mail(&body).unwrap().source_ip.as_deref(),
            Some("")
        );
        assert!(Mail::parse(&body, true).unwrap().source_ip.is_none());
        body["sourceIp"] = json!("192.0.2.10");
        body["senderIp"] = json!("::FFFF:192.0.2.20 ");
        assert_eq!(
            plaintext_mail(&body).unwrap().source_ip.as_deref(),
            Some("192.0.2.20")
        );
        assert_eq!(
            Mail::parse(&body, true).unwrap().source_ip.as_deref(),
            Some("::FFFF:192.0.2.20 ")
        );
    }
}

#[cfg(test)]
mod queue_tests;
