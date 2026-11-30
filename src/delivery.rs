use crate::{
    bridge::Bridge,
    message::{Mail, json_truthy},
    receipt::{Reply, database},
    spam::{Verdict, gtube},
};
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use mailbridge_plugins::{Scope, Snapshot, Transform};
use mailbridge_store::{InboundReceipt, QUEUED_RESPONSE, QueueBody};
use mailbridge_transport::{RelayMessage, RelayReply};
use serde_json::{Value, json};
use std::sync::Arc;

struct Failure {
    message: String,
    permanent: Option<bool>,
    status: Option<u16>,
    code: Option<String>,
    plugin_id: Option<String>,
    plugin_version: Option<String>,
}
impl Failure {
    fn permanent_on_retry(&self) -> bool {
        self.permanent.unwrap_or_else(|| {
            self.status
                .is_some_and(|code| (400..500).contains(&code) && code != 408 && code != 429)
        })
    }
    fn fields(&self) -> Value {
        json!({"message":self.message,"statusCode":self.status,"code":self.code,"pluginId":self.plugin_id,"pluginVersion":self.plugin_version})
    }
}
fn domain(address: &str) -> Option<String> {
    static ADDRESS: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"[^<>\s]+@[^<>\s]+").unwrap());
    let address = ADDRESS.find(address)?.as_str();
    let s = address
        .rsplit_once('@')?
        .1
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    let host = url::Host::parse(s).ok()?.to_string().to_lowercase();
    host.contains('.').then_some(host)
}
fn audit_event(event: &Value, extra: Value) -> Value {
    let mut result = event.clone();
    if let (Some(map), Value::Object(other)) = (result.as_object_mut(), extra) {
        map.extend(other)
    }
    result
}

fn reputation_block(scans: &[Value]) -> Option<&Value> {
    scans.iter().find(|result| json_truthy(&result["blocked"]))
}

impl Bridge {
    async fn audit(&self, event: Value) -> Result<()> {
        database(&self.store, move |s| Ok(s.audit(&event)?)).await
    }
    async fn recorded(&self, event: Value) {
        if self.audit(event).await.is_err() {
            eprintln!("[Audit] Event write failed")
        }
    }
    async fn queued(
        &self,
        from: String,
        to: String,
        raw: Vec<u8>,
        binary: bool,
        context: Value,
        receipt: Option<InboundReceipt>,
    ) -> Result<()> {
        database(&self.store, move |s| {
            let body = if binary {
                QueueBody::Binary(&raw)
            } else {
                QueueBody::Text(std::str::from_utf8(&raw)?)
            };
            s.enqueue_inbound(&from, &to, body, &context, receipt.as_ref())?;
            Ok(())
        })
        .await
    }
    async fn classify(
        &self,
        snapshot: &Snapshot,
        request_id: &str,
        mail: &Mail,
        stage: &str,
        event: &Value,
    ) -> Result<Value> {
        let results = snapshot
            .scan(
                "classification",
                request_id,
                json!({"requestId":request_id,"rawEmail":String::from_utf8_lossy(&mail.raw)}),
            )
            .await?;
        let selected = results
            .into_iter()
            .find(|v| matches!(v["spam"].as_str(), Some("1" | "0")))
            .unwrap_or(Value::Null);
        let outcome = match selected["spam"].as_str() {
            Some("1") => "spam",
            Some("0") => "not_spam",
            _ => "inconclusive",
        };
        self.audit(audit_event(event,json!({"eventType":"classification_result","outcome":outcome,
            "details":{"stage":stage,"reason":selected["reason"],"score":selected["score"],"pluginId":selected["pluginId"],"pluginVersion":selected["pluginVersion"]}}))).await?;
        Ok(selected)
    }
    pub async fn inbound(
        &self,
        mail: Mail,
        request_id: String,
        receipt: Option<InboundReceipt>,
    ) -> Result<Reply> {
        let snapshot = self.plugins.snapshot(Scope::Inbound).await?;
        let ip = mail.source_ip.as_deref();
        let scans = snapshot
            .scan(
                "reputation",
                &request_id,
                json!({
                    "senderIp": ip,
                    "envelopeFrom": mail.from,
                    "rawEmail": String::from_utf8_lossy(&mail.raw),
                    "requestId": request_id
                }),
            )
            .await?;
        let blocked = reputation_block(&scans);
        let sender_domain = blocked
            .and_then(|b| b["senderDomain"].as_str())
            .map(str::to_owned)
            .or_else(|| domain(&mail.from));
        let mut event = json!({"requestId":request_id,"direction":"inbound","target":"local_mail","sender":mail.from,"recipient":mail.to,"sourceIp":ip,"senderDomain":sender_domain});
        if let Some(b) = blocked {
            self.config.log(&format!(
                "[{request_id}] Rejected sender by reputation plugin."
            ));
            let mut details = json!({"datasets":b.get("datasets").cloned().unwrap_or_else(||json!([])), "pluginId":b["pluginId"],"pluginVersion":b["pluginVersion"]});
            for k in ["ipHit", "domainHit"] {
                if let Some(v) = b.get(k) {
                    details[k] = v.clone()
                }
            }
            self.audit(audit_event(&event,json!({"eventType":"reputation_plugin_blocked","outcome":"blocked","details":details}))).await?;
            return Ok(Reply::new(406, "Rejected by reputation filter"));
        }
        let score = match self.screen.check(&mail.raw).await {
            Ok(score) => {
                self.config.verbose_log(&format!(
                    "[SpamAssassin] Score resolved requestId={request_id} score={score}"
                ));
                Some(score)
            }
            Err(_) => {
                self.config.log(&format!("[{request_id}] SpamAssassin unavailable. Falling back to classification plugins."));
                None
            }
        };
        let test_string = gtube(&mail.raw);
        let hard = test_string || score.unwrap_or(0.) >= self.screen.hard;
        let mut classification = Value::Null;
        if score.is_none() {
            classification = self
                .classify(&snapshot, &request_id, &mail, "fallback", &event)
                .await?;
            if classification.is_null() && !self.screen.fail_open {
                self.audit(audit_event(&event,json!({"eventType":"delivery_failed","outcome":"spam_filter_unavailable","errorMessage":"SpamAssassin and classification plugins unavailable"}))).await?;
                self.config.log(&format!("[{request_id}] SpamAssassin and classification plugins unavailable. Rejecting inbound mail (SPAMC_FAIL_OPEN=false)."));
                return Ok(Reply::new(503, "Spam filter unavailable"));
            }
        }
        let fallback_spam = classification["spam"] == "1";
        if !hard && score.unwrap_or(0.) >= self.screen.questionable {
            classification = self
                .classify(&snapshot, &request_id, &mail, "questionable", &event)
                .await?;
        }
        let plugin_spam = fallback_spam || classification["spam"] == "1";
        let spam = hard || plugin_spam;
        let reason = if classification["spam"] == "1" {
            classification["reason"].as_str().unwrap_or("spam")
        } else if test_string {
            "gtube"
        } else if hard {
            "spam_score"
        } else if spam {
            "spam"
        } else {
            classification["reason"].as_str().unwrap_or("not_spam")
        };
        self.config.verbose_log(&format!("[Spam] Final verdict resolved requestId={request_id} finalSpamVerdict={spam} mailbridgeReason={reason} gtubeDetected={test_string}"));
        let annotated = self.screen.annotate(
            &mail.raw,
            mail.binary,
            Verdict {
                hostname: &self.config.hostname,
                source_ip: ip,
                spam,
                plugin_spam,
                probability: classification["score"].as_f64(),
                spam_score: score,
                reason,
            },
        );
        let (from, to, raw) = match snapshot
            .transform(&request_id, &mail.from, &mail.to, &annotated, ip)
            .await?
        {
            Transform::Reject {
                reason,
                plugin_id,
                plugin_version,
            } => {
                self.audit(audit_event(&event,json!({"eventType":"middleware_blocked","outcome":"blocked","errorMessage":reason,
                    "details":{"pluginId":plugin_id,"pluginVersion":plugin_version}}))).await?;
                return Ok(Reply::new(406, "Rejected by middleware"));
            }
            Transform::Continue { from, to, raw } => (from, to, raw),
        };
        event["sender"] = json!(from);
        event["recipient"] = json!(to);
        match self.local.deliver(&from, &to, &raw).await {
            Ok(()) => {
                self.recorded(audit_event(
                    &event,
                    json!({"eventType":"delivered","outcome":"delivered"}),
                ))
                .await;
                self.config
                    .log(&format!("[{request_id}] Direct delivery successful."));
                Ok(Reply::new(200, "OK"))
            }
            Err(error) if error.status.is_some_and(|s| (500..600).contains(&s)) => {
                self.recorded(audit_event(&event,json!({"eventType":"delivery_failed","outcome":"permanent_failure","statusCode":error.status,
                    "errorCode":error.code,"errorMessage":error.message}))).await;
                Ok(Reply::new(422, "Permanently rejected by local mail server"))
            }
            Err(_) => {
                let binary = mail.binary && raw == annotated;
                self.queued(from, to, raw, binary, event, receipt).await?;
                Ok(Reply::new(202, QUEUED_RESPONSE))
            }
        }
    }
    async fn upstream(
        &self,
        provider: &str,
        from: &str,
        to: &[String],
        raw: &[u8],
    ) -> Result<Value, Failure> {
        // Legacy queue rows may retain operator-supplied capitalization and space.
        let normalized = provider.trim().to_lowercase();
        let provider = normalized.as_str();
        if provider == "cloudflare" {
            return self
                .cloudflare
                .deliver(from, to, raw)
                .await
                .map(|r| json!({"status":r.status,"messageId":r.message_id}))
                .map_err(|e| Failure {
                    message: e.message,
                    status: e.status,
                    permanent: Some(e.permanent),
                    code: e.code,
                    plugin_id: None,
                    plugin_version: None,
                });
        }
        let request_id = format!(
            "{provider}-{}",
            std::time::UNIX_EPOCH
                .elapsed()
                .unwrap_or_default()
                .as_millis()
        );
        let result = async {
            let snapshot = self.plugins.snapshot(Scope::Provider(provider)).await?;
            let payload = json!({
                "from": from,
                "to": to,
                "rawInput": STANDARD.encode(raw),
                "context": {
                    "relayHostname": self.config.hostname,
                    "injectHeaders": self.config.inject_headers,
                    "fromFallback": self.config.from_fallback
                }
            });
            snapshot.deliver(provider, &request_id, payload).await
        }
        .await;
        result.map_err(|e| Failure {
            message: e.to_string(),
            permanent: e.reported_permanent,
            status: e.status_code,
            code: None,
            plugin_id: e.plugin_id,
            plugin_version: e.plugin_version,
        })
    }
    pub async fn accept_relay(self: Arc<Self>, message: RelayMessage) -> Result<(), RelayReply> {
        let target = &self.config.provider;
        let common = json!({"direction":"outbound","target":target,"requestId":message.session_id,"sourceIp":message.source_ip,
            "senderDomain":domain(&message.from),"sender":message.from});
        let result = self
            .upstream(target, &message.from, &message.to, &message.raw)
            .await;
        match result {
            Ok(info) => {
                self.config.relay_log(&format!(
                    "[SMTP Relay] Delivery accepted by {target} sessionId={} rcptCount={}",
                    message.session_id,
                    message.to.len()
                ));
                for rcpt in &message.to {
                    self.recorded(audit_event(&common,json!({"eventType":"delivered","outcome":"delivered","recipient":rcpt,"statusCode":info["status"],
                    "details":{"messageId":info["messageId"],"pluginId":info["pluginId"],"pluginVersion":info["pluginVersion"]}}))).await;
                }
                Ok(())
            }
            Err(e) if e.permanent == Some(true) => {
                self.config.log(&format!(
                    "[SMTP Relay] sessionId={} {target} delivery error: {}",
                    message.session_id, e.message
                ));
                for rcpt in &message.to {
                    self.recorded(audit_event(&common,json!({"eventType":"delivery_failed","outcome":"permanent_failure","recipient":rcpt,
                    "statusCode":e.status,"errorCode":e.code,"errorMessage":e.message,"details":{"pluginId":e.plugin_id,"pluginVersion":e.plugin_version}}))).await;
                }
                Err(RelayReply {
                    code: 550,
                    message: e.message,
                })
            }
            Err(e) => {
                self.config.log(&format!(
                    "[SMTP Relay] sessionId={} {target} delivery error: {}",
                    message.session_id, e.message
                ));
                let target = target.clone();
                let recipients = database(&self.store, move |s| {
                    s.enqueue_relay(&message.from, &message.to, &message.raw, &target, &common)?;
                    Ok(message.to)
                })
                .await
                .map_err(|_| RelayReply {
                    code: 450,
                    message: "Unable to queue message".into(),
                })?;
                for rcpt in recipients {
                    self.config.relay_log(&format!(
                        "[SMTP Relay] Queued recipient for retry sessionId={} to={rcpt}",
                        message.session_id
                    ));
                }
                Ok(())
            }
        }
    }
    pub async fn drain_queue(&self, stopping: &tokio::sync::watch::Receiver<bool>) -> Result<()> {
        let Some(drain_lock) = database(&self.store, |s| Ok(s.try_lock_drain()?)).await? else {
            self.config
                .verbose_log("[Queue] Another process is draining the queue");
            return Ok(());
        };
        let drain_lock = Arc::new(drain_lock);
        let keep = self.config.keep_failed;
        let interval = self.config.parked_interval_ms;
        let max = self.config.max_attempts;
        let (active, parked) = database(&self.store, move |s| Ok(s.due(keep, interval)?)).await?;
        for batch in [active, parked] {
            if !batch.is_empty() {
                self.config.log(&format!(
                    "[Queue] Attempting to process {} queued messages...",
                    batch.len()
                ));
            }
            for row in batch {
                if *stopping.borrow() {
                    return Ok(());
                }
                let item = row.clone();
                let result = match database(&self.store, move |s| {
                    Ok(s.begin_retry(&item, max, keep)?)
                })
                .await
                {
                    Ok(None) => continue,
                    Ok(Some(mail)) if mail.target == "local_mail" || mail.target.is_empty() => self
                        .local
                        .deliver(&mail.sender, &mail.recipient, &mail.raw)
                        .await
                        .map(|_| Value::Null)
                        .map_err(|e| Failure {
                            message: e.message,
                            status: e.status,
                            permanent: Some(e.permanent),
                            code: e.code,
                            plugin_id: None,
                            plugin_version: None,
                        }),
                    Ok(Some(mail)) => {
                        self.upstream(&mail.target, &mail.sender, &[mail.recipient], &mail.raw)
                            .await
                    }
                    Err(e) => Err(Failure {
                        message: e.to_string(),
                        status: None,
                        permanent: None,
                        code: None,
                        plugin_id: None,
                        plugin_version: None,
                    }),
                };
                match result {
                    Ok(v) => {
                        let id = row.id.clone();
                        // The blocking acknowledgement can outlive its async caller
                        // during shutdown. Keep ownership until deletion completes.
                        let acknowledge = drain_lock.clone();
                        database(&self.store, move |s| {
                            let _lock = acknowledge;
                            Ok(s.retry_delivered(&row, &v)?)
                        })
                        .await?;
                        self.config
                            .log(&format!("[Queue] Successfully delivered queued msg {id}"));
                    }
                    Err(e) => {
                        let permanent = e.permanent_on_retry();
                        self.config.log(&format!(
                            "[Queue] Delivery failed for msg {} permanent={permanent}",
                            row.id
                        ));
                        database(&self.store, move |s| {
                            Ok(s.retry_failed(&row, keep, permanent, &e.fields())?)
                        })
                        .await?;
                        if !permanent {
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_first_positive_javascript_reputation_verdict() {
        let scans = [
            json!({"blocked": false}),
            json!({"blocked": 0}),
            json!({}),
            json!({"blocked": 1, "pluginId": "first"}),
            json!({"blocked": true, "pluginId": "second"}),
        ];
        assert_eq!(reputation_block(&scans[..3]), None);
        assert_eq!(reputation_block(&scans), Some(&scans[3]));
    }
}
