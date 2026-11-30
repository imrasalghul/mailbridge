use crate::{Error, Result, Store, connect, js_stringify, timestamp};
use chrono::{DateTime, TimeDelta, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;

pub(crate) fn text_field<'a>(input: &'a Value, field: &str) -> Option<&'a str> {
    input[field].as_str().filter(|s| !s.is_empty())
}

fn limited(s: &str, len: usize) -> String {
    String::from_utf16_lossy(&s.encode_utf16().take(len).collect::<Vec<_>>())
}

fn code(value: &Value) -> Option<String> {
    let s = match value {
        Value::String(s) if !s.is_empty() => s.to_owned(),
        Value::Number(_) | Value::Bool(_) => js_stringify(value),
        _ => return None,
    };
    Some(limited(s.trim(), 64))
}

impl Store {
    pub(crate) fn init_audit(&self) -> Result<()> {
        let db = connect(&self.audit_path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, event_timestamp TEXT NOT NULL,
            queue_id TEXT, request_id TEXT, event_type TEXT NOT NULL, direction TEXT,
            target TEXT, outcome TEXT, attempt_number INTEGER, sender_hash TEXT,
            recipient_hash TEXT, source_ip_hash TEXT, sender_domain TEXT,
            status_code TEXT, error_code TEXT, error_message TEXT, details_json TEXT,
            previous_event_hmac TEXT, event_hmac TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events(event_timestamp);
            CREATE INDEX IF NOT EXISTS idx_audit_events_queue_id ON audit_events(queue_id);",
        )?;
        self.prune_audit(&db, Utc::now())
    }

    fn prune_audit(&self, db: &Connection, now: DateTime<Utc>) -> Result<()> {
        if let Some(cutoff) =
            TimeDelta::try_days(self.retention_days).and_then(|span| now.checked_sub_signed(span))
        {
            db.execute(
                "DELETE FROM audit_events WHERE event_timestamp < ?",
                [timestamp(cutoff)],
            )?;
        }
        self.last_prune
            .store(now.timestamp_millis(), Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn email_hash(&self, namespace: &str, address: &str) -> Option<String> {
        self.crypto.hash(namespace, &address.trim().to_lowercase())
    }

    pub(crate) fn ip_hash(&self, address: &str) -> Option<String> {
        let ip = address.trim();
        let normalized = if ip
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("::ffff:"))
        {
            &ip[7..]
        } else {
            ip
        };
        self.crypto.hash("ip", normalized)
    }

    /// Append one authenticated audit record. Concurrent writers share one HMAC chain.
    pub fn audit(&self, event: &Value) -> Result<()> {
        let mut db = connect(&self.audit_path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now();
        if now.timestamp_millis() - self.last_prune.load(Ordering::Relaxed) >= 3_600_000
            && self.prune_audit(&tx, now).is_err()
        {
            eprintln!("[Audit] Retention pruning failed");
        }

        let previous: Option<String> = tx
            .query_row(
                "SELECT event_hmac FROM audit_events ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let ts = timestamp(now);
        let kind = text_field(event, "eventType")
            .ok_or_else(|| Error::Invalid("missing audit eventType".into()))?;
        let sender_hash = text_field(event, "senderHash")
            .map(str::to_owned)
            .or_else(|| self.email_hash("email", event["sender"].as_str().unwrap_or_default()));
        let recipient_hash = text_field(event, "recipientHash")
            .map(str::to_owned)
            .or_else(|| {
                self.email_hash("recipient", event["recipient"].as_str().unwrap_or_default())
            });
        let source_hash = text_field(event, "sourceIpHash")
            .map(str::to_owned)
            .or_else(|| self.ip_hash(event["sourceIp"].as_str().unwrap_or_default()));
        let domain = text_field(event, "senderDomain")
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let status = code(&event["statusCode"]);
        let error_code = code(&event["errorCode"]);
        let message = text_field(event, "errorMessage")
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|s| !s.is_empty())
            .map(|s| limited(&s, 300));
        let details = &event["details"];
        let detail_json =
            (details.is_object() || details.is_array()).then(|| js_stringify(details));
        let payload = json!({
            "eventTimestamp":ts, "queueId": event["queueId"], "requestId":event["requestId"],
            "eventType":kind, "direction":event["direction"], "target":event["target"],
            "outcome":event["outcome"], "attemptNumber":event["attemptNumber"], "senderHash":sender_hash,
            "recipientHash":recipient_hash, "sourceIpHash":source_hash, "senderDomain":domain,
            "statusCode":status, "errorCode":error_code, "errorMessage":message,
            "detailsJson":detail_json, "previousEventHmac":previous
        });
        let mac = self.crypto.sign(js_stringify(&payload).as_bytes());
        tx.execute("INSERT INTO audit_events(event_timestamp,queue_id,request_id,event_type,direction,target,outcome,attempt_number,sender_hash,recipient_hash,source_ip_hash,sender_domain,status_code,error_code,error_message,details_json,previous_event_hmac,event_hmac) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![ts,event["queueId"].as_str(),event["requestId"].as_str(),kind,event["direction"].as_str(),event["target"].as_str(),event["outcome"].as_str(),event["attemptNumber"].as_i64(),sender_hash,recipient_hash,source_hash,domain,status,error_code,message,detail_json,previous,mac])?;
        tx.commit()?;
        Ok(())
    }
}
