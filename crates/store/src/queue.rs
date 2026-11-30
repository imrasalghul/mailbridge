use crate::audit::text_field;
use crate::crypto::decode_base64;
use crate::{Error, Result, Store, checked_file, connect, timestamp};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{TimeDelta, Utc};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct QueueRow {
    pub id: String,
    pub target: String,
    pub attempts: i64,
    pub created_at: String,
    pub last_attempt_at: Option<String>,
    pub sender_hash: Option<String>,
    pub recipient_hash: Option<String>,
    pub source_ip_hash: Option<String>,
    pub sender_domain: Option<String>,
    pub request_id: Option<String>,
    pub parked_at: Option<String>,
    pub park_reason: Option<String>,
}

impl QueueRow {
    pub(crate) fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get("id")?,
            target: row.get("target")?,
            attempts: row.get("attempts")?,
            created_at: row.get("created_at")?,
            last_attempt_at: row.get("last_attempt_at")?,
            sender_hash: row.get("sender_hash")?,
            recipient_hash: row.get("recipient_hash")?,
            source_ip_hash: row.get("source_ip_hash")?,
            sender_domain: row.get("sender_domain")?,
            request_id: row.get("request_id")?,
            parked_at: row.get("parked_at")?,
            park_reason: row.get("park_reason")?,
        })
    }
    fn event(&self, kind: &str, outcome: &str, attempt: i64, details: &Value) -> Value {
        json!({"queueId":self.id,"requestId":self.request_id,"eventType":kind,
            "direction":direction(&self.target),"target":self.target,"outcome":outcome,
            "attemptNumber":attempt,"senderHash":self.sender_hash,"recipientHash":self.recipient_hash,
            "sourceIpHash":self.source_ip_hash,"senderDomain":self.sender_domain,"details":details})
    }
}

pub struct QueuedMessage {
    pub id: String,
    pub sender: String,
    pub recipient: String,
    pub target: String,
    pub raw: Vec<u8>,
    pub is_text: bool,
}

fn direction(target: &str) -> &'static str {
    if target.is_empty() || target == "local_mail" {
        "inbound"
    } else {
        "outbound"
    }
}

pub(crate) fn init(db: &mut Connection) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS queue_items (
        id TEXT PRIMARY KEY, file_name TEXT NOT NULL, per_message_secret TEXT NOT NULL,
        target TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
        last_attempt_at TEXT, sender_hash TEXT, recipient_hash TEXT, source_ip_hash TEXT,
        sender_domain TEXT, request_id TEXT);
        CREATE INDEX IF NOT EXISTS idx_queue_items_created_at ON queue_items(created_at);",
    )?;
    let columns: Vec<String> = tx
        .prepare("PRAGMA table_info(queue_items)")?
        .query_map([], |r| r.get(1))?
        .collect::<rusqlite::Result<_>>()?;
    for name in ["parked_at", "park_reason"] {
        if !columns.iter().any(|s| s == name) {
            tx.execute(
                &format!("ALTER TABLE queue_items ADD COLUMN {name} TEXT"),
                [],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn delete(db: &mut Connection, dir: &Path, id: &str) -> Result<bool> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let name: Option<String> = tx
        .query_row("SELECT file_name FROM queue_items WHERE id=?", [id], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(name) = name else {
        return Ok(false);
    };
    let path = checked_file(dir, &name)?;
    tx.execute("DELETE FROM queue_items WHERE id=?", [id])?;
    tx.commit()?;
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(true),
    }
}

fn plugin_details(result: &Value) -> Value {
    json!({"pluginId":text_field(result,"pluginId"),"pluginVersion":text_field(result,"pluginVersion")})
}

impl Store {
    pub fn enqueue(
        &self,
        from: &str,
        to: &str,
        raw: &[u8],
        target: &str,
        context: &Value,
    ) -> Result<String> {
        self.enqueue_raw(
            from,
            to,
            json!({"encoding":"base64","value":STANDARD.encode(raw)}),
            target,
            context,
        )
    }
    pub fn enqueue_text(
        &self,
        from: &str,
        to: &str,
        raw: &str,
        target: &str,
        context: &Value,
    ) -> Result<String> {
        self.enqueue_raw(
            from,
            to,
            json!({"encoding":"utf8","value":raw}),
            target,
            context,
        )
    }
    fn enqueue_raw(
        &self,
        from: &str,
        to: &str,
        raw: Value,
        target: &str,
        context: &Value,
    ) -> Result<String> {
        let id = text_field(context, "queueId")
            .map(str::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let migrated = context["migratedFromLegacy"].as_bool().unwrap_or(false);
        let file_name = format!("{id}.eml");
        let path = checked_file(&self.queue_dir, &file_name)?;
        let payload = json!({"envelopeFrom":from,"envelopeTo":to,"raw":raw,"target":target});
        let (secret, ciphertext) = self.crypto.encrypt(&id, &payload)?;
        // Stage large messages before taking the queue write lock.
        let mut tmp = tempfile::NamedTempFile::new_in(&self.queue_dir)?;
        tmp.write_all(&ciphertext)?;
        tmp.as_file().sync_all()?;
        let mut db = connect(&self.secrets_path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior: Option<(String, String)> = tx
            .query_row(
                "SELECT file_name,per_message_secret FROM queue_items WHERE id=?",
                [&id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((prior_file, prior_secret)) = prior {
            // If the destination committed before a restart, finish removing the old
            // plaintext only after authenticating and comparing the stored message.
            if migrated {
                let bytes = fs::read(checked_file(&self.queue_dir, &prior_file)?)?;
                if self.crypto.decrypt(&id, &prior_secret, bytes)? == payload {
                    return Ok(id);
                }
            }
            return Err(Error::Invalid(format!("Queue item {id} already exists")));
        }
        let sender_hash = text_field(context, "senderHash")
            .map(str::to_owned)
            .or_else(|| self.email_hash("email", from));
        let recipient_hash = text_field(context, "recipientHash")
            .map(str::to_owned)
            .or_else(|| self.email_hash("recipient", to));
        let source_hash = text_field(context, "sourceIpHash")
            .map(str::to_owned)
            .or_else(|| self.ip_hash(context["sourceIp"].as_str().unwrap_or_default()));
        let created = text_field(context, "createdAt")
            .map(str::to_owned)
            .unwrap_or_else(|| timestamp(Utc::now()));
        tx.execute("INSERT INTO queue_items(id,file_name,per_message_secret,target,attempts,created_at,last_attempt_at,sender_hash,recipient_hash,source_ip_hash,sender_domain,request_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            params![id,file_name,secret,target,context["attempts"].as_i64().unwrap_or(0),created,text_field(context,"lastAttemptAt"),sender_hash,recipient_hash,source_hash,text_field(context,"senderDomain"),text_field(context,"requestId")])?;
        // Only publish the row after the complete ciphertext and directory entry are durable.
        tmp.persist(&path).map_err(|e| e.error)?;
        #[cfg(unix)]
        fs::File::open(&self.queue_dir)?.sync_all()?;
        tx.commit()?;
        self.best_effort_audit(&json!({"queueId":id,"requestId":text_field(context,"requestId"),
            "eventType":"queued","direction":text_field(context,"direction").unwrap_or_else(||direction(target)),
            "target":target,"outcome":if migrated {"migrated"}else{"queued"},
            "senderHash":sender_hash,"recipientHash":recipient_hash,"sourceIpHash":source_hash,
            "senderDomain":text_field(context,"senderDomain"),"details":context["details"]}));
        Ok(id)
    }

    /// Active and due parked entries are processed as two batches. Each can stop after
    /// its first transient failure without starving the other batch.
    pub fn due(
        &self,
        keep_failed: bool,
        parked_retry_ms: i64,
    ) -> Result<(Vec<QueueRow>, Vec<QueueRow>)> {
        const BATCH: usize = 50;
        let db = connect(&self.secrets_path)?;
        let mut active: Vec<QueueRow> = db
            .prepare(
                "SELECT * FROM queue_items WHERE parked_at IS NULL ORDER BY created_at ASC LIMIT ?",
            )?
            .query_map([BATCH], QueueRow::read)?
            .collect::<rusqlite::Result<_>>()?;
        if !keep_failed {
            return Ok((active, vec![]));
        }
        let cutoff = Utc::now()
            .checked_sub_signed(TimeDelta::milliseconds(parked_retry_ms.max(0)))
            .unwrap_or(chrono::DateTime::<Utc>::MIN_UTC);
        let limit = (BATCH - active.len()).max(1);
        let parked:Vec<QueueRow> = db.prepare("SELECT * FROM queue_items WHERE parked_at IS NOT NULL AND park_reason='max_attempts' AND (last_attempt_at IS NULL OR last_attempt_at<=?) ORDER BY last_attempt_at ASC,created_at ASC LIMIT ?")?
            .query_map(params![timestamp(cutoff),limit],QueueRow::read)?.collect::<rusqlite::Result<_>>()?;
        active.truncate(BATCH - parked.len());
        Ok((active, parked))
    }

    pub fn begin_retry(
        &self,
        row: &QueueRow,
        max_attempts: i64,
        keep_failed: bool,
    ) -> Result<Option<QueuedMessage>> {
        if row.attempts >= max_attempts && (!keep_failed || row.parked_at.is_none()) {
            let details = json!({"maxQueueAttempts":max_attempts});
            if keep_failed {
                self.park(row, "max_attempts", row.attempts, &details, false)?;
            } else {
                self.best_effort_audit(&row.event(
                    "dropped",
                    "max_attempts_exceeded",
                    row.attempts,
                    &details,
                ));
                delete(&mut connect(&self.secrets_path)?, &self.queue_dir, &row.id)?;
            }
            return Ok(None);
        }
        let db = connect(&self.secrets_path)?;
        let record: Option<(String, String)> = db
            .query_row(
                "SELECT file_name,per_message_secret FROM queue_items WHERE id=?",
                [&row.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((file, secret)) = record else {
            return Ok(None);
        }; // Removed by the operator after listing.
        let bytes = fs::read(checked_file(&self.queue_dir, &file)?)?;
        let payload = self.crypto.decrypt(&row.id, &secret, bytes)?;
        let raw = &payload["raw"];
        let is_text = raw["encoding"] != "base64";
        let value = raw["value"].as_str().unwrap_or_default();
        let raw = if is_text {
            value.as_bytes().to_owned()
        } else {
            decode_base64(value)
        };
        let address = |key: &str| {
            payload[key]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| Error::Invalid(format!("queue item is missing {key}")))
        };
        let message = QueuedMessage {
            id: row.id.clone(),
            sender: address("envelopeFrom")?,
            recipient: address("envelopeTo")?,
            target: row.target.clone(),
            raw,
            is_text,
        };
        self.best_effort_audit(&row.event(
            "retry",
            "attempt_started",
            row.attempts + 1,
            &Value::Null,
        ));
        Ok(Some(message))
    }

    pub fn retry_delivered(&self, row: &QueueRow, details: &Value) -> Result<()> {
        delete(&mut connect(&self.secrets_path)?, &self.queue_dir, &row.id)?;
        self.best_effort_audit(&row.event(
            "delivered",
            "delivered",
            row.attempts + 1,
            &plugin_details(details),
        ));
        Ok(())
    }

    fn park(
        &self,
        row: &QueueRow,
        reason: &str,
        attempt: i64,
        details: &Value,
        failed: bool,
    ) -> Result<()> {
        let now = timestamp(Utc::now());
        connect(&self.secrets_path)?.execute("UPDATE queue_items SET parked_at=COALESCE(parked_at,?),park_reason=?,attempts=attempts+?,last_attempt_at=CASE WHEN ? THEN ? ELSE last_attempt_at END WHERE id=?",
            params![now,reason,i64::from(failed),failed,now,row.id])?;
        self.best_effort_audit(&row.event("parked", reason, attempt, details));
        Ok(())
    }

    pub fn retry_failed(
        &self,
        row: &QueueRow,
        keep_failed: bool,
        permanent: bool,
        error: &Value,
    ) -> Result<()> {
        let attempt = row.attempts + 1;
        let (kind, outcome) = if permanent {
            ("delivery_failed", "permanent_failure")
        } else {
            ("retry", "temporary_failure")
        };
        let mut event = row.event(kind, outcome, attempt, &plugin_details(error));
        event["statusCode"] = error
            .get("responseCode")
            .filter(|v| !v.is_null())
            .unwrap_or(&error["statusCode"])
            .clone();
        event["errorCode"] = error["code"].clone();
        event["errorMessage"] = error["message"].clone();
        if permanent {
            self.best_effort_audit(&event);
            if keep_failed {
                self.park(row, "permanent_failure", attempt, &json!({}), true)?;
            } else {
                delete(&mut connect(&self.secrets_path)?, &self.queue_dir, &row.id)?;
            }
        } else {
            connect(&self.secrets_path)?.execute(
                "UPDATE queue_items SET attempts=attempts+1,last_attempt_at=? WHERE id=?",
                params![timestamp(Utc::now()), row.id],
            )?;
            self.best_effort_audit(&event);
        }
        Ok(())
    }
}
