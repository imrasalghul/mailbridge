use crate::audit::text_field;
use crate::crypto::decode_base64;
use crate::{Error, InboundReceipt, QueueBody, Result, Store, checked_file, connect, timestamp};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{TimeDelta, Utc};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    fs::{self, File, TryLockError},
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
        CREATE INDEX IF NOT EXISTS idx_queue_items_created_at ON queue_items(created_at);
        CREATE TABLE IF NOT EXISTS relay_enqueue_batches (
            id TEXT PRIMARY KEY, recipients INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS inbound_queue_receipts (
            id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, queue_id TEXT NOT NULL);",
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

struct QueueFile {
    id: String,
    file_name: String,
    secret: String,
}

fn relay_file_name(batch: Uuid, index: usize) -> String {
    format!("mailbridge-relay-{batch}-{index}.eml")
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
        self.enqueue_raw(from, to, QueueBody::Binary(raw), target, context, None)
    }
    pub fn enqueue_text(
        &self,
        from: &str,
        to: &str,
        raw: &str,
        target: &str,
        context: &Value,
    ) -> Result<String> {
        self.enqueue_raw(from, to, QueueBody::Text(raw), target, context, None)
    }
    pub fn enqueue_inbound(
        &self,
        from: &str,
        to: &str,
        raw: QueueBody<'_>,
        context: &Value,
        receipt: Option<&InboundReceipt>,
    ) -> Result<String> {
        self.enqueue_raw(from, to, raw, "local_mail", context, receipt)
    }
    fn enqueue_raw(
        &self,
        from: &str,
        to: &str,
        raw: QueueBody<'_>,
        target: &str,
        context: &Value,
        receipt: Option<&InboundReceipt>,
    ) -> Result<String> {
        let id = text_field(context, "queueId")
            .map(str::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let migrated = context["migratedFromLegacy"].as_bool().unwrap_or(false);
        let file_name = format!("{id}.eml");
        let path = checked_file(&self.queue_dir, &file_name)?;
        let raw = match raw {
            QueueBody::Binary(bytes) => json!({"encoding":"base64","value":STANDARD.encode(bytes)}),
            QueueBody::Text(text) => json!({"encoding":"utf8","value":text}),
        };
        let payload = json!({"envelopeFrom":from,"envelopeTo":to,"raw":raw,"target":target});
        let (secret, ciphertext) = self.crypto.encrypt(&id, &payload)?;
        // Stage large messages before taking the queue write lock.
        let mut tmp = tempfile::NamedTempFile::new_in(&self.queue_dir)?;
        tmp.write_all(&ciphertext)?;
        tmp.as_file().sync_all()?;
        let mut db = connect(&self.secrets_path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(receipt) = receipt
            && let Some(prior) = self.mark_inbound_enqueue(&tx, receipt, &id)?
        {
            return Ok(prior);
        }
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
        let file = QueueFile {
            id,
            file_name,
            secret,
        };
        let event = self.insert_queue_row(&tx, &file, from, to, target, context)?;
        // Only publish the row after the complete ciphertext and directory entry are durable.
        tmp.persist(&path).map_err(|e| e.error)?;
        #[cfg(unix)]
        File::open(&self.queue_dir)?.sync_all()?;
        tx.commit()?;
        self.best_effort_audit(&event);
        Ok(file.id)
    }

    fn insert_queue_row(
        &self,
        tx: &rusqlite::Transaction<'_>,
        file: &QueueFile,
        from: &str,
        to: &str,
        target: &str,
        context: &Value,
    ) -> Result<Value> {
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
            params![file.id,file.file_name,file.secret,target,context["attempts"].as_i64().unwrap_or(0),created,text_field(context,"lastAttemptAt"),sender_hash,recipient_hash,source_hash,text_field(context,"senderDomain"),text_field(context,"requestId")])?;
        Ok(
            json!({"queueId":file.id,"requestId":text_field(context,"requestId"),
            "eventType":"queued","direction":text_field(context,"direction").unwrap_or_else(||direction(target)),
            "target":target,"outcome":if context["migratedFromLegacy"] == true {"migrated"} else {"queued"},
            "senderHash":sender_hash,"recipientHash":recipient_hash,"sourceIpHash":source_hash,
            "senderDomain":text_field(context,"senderDomain"),"details":context["details"]}),
        )
    }

    fn queue_lock_file(&self, name: &str) -> Result<File> {
        let mut opts = File::options();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        // Keep the lock on the queue volume even when only that subdirectory is shared.
        Ok(opts.open(self.queue_dir.join(name))?)
    }

    /// Only one live Rust process may drain this queue. The OS releases the lock
    /// on exit, including a crash. Producers and receipt writes stay independent.
    pub fn try_lock_drain(&self) -> Result<Option<File>> {
        let file = self.queue_lock_file(".mailbridge-drain.lock")?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }

    /// Recovery owns the exclusive counterpart of the relay writer's shared lock.
    /// A crash before COMMIT can leave ciphertext, but no committed recipient.
    pub(crate) fn recover_relay_files(&self) -> Result<()> {
        let guard = self.queue_lock_file(".mailbridge-relay-stage.lock")?;
        guard.lock()?;
        let db = connect(&self.secrets_path)?;
        let batches = db
            .prepare("SELECT id FROM relay_enqueue_batches")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in batches {
            let batch = Uuid::try_parse(&id)
                .map_err(|_| Error::Invalid("invalid relay batch ID".into()))?;
            self.discard_relay_batch(&db, batch)?;
        }
        Ok(())
    }

    fn discard_relay_batch(&self, db: &Connection, batch: Uuid) -> Result<()> {
        // Consult this database's durable reservation before unlinking anything.
        // Committed files can never be mistaken for an incomplete transaction.
        let count: Option<usize> = db
            .query_row(
                "SELECT recipients FROM relay_enqueue_batches WHERE id=?",
                [batch.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(count) = count else {
            return Ok(());
        };
        for index in 0..count {
            let path = self.queue_dir.join(relay_file_name(batch, index));
            match fs::remove_file(path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
        #[cfg(unix)]
        File::open(&self.queue_dir)?.sync_all()?;
        db.execute(
            "DELETE FROM relay_enqueue_batches WHERE id=?",
            [batch.to_string()],
        )?;
        Ok(())
    }

    /// Accept one SMTP DATA transaction. Node can read each recipient through its
    /// normal queue row, but none is visible until every encrypted file is durable.
    pub fn enqueue_relay(
        &self,
        from: &str,
        recipients: &[String],
        raw: &[u8],
        target: &str,
        context: &Value,
    ) -> Result<()> {
        let guard = self.queue_lock_file(".mailbridge-relay-stage.lock")?;
        guard.lock_shared()?;
        let batch = Uuid::new_v4();
        let mut db = connect(&self.secrets_path)?;
        db.execute(
            "INSERT INTO relay_enqueue_batches(id, recipients) VALUES(?, ?)",
            params![batch.to_string(), recipients.len()],
        )?;
        let result = (|| -> Result<Vec<Value>> {
            let raw = json!({"encoding":"base64","value":STANDARD.encode(raw)});
            let mut staged = Vec::with_capacity(recipients.len());
            let mut pending_files = Vec::with_capacity(recipients.len());
            for (index, to) in recipients.iter().enumerate() {
                let id = Uuid::new_v4().to_string();
                let file_name = relay_file_name(batch, index);
                let payload =
                    json!({"envelopeFrom":from,"envelopeTo":to,"raw":raw,"target":target});
                let (secret, ciphertext) = self.crypto.encrypt(&id, &payload)?;
                let mut opts = File::options();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
                let path = std::path::absolute(self.queue_dir.join(&file_name))?;
                let mut output = opts.open(&path)?;
                pending_files.push(tempfile::TempPath::try_from_path(path)?);
                output.write_all(&ciphertext)?;
                output.sync_all()?;
                staged.push((
                    QueueFile {
                        id,
                        file_name,
                        secret,
                    },
                    to,
                ));
            }
            #[cfg(unix)]
            File::open(&self.queue_dir)?.sync_all()?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut events = Vec::with_capacity(staged.len());
            for (file, to) in staged {
                events.push(self.insert_queue_row(&tx, &file, from, to, target, context)?);
            }
            tx.execute(
                "DELETE FROM relay_enqueue_batches WHERE id=?",
                [batch.to_string()],
            )?;
            // Earlier errors unlink every staged file even if SQLite itself has
            // become unavailable. From COMMIT onward, the durable batch record
            // decides ownership if the commit outcome is uncertain.
            for file in &mut pending_files {
                file.disable_cleanup(true);
            }
            tx.commit()?;
            Ok(events)
        })();
        let events = match result {
            Ok(events) => events,
            Err(error) => {
                self.discard_relay_batch(&db, batch)?;
                return Err(error);
            }
        };
        drop(guard);
        for event in events {
            self.best_effort_audit(&event);
        }
        Ok(())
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
