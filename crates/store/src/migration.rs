use crate::crypto::decode_base64;
use crate::{Error, Result, Store, connect, timestamp};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params, types::ValueRef};
use serde_json::json;
use std::{fs, path::Path};

fn has_table(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}

fn optional<T: rusqlite::types::FromSql>(r: &Row<'_>, name: &str) -> rusqlite::Result<Option<T>> {
    match r.get(name) {
        Err(rusqlite::Error::InvalidColumnName(_)) => Ok(None),
        result => result,
    }
}

impl Store {
    pub(crate) fn migrate(&self, legacy_path: &Path) -> Result<()> {
        let canonical_audit = fs::canonicalize(&self.audit_path)?;
        let canonical_secrets = fs::canonicalize(&self.secrets_path)?;
        let mut audit = connect(&self.audit_path)?;
        if canonical_audit != canonical_secrets && has_table(&audit, "queue_items")? {
            self.migrate_metadata(&mut audit)?;
        }
        self.migrate_plaintext(&mut audit, "audit-db")?;
        if !legacy_path.as_os_str().is_empty() && legacy_path.try_exists()? {
            let canonical_legacy = fs::canonicalize(legacy_path)?;
            if canonical_legacy != canonical_audit && canonical_legacy != canonical_secrets {
                let mut legacy = connect(legacy_path)?;
                if self.migrate_plaintext(&mut legacy, "legacy-db")? {
                    let other_tables:i64=legacy.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",[],|r|r.get(0))?;
                    drop(legacy);
                    if other_tables == 0 {
                        fs::remove_file(legacy_path)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn migrate_metadata(&self, source: &mut Connection) -> Result<()> {
        // Hold source writers until the destination commit succeeds. If interrupted
        // between commits, the same id and secret identify already copied rows.
        let src = source.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !has_table(&src, "queue_items")? {
            return Ok(());
        }
        let mut destination = connect(&self.secrets_path)?;
        let dst = destination.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut stmt = src.prepare("SELECT * FROM queue_items ORDER BY created_at")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: String = row.get("id")?;
                let secret: String = row.get("per_message_secret")?;
                let file: String = row.get("file_name")?;
                let target: String = row.get("target")?;
                let inserted=dst.execute("INSERT INTO queue_items(id,file_name,per_message_secret,target,attempts,created_at,last_attempt_at,sender_hash,recipient_hash,source_ip_hash,sender_domain,request_id,parked_at,park_reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                    params![id,file,secret,target,optional::<i64>(row,"attempts")?.unwrap_or(0),
                    optional::<String>(row,"created_at")?.unwrap_or_else(||timestamp(Utc::now())),optional::<String>(row,"last_attempt_at")?,
                    optional::<String>(row,"sender_hash")?,optional::<String>(row,"recipient_hash")?,optional::<String>(row,"source_ip_hash")?,
                    optional::<String>(row,"sender_domain")?,optional::<String>(row,"request_id")?,optional::<String>(row,"parked_at")?,optional::<String>(row,"park_reason")?])?;
                if inserted==0 && !dst.query_row("SELECT EXISTS(SELECT 1 FROM queue_items WHERE id=? AND file_name=? AND per_message_secret=? AND target=?)",
                    params![id,file,secret,target],|r|r.get::<_,bool>(0))?{
                    return Err(Error::Invalid(format!("conflicting migrated queue item {id}")));
                }
            }
        }
        dst.commit()?;
        src.execute_batch("PRAGMA secure_delete=ON; DROP TABLE queue_items;")?;
        src.commit()?;
        Ok(())
    }

    fn migrate_plaintext(&self, db: &mut Connection, source: &str) -> Result<bool> {
        if !has_table(db, "queue")? {
            return Ok(false);
        }
        db.execute_batch("PRAGMA secure_delete=ON;")?;
        loop {
            // Read one message at a time. The destination filename is deterministic,
            // making the operation resumable after either commit.
            let record = db
                .query_row("SELECT * FROM queue ORDER BY created_at LIMIT 1", [], |r| {
                    let raw = match r.get_ref("raw_content")? {
                        ValueRef::Blob(b) => LegacyRaw::Bytes(b.to_owned()),
                        ValueRef::Text(s) => {
                            LegacyRaw::Text(String::from_utf8_lossy(s).into_owned())
                        }
                        _ => LegacyRaw::Text(String::new()),
                    };
                    Ok((
                        r.get::<_, i64>("id")?,
                        r.get::<_, String>("sender")?,
                        r.get::<_, String>("recipient")?,
                        raw,
                        optional::<String>(r, "target")?,
                        optional::<i64>(r, "attempts")?,
                        optional::<String>(r, "created_at")?,
                        optional::<String>(r, "last_attempt")?,
                    ))
                })
                .optional()?;
            let Some((id, sender, recipient, raw, target, attempts, created, last_attempt)) =
                record
            else {
                // Check under a write lock before dropping a now-empty table.
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let has_rows: bool =
                    tx.query_row("SELECT EXISTS(SELECT 1 FROM queue)", [], |r| r.get(0))?;
                if has_rows {
                    continue;
                }
                tx.execute_batch("DROP TABLE queue;")?;
                tx.commit()?;
                return Ok(true);
            };
            let context = json!({"queueId":format!("legacy-{source}-{id}"),"attempts":attempts,"createdAt":created,
                "lastAttemptAt":last_attempt,"migratedFromLegacy":true,"details":{"legacyQueueId":id,"source":source}});
            let target = target
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("local_mail");
            match raw {
                LegacyRaw::Text(text) if text.starts_with("b64:") => self.enqueue(
                    &sender,
                    &recipient,
                    &decode_base64(&text[4..]),
                    target,
                    &context,
                )?,
                LegacyRaw::Text(text) => {
                    self.enqueue_text(&sender, &recipient, &text, target, &context)?
                }
                LegacyRaw::Bytes(bytes) => {
                    self.enqueue(&sender, &recipient, &bytes, target, &context)?
                }
            };
            db.execute("DELETE FROM queue WHERE id=?", [id])?;
        }
    }
}

enum LegacyRaw {
    Text(String),
    Bytes(Vec<u8>),
}
