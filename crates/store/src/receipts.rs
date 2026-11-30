use crate::{Error, QUEUED_RESPONSE, Result, Store, connect};
use chrono::Utc;
use rusqlite::{TransactionBehavior, params};
use uuid::Uuid;

const LEASE_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Eq, PartialEq)]
pub enum Claim {
    Acquired(String),
    Response(u16, String),
}

impl Store {
    pub fn init_receipts(&self) -> Result<()> {
        let db = connect(&self.receipts_path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS delivery_receipts (
                id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, lease_owner TEXT NOT NULL,
                lease_until INTEGER NOT NULL, status_code INTEGER, response_body TEXT
            );",
        )?;
        self.prune_finished_enqueues(&db)
    }

    pub fn claim(&self, id: &str, fingerprint: &str) -> Result<Claim> {
        let mut db = connect(&self.receipts_path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp_millis();
        let inserted = tx.execute(
            "INSERT INTO delivery_receipts(id,fingerprint,lease_owner,lease_until)
            VALUES (?,?,?,?) ON CONFLICT(id) DO NOTHING",
            params![id, fingerprint, owner, now + LEASE_MS],
        )?;
        if inserted != 0 {
            tx.commit()?;
            return Ok(Claim::Acquired(owner));
        }
        let reclaimed = tx.execute(
            "UPDATE delivery_receipts SET lease_owner=?, lease_until=?
            WHERE id=? AND fingerprint=? AND status_code IS NULL AND lease_until <= ?",
            params![owner, now + LEASE_MS, id, fingerprint, now],
        )?;
        if reclaimed != 0 {
            tx.commit()?;
            if self.recovered_enqueue(id, fingerprint)? {
                self.finish(id, &owner, 202, QUEUED_RESPONSE)?;
                return Ok(Claim::Response(202, QUEUED_RESPONSE.into()));
            }
            return Ok(Claim::Acquired(owner));
        }
        let claim = tx.query_row(
            "SELECT fingerprint,status_code,response_body FROM delivery_receipts WHERE id=?",
            [id],
            |r| {
                if r.get_ref(0)?.as_str()? != fingerprint {
                    return Ok(Claim::Response(
                        409,
                        "Delivery identity does not match payload".into(),
                    ));
                }
                match r.get::<_, Option<u16>>(1)? {
                    Some(status) => Ok(Claim::Response(status, r.get(2)?)),
                    None => Ok(Claim::Response(
                        503,
                        "Delivery is already in progress".into(),
                    )),
                }
            },
        )?;
        tx.commit()?;
        Ok(claim)
    }

    pub fn renew(&self, id: &str, owner: &str) -> Result<()> {
        let changed = connect(&self.receipts_path)?.execute("UPDATE delivery_receipts SET lease_until=? WHERE id=? AND lease_owner=? AND status_code IS NULL",
            params![Utc::now().timestamp_millis()+LEASE_MS,id,owner])?;
        if changed == 0 {
            return Err(Error::Invalid("Delivery receipt lease was lost".into()));
        }
        Ok(())
    }

    /// A terminal SMTP result stays recorded. A failed terminal write retains the lease.
    pub fn finish(&self, id: &str, owner: &str, status: u16, body: &str) -> Result<()> {
        if !(200..300).contains(&status) && !matches!(status, 400 | 406 | 413 | 422) {
            return self.release(id, owner);
        }
        let changed = connect(&self.receipts_path)?.execute("UPDATE delivery_receipts SET status_code=?, response_body=? WHERE id=? AND lease_owner=? AND status_code IS NULL",
            params![status,body,id,owner])?;
        if changed == 0 {
            return Err(Error::Invalid("Delivery receipt lease was lost".into()));
        }
        if status == 202 && self.clear_enqueue_marker(id).is_err() {
            // The receipt is already durable. Startup retries marker cleanup.
            eprintln!("[Queue] Could not retire a completed inbound receipt marker");
        }
        Ok(())
    }

    pub fn release(&self, id: &str, owner: &str) -> Result<()> {
        connect(&self.receipts_path)?.execute(
            "DELETE FROM delivery_receipts WHERE id=? AND lease_owner=? AND status_code IS NULL",
            [id, owner],
        )?;
        Ok(())
    }

    pub fn forget_rejection(&self, id: &str, fingerprint: &str) -> Result<()> {
        connect(&self.receipts_path)?.execute("DELETE FROM delivery_receipts WHERE id=? AND fingerprint=? AND status_code IN (400,406,413,422)", [id,fingerprint])?;
        Ok(())
    }
}
