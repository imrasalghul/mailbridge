use crate::{Error, Result, Store, connect};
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
        connect(&self.receipts_path)?.execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS delivery_receipts (
                id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, lease_owner TEXT NOT NULL,
                lease_until INTEGER NOT NULL, status_code INTEGER, response_body TEXT
            );",
        )?;
        Ok(())
    }

    pub fn claim(&self, id: &str, fingerprint: &str) -> Result<Claim> {
        let mut db = connect(&self.receipts_path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp_millis();
        let changed = tx.execute("INSERT INTO delivery_receipts(id,fingerprint,lease_owner,lease_until)
            VALUES (?,?,?,?) ON CONFLICT(id) DO UPDATE SET lease_owner=excluded.lease_owner,lease_until=excluded.lease_until
            WHERE delivery_receipts.fingerprint=excluded.fingerprint AND delivery_receipts.status_code IS NULL AND delivery_receipts.lease_until <= ?",
            params![id,fingerprint,owner,now+LEASE_MS,now])?;
        let claim = if changed != 0 {
            Claim::Acquired(owner)
        } else {
            tx.query_row(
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
            )?
        };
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
