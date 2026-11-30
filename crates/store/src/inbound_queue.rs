//! A queued inbound delivery outlives its queue row until its receipt is durable.
use crate::{Error, Result, Store, connect};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

pub const QUEUED_RESPONSE: &str = "Queued for later delivery";

#[derive(Clone)]
pub struct InboundReceipt {
    pub id: String,
    pub fingerprint: String,
    pub owner: String,
}

pub enum QueueBody<'a> {
    Binary(&'a [u8]),
    Text(&'a str),
}

impl Store {
    pub(crate) fn mark_inbound_enqueue(
        &self,
        tx: &Transaction<'_>,
        receipt: &InboundReceipt,
        queue_id: &str,
    ) -> Result<Option<String>> {
        let owns_lease: bool = connect(&self.receipts_path)?.query_row(
            "SELECT EXISTS(SELECT 1 FROM delivery_receipts WHERE id=? AND fingerprint=?
                AND lease_owner=? AND status_code IS NULL)",
            params![receipt.id, receipt.fingerprint, receipt.owner],
            |r| r.get(0),
        )?;
        if !owns_lease {
            return Err(Error::Invalid("Delivery receipt lease was lost".into()));
        }
        let prior = tx
            .query_row(
                "SELECT queue_id FROM inbound_queue_receipts WHERE id=? AND fingerprint=?",
                params![receipt.id, receipt.fingerprint],
                |r| r.get(0),
            )
            .optional()?;
        if prior.is_none() {
            tx.execute(
                "INSERT INTO inbound_queue_receipts(id,fingerprint,queue_id) VALUES(?,?,?)",
                params![receipt.id, receipt.fingerprint, queue_id],
            )?;
        }
        Ok(prior)
    }

    pub(crate) fn recovered_enqueue(&self, id: &str, fingerprint: &str) -> Result<bool> {
        // Wait for any enqueue that verified the previous lease owner before
        // takeover. Once this writer lock is ours, that enqueue is visible
        // or rolled back. Later enqueues by the old owner fail its lease check.
        let mut db = connect(&self.secrets_path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let queued = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM inbound_queue_receipts WHERE id=? AND fingerprint=?)",
            params![id, fingerprint],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(queued)
    }

    pub(crate) fn clear_enqueue_marker(&self, id: &str) -> Result<()> {
        connect(&self.secrets_path)?
            .execute("DELETE FROM inbound_queue_receipts WHERE id=?", [id])?;
        Ok(())
    }

    pub(crate) fn prune_finished_enqueues(&self, receipts: &Connection) -> Result<()> {
        // Finish commits the terminal receipt first. A crash before removing
        // its marker leaves both intact, so startup can complete that cleanup.
        let db = connect(&self.secrets_path)?;
        let markers = db
            .prepare("SELECT id,fingerprint FROM inbound_queue_receipts")?
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut finished = receipts.prepare(
            "SELECT EXISTS(SELECT 1 FROM delivery_receipts WHERE id=? AND fingerprint=? AND status_code=202)"
        )?;
        for (id, fingerprint) in markers {
            if finished.query_row(params![id, fingerprint], |r| r.get::<_, bool>(0))? {
                db.execute(
                    "DELETE FROM inbound_queue_receipts WHERE id=? AND fingerprint=?",
                    params![id, fingerprint],
                )?;
            }
        }
        Ok(())
    }
}
