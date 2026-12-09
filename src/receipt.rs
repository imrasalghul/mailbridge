use anyhow::Result;
use mailbridge_store::{Claim, InboundReceipt, Store};
use std::{collections::HashMap, future::Future, sync::Arc, time::Duration};
use tokio::sync::{Mutex, watch};

#[derive(Clone, Debug)]
pub struct Reply(pub u16, pub String);
impl Reply {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self(status, body.into())
    }
    pub fn unavailable() -> Self {
        Self::new(503, "Mail processing temporarily unavailable")
    }
}
pub async fn database<T: Send + 'static>(
    store: &Arc<Store>,
    f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
) -> Result<T> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || f(&store)).await?
}

/// A 503 reply from a live receipt store can carry the recovery capability
/// header. A failed persistence operation cannot attest to the receipt.
#[derive(Clone)]
pub enum ReceiptResult {
    Response(Reply),
    Unavailable,
}
type Pending = (String, watch::Receiver<Option<ReceiptResult>>);
#[derive(Default)]
pub struct Receipts {
    pending: Mutex<HashMap<String, Pending>>,
}
impl Receipts {
    pub async fn once<F, Fut>(
        self: &Arc<Self>,
        store: Arc<Store>,
        id: String,
        fingerprint: String,
        deliver: F,
    ) -> ReceiptResult
    where
        F: FnOnce(InboundReceipt) -> Fut + Send + 'static,
        Fut: Future<Output = ReceiptResult> + Send + 'static,
    {
        let mut rx = {
            let mut pending = self.pending.lock().await;
            if let Some((prior, receiver)) = pending.get(&id) {
                if prior != &fingerprint {
                    return ReceiptResult::Response(Reply::new(
                        409,
                        "Delivery identity does not match payload",
                    ));
                }
                receiver.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                pending.insert(id.clone(), (fingerprint.clone(), rx.clone()));
                let receipts = self.clone();
                // Once claimed, a client disconnect must not cancel an SMTP handoff.
                tokio::spawn(async move {
                    let result = process(&store, &id, fingerprint, deliver)
                        .await
                        .unwrap_or(ReceiptResult::Unavailable);
                    let mut pending = receipts.pending.lock().await;
                    tx.send_replace(Some(result));
                    pending.remove(&id);
                });
                rx
            }
        };
        match rx.wait_for(Option::is_some).await {
            Ok(reply) => reply.clone().unwrap_or(ReceiptResult::Unavailable),
            Err(_) => ReceiptResult::Unavailable,
        }
    }
}
async fn process<Fut: Future<Output = ReceiptResult>>(
    store: &Arc<Store>,
    id: &str,
    fingerprint: String,
    deliver: impl FnOnce(InboundReceipt) -> Fut,
) -> Result<ReceiptResult> {
    let key = id.to_owned();
    let claimed_fingerprint = fingerprint.clone();
    let owner = match database(store, move |s| Ok(s.claim(&key, &claimed_fingerprint)?)).await? {
        Claim::Response(code, body) => return Ok(ReceiptResult::Response(Reply(code, body))),
        Claim::Acquired(owner) => owner,
    };
    let mut renew = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(100),
        Duration::from_secs(100),
    );
    let deliver = deliver(InboundReceipt {
        id: id.to_owned(),
        fingerprint,
        owner: owner.clone(),
    });
    tokio::pin!(deliver);
    let reply = loop {
        tokio::select! {
            result=&mut deliver=>break result,
            _=renew.tick()=>{
                let (key,token)=(id.to_owned(),owner.clone());
                if database(store,move|s|Ok(s.renew(&key,&token)?)).await.is_err(){eprintln!("[Delivery] Receipt lease renewal failed")}
            }
        }
    };
    let key = id.to_owned();
    let saved = reply.clone();
    database(store, move |s| {
        match saved {
            ReceiptResult::Response(reply) => s.finish(&key, &owner, reply.0, &reply.1)?,
            ReceiptResult::Unavailable => s.release(&key, &owner)?,
        }
        Ok(())
    })
    .await?;
    Ok(reply)
}
