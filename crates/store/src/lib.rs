//! Compatible storage for the Mailbridge v1.4.5 backend and queue command.
mod audit;
mod cli;
mod crypto;
mod inbound_queue;
mod migration;
mod queue;
mod receipts;

pub use cli::run_queue_cli;
pub use inbound_queue::{InboundReceipt, QUEUED_RESPONSE, QueueBody};
pub use mailbridge_js_json::js_stringify;
pub use queue::{QueueRow, QueuedMessage};
pub use receipts::Claim;

use chrono::{DateTime, SecondsFormat, Utc};
use crypto::Crypto;
use rusqlite::Connection;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI64;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
}
pub type Result<T> = std::result::Result<T, Error>;

/// Parse a Node JSON payload and recover its exact receipt representation when needed.
pub fn parse_js_json(input: &str) -> Result<(serde_json::Value, Option<String>)> {
    Ok(mailbridge_js_json::parse_js_json(input)?)
}

pub struct Store {
    secrets_path: PathBuf,
    audit_path: PathBuf,
    receipts_path: PathBuf,
    queue_dir: PathBuf,
    crypto: Crypto,
    retention_days: i64,
    last_prune: AtomicI64,
}

impl Store {
    /// Open and upgrade the queue and audit databases. Receipt storage is opt-in.
    pub fn open(
        data_dir: &Path,
        secrets_db: &Path,
        legacy_path: &Path,
        master_key: &str,
        retention_days: i64,
    ) -> Result<Self> {
        let crypto = Crypto::new(master_key)?;
        let store = Self {
            secrets_path: secrets_db.to_owned(),
            audit_path: data_dir.join("mailbridge.db"),
            receipts_path: data_dir.join("delivery-receipts.db"),
            queue_dir: data_dir.join("queue"),
            crypto,
            retention_days: retention_days.max(1),
            last_prune: AtomicI64::new(0),
        };
        private_dir(&store.queue_dir)?;
        if let Some(parent) = secrets_db.parent() {
            private_dir(parent)?;
        }
        queue::init(&mut connect(&store.secrets_path)?)?;
        store.init_audit()?;
        store.migrate(legacy_path)?;
        store.recover_relay_files()?;
        Ok(store)
    }

    pub(crate) fn best_effort_audit(&self, event: &serde_json::Value) {
        if self.audit(event).is_err() {
            eprintln!("[Audit] Event write failed");
        }
    }
}

pub(crate) fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(path)?;
    Ok(())
}

pub(crate) fn connect(path: &Path) -> Result<Connection> {
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.write(true).create(true).truncate(false).open(path)?;
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(5))?;
    Ok(db)
}

pub(crate) fn timestamp(date: DateTime<Utc>) -> String {
    date.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub(crate) fn checked_file(directory: &Path, name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    if name.is_empty() || path.file_name() != Some(path.as_os_str()) {
        return Err(Error::Invalid("invalid queue file name".into()));
    }
    Ok(directory.join(path))
}
