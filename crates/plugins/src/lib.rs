//! Mailbridge's API v1 plugin host. Each mail operation holds an immutable
//! selection of release paths and scoped settings from one registry inspection.

mod admin;
pub use admin::run_admin;
mod executor;
mod protocol;
mod runner;
mod settings;

use executor::Executor;
use protocol::{JsText, Reply};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use settings::Settings;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{Mutex, oneshot, watch};

/// A host-generated failure, with provider metadata for delivery and retry auditing.
#[derive(thiserror::Error, Clone, Debug)]
#[error("{message}")]
pub struct PluginError {
    /// Stable execution health code.
    pub code: &'static str,
    message: String,
    /// Whether a provider permanently rejected the delivery.
    pub permanent: bool,
    /// Explicit provider classification; absent when the caller should infer it from status.
    pub reported_permanent: Option<bool>,
    /// Optional HTTP-like failure status reported by the provider.
    pub status_code: Option<u16>,
    /// ID of the selected plugin.
    pub plugin_id: Option<String>,
    /// Version of the selected plugin.
    pub plugin_version: Option<String>,
}

impl PluginError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            permanent: false,
            reported_permanent: None,
            status_code: None,
            plugin_id: None,
            plugin_version: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    // Only the host may select its own executable. Registry data cannot set this field.
    #[serde(skip)]
    bundled: Option<&'static str>,
    id: String,
    version: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    enabled: bool,
    capabilities: Option<Vec<String>>,
    directory: Option<PathBuf>,
    release_directory: Option<PathBuf>,
    entrypoint: Option<String>,
    failure_policy: Option<String>,
    rank: Option<usize>,
    settings: Option<Value>,
    settings_error: Option<String>,
    error: Option<String>,
}

impl Entry {
    fn execution_settings(&self) -> Result<&Value, PluginError> {
        if self.bundled.is_some()
            && let Some(reason) = &self.settings_error
        {
            return Err(self.error("PLUGIN_CONFIG", reason));
        }
        self.settings
            .as_ref()
            .filter(|_| self.settings_error.is_none())
            .ok_or_else(|| self.error("PLUGIN_CONFIG", "has invalid or missing settings"))
    }

    fn error(&self, code: &'static str, detail: &str) -> PluginError {
        let mut error = PluginError::new(code, format!("Plugin {} {detail}", self.id));
        error.plugin_id = Some(self.id.clone());
        error.plugin_version = self.version.clone();
        error
    }
}

/// Registry snapshot settings are read only for the requested mail path.
#[derive(Clone, Copy)]
pub enum Scope<'a> {
    /// Validate settings for readiness across all enabled plugins.
    All,
    /// Resolve settings for inbound scanners and middleware.
    Inbound,
    /// Resolve settings for one active outbound provider.
    Provider(&'a str),
}

// The registry helper uses these same scope names. A shared inspection must
// resolve exactly the settings requested by its callers.
#[derive(Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
enum InspectionScope {
    All,
    Inbound,
    Provider(String),
}

impl From<Scope<'_>> for InspectionScope {
    fn from(scope: Scope<'_>) -> Self {
        match scope {
            Scope::All => Self::All,
            Scope::Inbound => Self::Inbound,
            Scope::Provider(id) => Self::Provider(id.into()),
        }
    }
}

type InspectionResult = Result<Arc<[Arc<Entry>]>, PluginError>;

#[derive(Default)]
struct Inspector {
    running: Mutex<()>,
    pending: Mutex<HashMap<InspectionScope, Vec<oneshot::Sender<InspectionResult>>>>,
}

/// Shared plugin executor and registry reader.
#[derive(Clone)]
pub struct Plugins {
    settings: Arc<Settings>,
    executor: Arc<Executor>,
    inspection: Arc<Inspector>,
    closing: watch::Sender<bool>,
}

/// Release paths and resolved settings scoped to one mail operation.
#[derive(Clone)]
pub struct Snapshot {
    host: Plugins,
    entries: Arc<[Arc<Entry>]>,
}

/// Publicly safe readiness information. Credentials and plugin output are omitted.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Readiness {
    /// All required plugins are available.
    pub ready: bool,
    /// The inbound mail path has no required unavailable plugins.
    pub inbound_ready: bool,
    /// Per-plugin identity, enabled flag and state.
    pub plugins: Vec<Value>,
}

/// The final decision from the ordered middleware chain.
#[derive(Debug, PartialEq, Eq)]
pub enum Transform {
    /// Continue with the returned envelope and original or replacement bytes.
    Continue {
        from: String,
        to: String,
        raw: Vec<u8>,
    },
    /// Reject at this plugin and record its version and reason.
    Reject {
        reason: String,
        plugin_id: String,
        plugin_version: String,
    },
}

impl Plugins {
    /// Load plugin settings from the process environment.
    pub fn new(data_dir: &Path) -> Result<Self, PluginError> {
        Self::with_env(
            data_dir,
            std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect(),
        )
    }

    /// Construct a host from an explicit effective environment, including loaded dotenv settings.
    pub fn with_env(data_dir: &Path, env: HashMap<String, String>) -> Result<Self, PluginError> {
        let settings = Arc::new(Settings::from_env(data_dir, env)?);
        Ok(Self {
            executor: Arc::new(Executor::new(settings.clone())),
            settings,
            inspection: Arc::default(),
            closing: watch::channel(false).0,
        })
    }

    /// Inspect enabled releases, retaining their immutable locations through the entire operation.
    pub async fn snapshot(&self, scope: Scope<'_>) -> Result<Snapshot, PluginError> {
        if *self.closing.borrow() {
            return Err(settings::unavailable());
        }
        let scope = InspectionScope::from(scope);
        let (reply, result) = oneshot::channel();
        {
            let mut pending = self.inspection.pending.lock().await;
            let requests = pending.entry(scope.clone()).or_default();
            requests.push(reply);
            if requests.len() == 1 {
                let host = self.clone();
                tokio::spawn(async move { host.inspect_pending(scope).await });
            }
        }
        Ok(Snapshot {
            host: self.clone(),
            entries: result.await.map_err(|_| settings::unavailable())??,
        })
    }

    async fn inspect_pending(&self, scope: InspectionScope) {
        let _running = self.inspection.running.lock().await;
        // Detach the batch before reading. Requests arriving during a scan
        // share the following one, so no caller observes a pre-request scan.
        let replies = self
            .inspection
            .pending
            .lock()
            .await
            .remove(&scope)
            .unwrap_or_default();
        if replies.iter().all(oneshot::Sender::is_closed) {
            return;
        }
        let signal = self.closing.subscribe();
        let result = if *signal.borrow() {
            Err(settings::unavailable())
        } else {
            self.settings
                .inspect(&scope, signal)
                .await
                .map(|entries| entries.into_iter().map(Arc::new).collect())
        };
        for reply in replies {
            let _ = reply.send(result.clone());
        }
    }

    /// Inspect all registered releases and evaluate required provider and inbound readiness.
    pub async fn readiness(&self, required_provider: Option<&str>) -> Readiness {
        let Ok(snapshot) = self.snapshot(Scope::All).await else {
            return Readiness {
                ready: false,
                inbound_ready: false,
                plugins: Vec::new(),
            };
        };
        let mut ready = true;
        let mut inbound_ready = true;
        let mut provider_ready = required_provider.is_none();
        let bundled = required_provider.and_then(|id| self.settings.bundled_entry(id));
        let plugins = snapshot
            .entries
            .iter()
            .map(AsRef::as_ref)
            .chain(bundled.as_ref())
            .map(|e| {
                let state = if !e.enabled {
                    "disabled"
                } else if e.error.is_none() && e.settings_error.is_none() {
                    "ready"
                } else {
                    "unavailable"
                };
                if state == "unavailable" && (self.settings.strict || e.error.is_none()) {
                    ready = false;
                    if e.kind.as_deref() != Some("provider") {
                        inbound_ready = false;
                    }
                }
                if state == "ready"
                    && e.kind.as_deref() == Some("provider")
                    && Some(e.id.as_str()) == required_provider
                {
                    provider_ready = true;
                }
                let mut row = json!({"id":e.id,"enabled":e.enabled,"state":state});
                if let Some(kind) = &e.kind {
                    row["type"] = json!(kind);
                }
                if let Some(version) = &e.version {
                    row["version"] = json!(version);
                }
                row
            })
            .collect();
        Readiness {
            ready: ready && provider_ready,
            inbound_ready,
            plugins,
        }
    }

    /// Return executor accounting suitable for the authenticated status endpoint.
    pub fn execution_status(&self) -> Value {
        self.executor.status()
    }

    /// Deny new work, cancel active and waiting children and await cleanup.
    pub async fn shutdown(&self) {
        self.closing.send_replace(true);
        tokio::join!(self.executor.close(), async {
            drop(self.inspection.running.lock().await)
        });
    }
}

impl Snapshot {
    fn discover(
        &self,
        kind: &str,
        capability: Option<&str>,
    ) -> Result<Vec<&Arc<Entry>>, PluginError> {
        let mut selected = Vec::new();
        for entry in self.entries.iter().filter(|e| e.enabled) {
            let matched = if entry.kind.as_deref() != Some(kind) {
                entry.error.is_some()
                    && !matches!(
                        entry.kind.as_deref(),
                        Some("middleware" | "provider" | "scanner")
                    )
            } else {
                capability.is_none_or(|cap| {
                    entry
                        .capabilities
                        .as_deref()
                        .map_or(entry.error.is_some(), |caps| caps.iter().any(|c| c == cap))
                })
            };
            if !matched {
                continue;
            }
            if entry.error.is_some() {
                if self.host.settings.strict {
                    return Err(entry.error("PLUGIN_UNAVAILABLE", "is unavailable"));
                }
                tracing::warn!(plugin_id=%entry.id,"ignoring invalid plugin");
            } else {
                selected.push(entry);
            }
        }
        selected.sort_by_key(|entry| entry.rank);
        Ok(selected)
    }

    async fn invoke(
        &self,
        entry: &Arc<Entry>,
        op: &'static str,
        request_id: String,
        payload: impl Serialize + Send + 'static,
    ) -> Result<Reply, PluginError> {
        entry.execution_settings()?;
        let mut reply = self
            .host
            .executor
            .invoke(entry.clone(), op, request_id, payload)
            .await?;
        let resp = &mut reply.value;
        if !truthy(&resp["ok"]) {
            let mut error = entry.error("PLUGIN_REPORTED_FAILURE", "reported failure");
            if !self.host.settings.strict
                && let Some(detail) = resp["error"].as_str().filter(|s| !s.is_empty())
            {
                error.message = detail.into();
            }
            error.reported_permanent = resp["permanent"].as_bool();
            error.permanent = error.reported_permanent.unwrap_or(false);
            error.status_code = runner::numeric_status(&resp["statusCode"]);
            return Err(error);
        }
        reply.value = resp["result"].take();
        Ok(reply)
    }

    async fn inbound(
        &self,
        e: &Arc<Entry>,
        op: &'static str,
        id: &str,
        payload: impl Serialize + Send + 'static,
    ) -> Result<Option<Reply>, PluginError> {
        match self.invoke(e, op, format!("{id}:{}", e.id), payload).await {
            Ok(result) => Ok(Some(result)),
            Err(err) if e.failure_policy.as_deref() == Some("fail-open") => {
                tracing::warn!(plugin_id=%e.id,code=err.code,"plugin invocation failed open");
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Execute every scanner advertising a capability, in priority order.
    /// Results contain the originating plugin ID and version.
    pub async fn scan(
        &self,
        capability: &str,
        request_id: &str,
        mut payload: Value,
    ) -> Result<Vec<Value>, PluginError> {
        let mut results = Vec::new();
        let selected = self.discover("scanner", Some(capability))?;
        if let Some(object) = payload.as_object_mut() {
            object.insert("requestId".into(), json!(request_id));
        }
        for entry in selected {
            if let Some(result) = self
                .inbound(entry, "scan", request_id, payload.clone())
                .await?
            {
                results.push(with_identity(result.value, entry));
            }
        }
        Ok(results)
    }

    /// Apply ordered middleware. Preserve exact input bytes when the final text is unchanged.
    pub async fn transform(
        &self,
        request_id: &str,
        from: &str,
        to: &str,
        raw: &[u8],
        source_ip: Option<&str>,
    ) -> Result<Transform, PluginError> {
        let selected = self.discover("middleware", None)?;
        if selected.is_empty() {
            return Ok(Transform::Continue {
                from: from.into(),
                to: to.into(),
                raw: raw.to_owned(),
            });
        }
        #[derive(Clone, Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Payload {
            from: JsText,
            to: JsText,
            raw_email: JsText,
            source_ip: Option<String>,
        }
        let original = String::from_utf8_lossy(raw);
        let mut payload = Arc::new(Payload {
            from: JsText::new(from),
            to: JsText::new(to),
            raw_email: JsText::new(&original),
            source_ip: source_ip.map(str::to_owned),
        });
        for entry in selected {
            let Some(reply) = self
                .inbound(entry, "transform", request_id, payload.clone())
                .await?
            else {
                continue;
            };
            let result = reply.value;
            if result["action"] == "reject" {
                return Ok(Transform::Reject {
                    reason: result["reason"]
                        .as_str()
                        .filter(|v| !v.is_empty())
                        .unwrap_or(&entry.id)
                        .into(),
                    plugin_id: entry.id.clone(),
                    plugin_version: entry.version.clone().unwrap_or_default(),
                });
            }
            let payload = Arc::make_mut(&mut payload);
            payload.from.update(&result["from"], reply.strings.from);
            payload.to.update(&result["to"], reply.strings.to);
            payload
                .raw_email
                .update(&result["rawEmail"], reply.strings.raw_email);
        }
        let payload = Arc::unwrap_or_clone(payload);
        let bytes =
            if payload.raw_email.original_json.is_none() && payload.raw_email.text == original {
                raw.to_vec()
            } else {
                payload.raw_email.text.into_bytes()
            };
        Ok(Transform::Continue {
            from: payload.from.text,
            to: payload.to.text,
            raw: bytes,
        })
    }

    /// Send a v1 provider payload, returning delivery metadata or a retry classification.
    pub async fn deliver(
        &self,
        provider_id: &str,
        request_id: &str,
        payload: Value,
    ) -> Result<Value, PluginError> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == provider_id && e.bundled == mailbridge_providers::name(provider_id))
            .ok_or_else(|| {
                PluginError::new(
                    "PLUGIN_UNAVAILABLE",
                    format!("Plugin is not installed: {provider_id}"),
                )
            })?;
        if !entry.enabled {
            return Err(entry.error("PLUGIN_UNAVAILABLE", "is disabled"));
        }
        if entry.error.is_some() {
            return Err(entry.error("PLUGIN_UNAVAILABLE", "is unavailable"));
        }
        if entry.kind.as_deref() != Some("provider") {
            return Err(entry.error("PLUGIN_CONFIG", "is not an outbound provider"));
        }
        let result = self
            .invoke(entry, "deliver", request_id.to_owned(), payload)
            .await?;
        Ok(with_identity(result.value, entry))
    }
}

fn with_identity(value: Value, entry: &Entry) -> Value {
    let mut obj = match value {
        Value::Object(obj) => obj,
        _ => Map::new(),
    };
    obj.insert("pluginId".into(), json!(entry.id));
    obj.insert("pluginVersion".into(), json!(entry.version));
    Value::Object(obj)
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_f64() != Some(0.0),
        _ => true,
    }
}
