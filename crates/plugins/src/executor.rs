//! Invocation admission, cancellation and per-plugin execution counters.

use crate::{Entry, PluginError, protocol::Reply, runner, settings::Settings};
use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time,
};

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Counts {
    active: usize,
    pending: usize,
    succeeded: u64,
    failed: u64,
    last_success_at: Option<String>,
    last_failure_at: Option<String>,
    last_error_code: Option<&'static str>,
}

#[derive(Default)]
struct State {
    pending: usize,
    active: usize,
    plugins: BTreeMap<String, Counts>,
}

pub(crate) struct Executor {
    settings: Arc<Settings>,
    permits: Arc<Semaphore>,
    state: Mutex<State>,
    closed: watch::Sender<bool>,
    jobs: watch::Sender<usize>,
}

impl Executor {
    pub fn new(settings: Arc<Settings>) -> Self {
        let count = match settings.max_concurrent {
            0 => Semaphore::MAX_PERMITS,
            n => n.min(Semaphore::MAX_PERMITS),
        };
        Self {
            settings,
            permits: Arc::new(Semaphore::new(count)),
            state: Mutex::default(),
            closed: watch::channel(false).0,
            jobs: watch::channel(0).0,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn status(&self) -> Value {
        let state = self.state();
        json!({"active":state.active,"pending":state.pending,"plugins":state.plugins})
    }

    pub async fn close(&self) {
        {
            let _guard = self.state();
            self.closed.send_replace(true);
            self.permits.close();
        }
        let mut jobs = self.jobs.subscribe();
        let _ = jobs.wait_for(|n| *n == 0).await;
    }

    pub async fn invoke(
        self: &Arc<Self>,
        e: Arc<Entry>,
        op: &'static str,
        request_id: String,
        payload: impl Serialize + Send + 'static,
    ) -> Result<Reply, PluginError> {
        // Each task owns its admission slot through process/container cleanup.
        // A cancelled HTTP future drops its join handle, leaving the job tracked.
        let permit = {
            let mut state = self.state();
            let permit = self.permits.clone().try_acquire_owned();
            if *self.closed.borrow()
                || (permit.is_err() && state.pending >= self.settings.max_pending)
            {
                let err = if *self.closed.borrow() {
                    e.error("PLUGIN_CLOSED", "executor is closed")
                } else {
                    e.error("PLUGIN_QUEUE_FULL", "execution queue is full")
                };
                Self::fail(state.plugins.entry(e.id.clone()).or_default(), err.code);
                return Err(err);
            }
            if permit.is_err() {
                state.pending += 1;
                state.plugins.entry(e.id.clone()).or_default().pending += 1;
            } else {
                state.active += 1;
                state.plugins.entry(e.id.clone()).or_default().active += 1;
            }
            self.jobs.send_modify(|n| *n += 1);
            permit.ok()
        };
        let executor = self.clone();
        tokio::spawn(async move {
            let result = executor.execute(&e, op, request_id, payload, permit).await;
            executor.jobs.send_modify(|n| *n -= 1);
            result
        })
        .await
        .map_err(|_| PluginError::new("PLUGIN_FAILURE", "plugin executor task failed"))?
    }

    async fn execute(
        &self,
        e: &Entry,
        op: &str,
        request_id: String,
        payload: impl Serialize + Send + 'static,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<Reply, PluginError> {
        let permit = if let Some(p) = permit {
            p
        } else {
            let acquire = self.permits.clone().acquire_owned();
            let closed = |_| e.error("PLUGIN_CLOSED", "executor is closed");
            let result = if self.settings.wait_timeout.is_zero() {
                acquire.await.map_err(closed)
            } else {
                time::timeout(self.settings.wait_timeout, acquire)
                    .await
                    .map_err(|_| e.error("PLUGIN_QUEUE_TIMEOUT", "waited too long for execution"))
                    .and_then(|r| r.map_err(closed))
            };
            let mut state = self.state();
            state.pending -= 1;
            state.plugins.entry(e.id.clone()).or_default().pending -= 1;
            match result {
                Ok(p) => {
                    state.active += 1;
                    state.plugins.entry(e.id.clone()).or_default().active += 1;
                    p
                }
                Err(err) => {
                    Self::fail(state.plugins.entry(e.id.clone()).or_default(), err.code);
                    return Err(err);
                }
            }
        };
        let response = runner::run(
            &self.settings,
            e,
            op,
            &request_id,
            payload,
            self.closed.subscribe(),
        )
        .await;
        let mut state = self.state();
        state.active -= 1;
        let counts = state.plugins.entry(e.id.clone()).or_default();
        counts.active -= 1;
        match &response {
            Ok(v) if v.value["ok"].as_bool() != Some(false) => {
                counts.succeeded += 1;
                counts.last_success_at = Some(now());
            }
            Ok(_) => Self::fail(counts, "PLUGIN_REPORTED_FAILURE"),
            Err(err) => Self::fail(counts, err.code),
        }
        drop(permit);
        response
    }

    fn fail(record: &mut Counts, code: &'static str) {
        record.failed += 1;
        record.last_failure_at = Some(now());
        record.last_error_code = Some(code);
    }
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}
