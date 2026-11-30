use super::*;
use std::{path::Path, process::Command};

#[test]
fn isolated_queue_worker() {
    let Some(root) = std::env::var_os("MAILBRIDGE_DRAIN_TEST_FIXTURE") else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        if std::env::var_os("MAILBRIDGE_DRAIN_TEST_DAEMON").is_some() {
            serve_with_queue_timer(
                Duration::from_millis(10),
                &Path::new(&root).join("legacy.sqlite"),
            )
            .await
            .unwrap();
            return;
        }
        let bridge = open_bridge(
            Config::load().unwrap(),
            &Path::new(&root).join("legacy.sqlite"),
        )
        .unwrap();
        let (_stop, active) = tokio::sync::watch::channel(false);
        bridge.drain_queue(&active).await.unwrap();
        bridge.plugins.shutdown().await;
    });
}

#[test]
#[ignore = "requires Node and the v1.4.5 queue fixture dependencies"]
fn overlapping_processes_drain_the_shared_queue_once() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let status = Command::new("node")
        .arg(root.join("test-support/queue-workers.cjs"))
        .arg(std::env::current_exe().unwrap())
        .status()
        .unwrap();
    assert!(status.success(), "rolling restart fixture failed: {status}");
}
