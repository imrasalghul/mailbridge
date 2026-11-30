use mailbridge_store::{Claim, InboundReceipt, QUEUED_RESPONSE, QueueBody, Store};
use rusqlite::Connection;
use serde_json::json;
use tempfile::tempdir;

#[test]
fn the_enqueue_marker_commits_with_the_queue_and_fences_stale_writers() {
    let dir = tempdir().unwrap();
    let secrets = dir.path().join("secrets.db");
    let store = Store::open(
        dir.path(),
        &secrets,
        &dir.path().join("legacy.sqlite"),
        "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
        1,
    )
    .unwrap();
    store.init_receipts().unwrap();
    let db = Connection::open(secrets).unwrap();
    let receipts = Connection::open(dir.path().join("delivery-receipts.db")).unwrap();
    let claim = |id: &str| {
        let Claim::Acquired(owner) = store.claim(id, "fingerprint").unwrap() else {
            panic!("expected an acquired receipt")
        };
        InboundReceipt {
            id: id.into(),
            fingerprint: "fingerprint".into(),
            owner,
        }
    };
    let enqueue = |lease: Option<&InboundReceipt>| {
        store.enqueue_inbound(
            "sender",
            "recipient",
            QueueBody::Text("fixture"),
            &json!({}),
            lease,
        )
    };
    let counts = || {
        db.query_row(
        "SELECT (SELECT COUNT(*) FROM queue_items), (SELECT COUNT(*) FROM inbound_queue_receipts)",
        [], |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?))
    ).unwrap()
    };

    let old = claim("object:incoming");
    db.execute_batch(
        "CREATE TRIGGER reject_insert BEFORE INSERT ON queue_items
        BEGIN SELECT RAISE(FAIL,'synthetic rollback'); END",
    )
    .unwrap();
    assert!(enqueue(Some(&old)).is_err());
    assert_eq!(counts(), (0, 0));
    db.execute_batch("DROP TRIGGER reject_insert").unwrap();

    receipts
        .execute(
            "UPDATE delivery_receipts SET lease_until=0 WHERE id=?",
            [&old.id],
        )
        .unwrap();
    let current = claim(&old.id);
    assert!(enqueue(Some(&old)).is_err());
    assert_eq!(counts(), (0, 0));

    let queue_id = enqueue(Some(&current)).unwrap();
    assert_eq!(enqueue(Some(&current)).unwrap(), queue_id);
    assert_eq!(counts(), (1, 1));
    assert_eq!(
        store.claim(&old.id, "other").unwrap(),
        Claim::Response(409, "Delivery identity does not match payload".into())
    );

    // A failed marker cleanup cannot invalidate a committed receipt.
    db.execute_batch(
        "CREATE TRIGGER reject_cleanup BEFORE DELETE ON inbound_queue_receipts
        BEGIN SELECT RAISE(FAIL,'synthetic cleanup failure'); END",
    )
    .unwrap();
    store
        .finish(&current.id, &current.owner, 202, QUEUED_RESPONSE)
        .unwrap();
    db.execute_batch("DROP TRIGGER reject_cleanup").unwrap();
    let pending = claim("object:pending");
    enqueue(Some(&pending)).unwrap();
    assert_eq!(counts(), (2, 2));
    store.init_receipts().unwrap();
    assert_eq!(counts(), (2, 1));
    assert_eq!(
        store.claim(&old.id, "fingerprint").unwrap(),
        Claim::Response(202, QUEUED_RESPONSE.into())
    );
    assert!(enqueue(Some(&current)).is_err());

    receipts
        .execute(
            "UPDATE delivery_receipts SET lease_until=0 WHERE id=?",
            [&pending.id],
        )
        .unwrap();
    assert_eq!(
        store.claim(&pending.id, "fingerprint").unwrap(),
        Claim::Response(202, QUEUED_RESPONSE.into())
    );
    assert_eq!(counts(), (2, 0));

    // Plaintext without a delivery identity and receipt-disabled deliveries
    // continue to enqueue each submission independently.
    assert_ne!(enqueue(None).unwrap(), enqueue(None).unwrap());
    assert_eq!(counts(), (4, 0));
}
