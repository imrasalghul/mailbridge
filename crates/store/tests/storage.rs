use base64::{Engine, engine::general_purpose::STANDARD};
use mailbridge_store::{Claim, Store, js_stringify};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::{TempDir, tempdir};

const MASTER: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
const BYTES: &[u8] = &[0, 13, 10, 255, 128];

struct Fixture(TempDir);
impl Fixture {
    fn new() -> Self {
        Self(tempdir().unwrap())
    }
    fn path(&self) -> &Path {
        self.0.path()
    }
    fn data(&self) -> PathBuf {
        self.path().join("data")
    }
    fn secrets(&self) -> PathBuf {
        self.path().join("secrets.db")
    }
    fn open(&self, key: &str) -> Store {
        Store::open(
            &self.data(),
            &self.secrets(),
            &self.path().join("mail_queue.sqlite"),
            key,
            1,
        )
        .unwrap()
    }
    fn db(&self) -> Connection {
        Connection::open(self.secrets()).unwrap()
    }
    fn audit(&self) -> Connection {
        Connection::open(self.data().join("mailbridge.db")).unwrap()
    }
    fn node(&self, action: &str) {
        let reference = std::env::var_os("MAILBRIDGE_NODE_REFERENCE")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
        let output = Command::new("node")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/interop.cjs"))
            // Node resolves the reference module itself. A Windows verbatim
            // path from canonicalize is not a portable CommonJS module name.
            .arg(std::path::absolute(reference).unwrap())
            .arg(self.path())
            .arg(action)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
#[ignore = "requires Node 1.4.5 backend source and npm ci"]
fn two_way_node_1_4_5_compatibility() {
    let fixture = Fixture::new();
    fixture.node("create");
    let store = fixture.open(MASTER);
    store.init_receipts().unwrap();
    let (rows, _) = store.due(true, 1000).unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        let message = store.begin_retry(&row, 20, true).unwrap().unwrap();
        if row.id == "js-text" {
            assert!(message.is_text);
            assert_eq!(message.raw, b"text \xe2\x98\x83\r\n");
        } else if row.id == "js-surrogate" {
            assert!(message.is_text);
            assert_eq!(message.raw, "text �\r\n".as_bytes());
        } else {
            assert!(!message.is_text);
            assert_eq!(message.raw, BYTES);
        }
    }
    let context = json!({"sourceIp":"::FFFF:192.0.2.1","queueId":"rust-binary"});
    store
        .enqueue(
            "A@Example.Test",
            "B@Example.Test",
            BYTES,
            "local_mail",
            &context,
        )
        .unwrap();
    let context = json!({"sourceIp":"192.0.2.1","queueId":"rust-text"});
    store
        .enqueue_text(
            "A@Example.Test",
            "B@Example.Test",
            "text ☃\r\n",
            "arbitrary-plugin",
            &context,
        )
        .unwrap();
    let details: Value = serde_json::from_str(r#"{"c":1.0,"22":-0.0,"01":1e-7,"3":"é"}"#).unwrap();
    assert_eq!(
        js_stringify(&details),
        r#"{"3":"é","22":0,"c":1,"01":1e-7}"#
    );
    store.audit(&json!({"eventType":"filter","statusCode":422,"errorCode":"  foo  ","errorMessage":"  some \n details  ","details":details})).unwrap();
    assert_eq!(
        store.claim("object:node", "opaque").unwrap(),
        Claim::Response(422, "Rejected".into())
    );
    store.forget_rejection("object:node", "opaque").unwrap();
    let Claim::Acquired(owner) = store.claim("object:node", "opaque").unwrap() else {
        panic!("expected lease")
    };
    store.finish("object:node", &owner, 202, "Queued").unwrap();
    fixture.node("read");
}

#[test]
fn known_node_ciphertext_and_audit_hash_match() {
    let fixture = Fixture::new();
    let store = fixture.open(MASTER);
    let id = "from-node";
    // Generated with the v1.4.5 createQueueCrypto module and fixed test-only key material.
    let ciphertext=STANDARD.decode("yZj6ko2WNke4l1rhQ92wFOO8AQsZnzwxikQplt3l0X5Y9dH6ZTlyU4mEtzk8rvFt0bWbQyWze48Ac065pFK0iidfbJvVPWwcpYMo8RddNQVoxz6XMhSURGbmObUCAoOLSeKW+Jgspxqm4FTM1b2j74MZR54IStKmjFZbM/gCnvhu/V/kySGX8Hbb0y3VedqCqITUN4zILUQSOpAxJ57lbA==").unwrap();
    let filename = "from-node.eml";
    let path = fixture.data().join("queue").join(filename);
    fs::write(&path, &ciphertext).unwrap();
    fixture.db().execute("INSERT INTO queue_items(id,file_name,per_message_secret,target,created_at) VALUES(?,?,?,'local_mail','2026-03-01')",params![id,filename,"CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws="]).unwrap();
    let r = store.due(false, 0).unwrap().0.remove(0);
    let msg = store.begin_retry(&r, 20, false).unwrap().unwrap();
    assert_eq!(msg.sender, "a@example.test");
    assert_eq!(msg.raw, BYTES);
    store
        .audit(&json!({"sender":" A@EXAMPLE.TEST ","eventType":"test"}))
        .unwrap();
    let hash: String = fixture
        .audit()
        .query_row(
            "SELECT sender_hash FROM audit_events WHERE event_type='test'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        hash,
        "60e9e6ddd10ea79f7278ef019c37e8eb232ba804d4b54b4edecb76124a393b05"
    );
    let wrong = fixture.open(&STANDARD.encode([7; 32]));
    assert!(wrong.begin_retry(&r, 20, false).is_err());
    let mut corrupt = ciphertext;
    corrupt[20] ^= 1;
    fs::write(&path, corrupt).unwrap();
    assert!(store.begin_retry(&r, 20, false).is_err());
}

#[test]
fn receipts_replay_conflict_expiry_and_transient_release() {
    let fixture = Fixture::new();
    let store = fixture.open(MASTER);
    let file = fixture.data().join("delivery-receipts.db");
    assert!(!file.exists());
    store.init_receipts().unwrap();
    let Claim::Acquired(stale) = store.claim("id", "A").unwrap() else {
        panic!("expected claim")
    };
    assert_eq!(
        store.claim("id", "A").unwrap(),
        Claim::Response(503, "Delivery is already in progress".into())
    );
    assert_eq!(
        store.claim("id", "B").unwrap(),
        Claim::Response(409, "Delivery identity does not match payload".into())
    );
    let db = Connection::open(file).unwrap();
    db.execute("UPDATE delivery_receipts SET lease_until=0", [])
        .unwrap();
    let Claim::Acquired(owner) = store.claim("id", "A").unwrap() else {
        panic!("expected replacement claim")
    };
    assert!(store.finish("id", &stale, 200, "OK").is_err());
    store.release("id", &stale).unwrap();
    store.renew("id", &owner).unwrap();
    store.finish("id", &owner, 503, "Temporary").unwrap();
    for code in [400, 406, 413, 422, 202] {
        let Claim::Acquired(owner) = store.claim("id", "A").unwrap() else {
            panic!("expected claim")
        };
        store.finish("id", &owner, code, "terminal").unwrap();
        store.forget_rejection("id", "B").unwrap();
        assert_eq!(
            store.claim("id", "A").unwrap(),
            Claim::Response(code, "terminal".into())
        );
        store.forget_rejection("id", "A").unwrap();
    }
    assert_eq!(
        fixture.open(MASTER).claim("id", "A").unwrap(),
        Claim::Response(202, "terminal".into())
    );
}

#[test]
fn legacy_databases_are_migrated_and_restart_is_idempotent() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.data()).unwrap();
    let schema = "CREATE TABLE queue(id INTEGER PRIMARY KEY,sender TEXT,recipient TEXT,raw_content TEXT,target TEXT,attempts INTEGER,created_at TEXT,last_attempt TEXT)";
    let audit = fixture.audit();
    audit.execute_batch(schema).unwrap();
    audit.execute("INSERT INTO queue VALUES(1,'sender','rcpt','legacy text',NULL,4,'2020-04-01','2020-04-02')",[]).unwrap();
    let legacy = fixture.path().join("mail_queue.sqlite");
    let db = Connection::open(&legacy).unwrap();
    db.execute_batch(schema).unwrap();
    db.execute(
        "INSERT INTO queue VALUES(2,'s','r','b64:AA0K/4A=','legacy-plugin',2,'2020-04-02',NULL)",
        [],
    )
    .unwrap();
    drop(db);
    audit.execute_batch("CREATE TABLE queue_items(id TEXT PRIMARY KEY,file_name TEXT,per_message_secret TEXT,target TEXT,attempts INTEGER,created_at TEXT);
        INSERT INTO queue_items VALUES('old-row','old-row.eml','old-secret','local_mail',3,'2020-01-01');").unwrap();
    drop(audit);
    let _ = fixture.open(MASTER);
    assert!(!legacy.exists());
    let store = fixture.open(MASTER);
    let rows = store.due(true, 0).unwrap().0;
    assert_eq!(rows.len(), 3);
    assert_eq!((rows[0].id.as_str(), rows[0].attempts), ("old-row", 3));
    let text = store.begin_retry(&rows[1], 20, true).unwrap().unwrap();
    assert_eq!(
        (text.id.as_str(), text.target.as_str(), text.is_text),
        ("legacy-audit-db-1", "local_mail", true)
    );
    assert_eq!(text.raw, b"legacy text");
    let bin = store.begin_retry(&rows[2], 20, true).unwrap().unwrap();
    assert_eq!(bin.id, "legacy-legacy-db-2");
    assert_eq!(bin.raw, BYTES);
    let n: i64 = fixture
        .audit()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name IN ('queue','queue_items')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn migration_in_the_configured_secrets_database_preserves_the_live_database() {
    let fixture = Fixture::new();
    let legacy = fixture.path().join("mail_queue.sqlite");
    let db = Connection::open(&legacy).unwrap();
    db.execute_batch("CREATE TABLE queue(id INTEGER PRIMARY KEY,sender TEXT,recipient TEXT,raw_content TEXT,created_at TEXT);
        INSERT INTO queue VALUES(1,'s','r','legacy body','2020-04-01');").unwrap();
    drop(db);
    for _ in 0..2 {
        let store = Store::open(&fixture.data(), &legacy, &legacy, MASTER, 1).unwrap();
        let (rows, _) = store.due(false, 0).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "legacy-legacy-db-1");
        let message = store.begin_retry(&rows[0], 20, false).unwrap().unwrap();
        assert_eq!(message.raw, b"legacy body");
        let db = Connection::open(&legacy).unwrap();
        assert!(!db.table_exists(None, "queue").unwrap());
    }
}

#[test]
fn parking_and_drop_preserve_profiles_and_fair_scheduling() {
    let fixture = Fixture::new();
    let store = fixture.open(MASTER);
    let id = store
        .enqueue_text("s", "r", "msg", "local_mail", &json!({"attempts":3}))
        .unwrap();
    let row = store.due(true, 0).unwrap().0.remove(0);
    assert!(store.begin_retry(&row, 3, true).unwrap().is_none());
    for _ in 0..50 {
        store
            .enqueue("s", "r", BYTES, "plugin", &Value::Null)
            .unwrap();
    }
    let (active, parked) = store.due(true, 3_600_000).unwrap();
    assert_eq!(active.len(), 49);
    assert_eq!(parked.len(), 1);
    assert_eq!(parked[0].id, id);
    store
        .retry_failed(&parked[0], true, false, &json!({"statusCode":429}))
        .unwrap();
    assert!(store.due(true, 3_600_000).unwrap().1.is_empty());
    let parked = store.due(true, 0).unwrap().1.remove(0);
    assert_eq!(parked.attempts, 4);
    store
        .retry_failed(&parked, true, true, &json!({"responseCode":550}))
        .unwrap();
    assert!(store.due(true, 0).unwrap().1.is_empty());
    fixture
        .db()
        .execute(
            "UPDATE queue_items SET attempts=3 WHERE id=?",
            [&active[0].id],
        )
        .unwrap();
    let row = store.due(false, 0).unwrap().0.remove(0);
    assert!(store.begin_retry(&row, 3, false).unwrap().is_none());
    assert!(
        !fixture
            .data()
            .join("queue")
            .join(format!("{}.eml", row.id))
            .exists()
    );
    store
        .retry_delivered(
            &active[1],
            &json!({"pluginId":"my-plugin","pluginVersion":"1.2.0"}),
        )
        .unwrap();
    let count: i64 = fixture
        .db()
        .query_row("SELECT count(*) FROM queue_items", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 49);
}

#[test]
fn audit_failure_does_not_undo_a_queue_acceptance_and_chain_is_serialized() {
    let fixture = Fixture::new();
    let store = fixture.open(MASTER);
    std::thread::scope(|scope| {
        for n in 0..10 {
            let store = &store;
            scope.spawn(move || {
                store
                    .audit(&json!({"eventType":"concurrent","requestId":n.to_string()}))
                    .unwrap()
            });
        }
    });
    let db = fixture.audit();
    let mut stmt = db
        .prepare("SELECT previous_event_hmac,event_hmac FROM audit_events ORDER BY id")
        .unwrap();
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?))
        })
        .unwrap();
    let mut previous = None;
    for row in rows {
        let (pre, mac) = row.unwrap();
        assert_eq!(pre, previous);
        previous = Some(mac);
    }
    drop(stmt);
    db.execute("UPDATE audit_events SET event_timestamp='2000-01-01'", [])
        .unwrap();
    let _ = fixture.open(MASTER);
    assert_eq!(
        db.query_row("SELECT count(*) FROM audit_events", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute("DROP TABLE audit_events", []).unwrap();
    let id = store
        .enqueue_text("A", "B", "MAILBODY", "local_mail", &Value::Null)
        .unwrap();
    let path = fixture.data().join("queue").join(format!("{id}.eml"));
    assert!(
        !fs::read(&path)
            .unwrap()
            .windows(8)
            .any(|s| s == b"MAILBODY")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(store.due(false, 0).unwrap().0.len(), 1);
}

#[test]
fn interrupted_plaintext_migration_authenticates_the_existing_copy_before_deleting() {
    let fixture = Fixture::new();
    let store = fixture.open(MASTER);
    let id = "legacy-legacy-db-1";
    store
        .enqueue_text(
            "sender",
            "recipient",
            "original",
            "local_mail",
            &json!({"queueId":id}),
        )
        .unwrap();
    let old = fixture.path().join("mail_queue.sqlite");
    let source = Connection::open(&old).unwrap();
    source.execute_batch("CREATE TABLE queue(id INTEGER PRIMARY KEY, sender TEXT,recipient TEXT,raw_content TEXT,created_at TEXT);
        INSERT INTO queue VALUES(1,'sender','recipient','different','2020-04-01')").unwrap();
    let result = Store::open(&fixture.data(), &fixture.secrets(), &old, MASTER, 1);
    assert!(result.is_err());
    let remaining: String = source
        .query_row("SELECT raw_content FROM queue WHERE id=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining, "different");
    source
        .execute("UPDATE queue SET raw_content='original' WHERE id=1", [])
        .unwrap();
    drop(source);
    let recovered = fixture.open(MASTER);
    assert!(!old.exists());
    assert_eq!(recovered.due(false, 0).unwrap().0.len(), 1);
}
