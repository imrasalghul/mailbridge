// A multi-recipient SMTP transaction has one final DATA response. Exercise the real
// relay and read its corresponding encrypted files with the v1.4.5 queue reader.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { randomBytes } = require('node:crypto');
const { setTimeout: wait } = require('node:timers/promises');
const nodemailer = require('nodemailer');
const sqlite = require('sqlite3');
const { all, run, close } = require('../lib/sqlite-helpers');
const { createQueueCrypto } = require('../lib/queue-crypto');
const { createQueueStore } = require('../lib/queue-store');

const binary = process.env.MAILBRIDGE_TEST_BINARY;

test('SMTP retries the whole recipient set after the second queue insert fails', {
  skip: !binary, timeout: 20000,
}, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mailbridge-queue-accept-'));
  const app = path.join(root, path.basename(binary));
  fs.copyFileSync(binary, app);
  fs.mkdirSync(path.join(root, 'lib'));
  fs.writeFileSync(path.join(root, 'lib/plugin-snapshot.js'), '// isolated application directory\n');
  const dataDir = path.join(root, 'data');
  const secrets = path.join(root, 'secrets.db');
  const queueFiles = () => fs.readdirSync(path.join(dataDir,'queue'))
    .filter(name => name !== '.mailbridge-relay-stage.lock' && name !== '.mailbridge-drain.lock').sort();
  const masterKey = randomBytes(32).toString('base64');
  let child;
  async function start(queueDb = secrets) {
    child = spawn(app, ['start'], {cwd:root, stdio:['ignore','pipe','pipe'], env:{
      PATH:process.env.PATH, SystemRoot:process.env.SystemRoot, DATA_DIR:dataDir, SECRETS_DB_PATH:queueDb,
      QUEUE_MASTER_KEY:masterKey, PORT:'0', SMTP_RELAY_PORT:'0', SMTP_RELAY_ENABLED:'true',
      SMTP_RELAY_ALLOW_INSECURE:'true', RELAY_UPSTREAM_PROVIDER:'cloudflare',
      // An unconfigured Worker is a temporary upstream failure, with no external request.
    }});
    return new Promise((resolve, reject) => {
      let log = '';
      const parsed = chunk => {
        log += chunk.toString();
        const match = log.match(/SMTP relay running on port (\d+)/);
        if (match) resolve(Number(match[1]));
      };
      child.stdout.on('data', parsed); child.stderr.on('data', parsed);
      child.once('exit', () => reject(Error('Relay stopped: '+log)));
      child.once('error', reject);
    });
  }
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exit = once(child, 'exit'); child.kill(); await exit;
    }
    fs.rmSync(root,{recursive:true,force:true});
  });
  const port = await start();
  const db = new sqlite.Database(secrets);
  const audit = new sqlite.Database(path.join(dataDir,'mailbridge.db'));
  const transport = nodemailer.createTransport({host:'127.0.0.1',port,ignoreTLS:true});
  try {
    const to = ['first@example.test','second@example.test'];
    const raw = Buffer.from('From: sender@example.test\r\nSubject: queue test\r\n\r\nSynthetic delivery\r\n');
    const submit = () => transport.sendMail({envelope:{from:'sender@example.test',to},raw});
    await run(db, `CREATE TRIGGER fail_second BEFORE INSERT ON queue_items WHEN (SELECT COUNT(*) FROM queue_items) = 1
      BEGIN SELECT RAISE(ABORT, 'synthetic second insert failure'); END`);
    const failed = await submit().catch(error => error);
    assert.deepEqual({status:failed.responseCode, rows:(await all(db,'SELECT id FROM queue_items')).length,
      files:queueFiles(), audit:(await all(audit,"SELECT id FROM audit_events WHERE event_type='queued'")).length},
      {status:450,rows:0,files:[],audit:0});
    await run(db, 'DROP TRIGGER fail_second');
    const accepted = await submit();
    assert.deepEqual(accepted.accepted, to);
    assert.match(accepted.response,/^250 /);
    const rows = await all(db,'SELECT * FROM queue_items ORDER BY rowid');
    assert.deepEqual(queueFiles(), rows.map(r=>r.file_name).sort());
    const reader = createQueueStore({db,dataDir,queueCrypto:createQueueCrypto({masterKey})});
    const messages = await Promise.all(rows.map(row => reader.loadQueuedMessage(row)));
    assert.deepEqual(messages.map(m=>m.recipient),to);
    for (const message of messages) assert.deepEqual(message.rawContent, raw);
    assert.equal((await all(audit,"SELECT id FROM audit_events WHERE event_type='queued'")).length,2);

    // Wait for staging to start, then kill the writer before it can commit this
    // larger recipient set. The batch record and partial files survive the crash.
    const more = Array.from({length: 32}, (_, n) => 'bulk'+n+'@example.test');
    const interrupted = transport.sendMail({envelope:{from:'sender@example.test',to:more},
      raw:Buffer.concat([raw, Buffer.alloc(512 * 1024, 97)])}).catch(error => error);
    const deadline = Date.now() + 10000;
    while (queueFiles().length === rows.length) {
      assert.ok(Date.now() < deadline, 'relay never staged ciphertext');
      await wait(5);
    }
    const stopped = once(child, 'exit');
    child.kill('SIGKILL');
    await stopped;
    assert.ok((await interrupted) instanceof Error);
    assert.equal((await all(db,'SELECT id FROM relay_enqueue_batches')).length,1);
    const crashedFiles = queueFiles();
    await start(path.join(root, 'other-secrets.db'));
    assert.deepEqual(queueFiles(), crashedFiles);
    const otherStopped = once(child, 'exit');
    child.kill();
    await otherStopped;
    await start();
    assert.equal((await all(db,'SELECT id FROM relay_enqueue_batches')).length,0);
    assert.deepEqual(await all(db,'SELECT * FROM queue_items ORDER BY rowid'), rows);
    assert.deepEqual(queueFiles(), rows.map(r=>r.file_name).sort());
  } finally {
    transport.close(); await close(audit); await close(db);
  }
});
