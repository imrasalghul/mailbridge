// Roll a synthetic installation forward to Rust and back to the v1.4.5 Node
// server using the same key, SQLite databases, and encrypted message directory.
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn, execFile } = require('node:child_process');
const { createHash, randomBytes, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const { SMTPServer } = require('smtp-server');
const sqlite3 = require('sqlite3');
const { encryptPayloadWithPublicKey } = require('../lib/inbound-message-crypto');
const { createQueueCrypto } = require('../lib/queue-crypto');
const { createQueueStore } = require('../lib/queue-store');
const { get, all, close, run } = require('../lib/sqlite-helpers');

const repo = path.resolve(__dirname, '..');
const nativeBinary = process.env.MAILBRIDGE_TEST_BINARY || process.env.MAILBRIDGE_BINARY;
const execute = promisify(execFile);
const binarySuffix = process.platform === 'win32' ? '.exe' : '';

function rendezvous() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

// Use the Node HTTP client so GET bodies and genuinely repeated header fields
// reach each backend exactly as specified.
async function readOnlyContracts(base, secret) {
  const {request} = require('node:http');
  const zlib = require('node:zlib');
  const health = '/health', status = '/api/plugins/status', email = '/api/webhook/email';
  const recovery = email + '/recovery';
  const json = {'content-type':'application/json','x-webhook-secret':secret};
  const payload = JSON.stringify({from:'',to:'recipient@example.test',raw:'fixture'});
  function query(method, pathname, headers = {}, body) {
    return new Promise((resolve, reject) => {
      const req = request(new URL(pathname,base), {method,headers}, res => {
        const chunks=[];
        res.on('data',chunk=>chunks.push(chunk));
        res.on('end',()=>resolve({
          status:res.statusCode, body:Buffer.concat(chunks).toString(),
          headers:Object.fromEntries(['content-type','etag','cache-control','allow','x-content-type-options','x-mailbridge-delivery-receipts']
            .map(key=>[key,res.headers[key] ?? null]))
        }));
      });
      req.on('error',reject);
      req.end(body);
    });
  }
  const get = await query('GET',health);
  const specs = [
    ['GET','/hEALTh/'], ['GET',health+'//'], ['GET',health+'?scope=inbound&scope=all'],
    ['GET',health+'?scope=inbound'], ['HEAD',health], ['GET',status], ['GET',status,{'x-webhook-secret':secret}],
    ['GET',health,{'if-none-match':get.headers.etag}],
    ['GET',health,{'if-none-match':get.headers.etag,'cache-control':'no-cache'}],
    ['DELETE',health], ['OPTIONS','/HEALTH/'], ['OPTIONS',recovery], ['GET','/unknown%20resource?a=b'],
    ['POST','/API/WebhOok/Email/RecOvery/',json,payload],
    ['POST',email,{...json,'x-webhook-secret':[secret,secret]},'{}'],
    ['POST',recovery,{...json,'x-mailbridge-delivery-id':['a'.repeat(300),'b'.repeat(300)]},payload],
    ['POST',email,{...json,'content-type':'application/json; charset=iso-8859-1'},'{}'],
    ['POST',email,{...json,'content-type':'application/json; charset=utf-16le'},Buffer.from('{}','utf16le')],
    ['POST',email,{...json,'content-type':'application/json; charset=utf-7'},'+AHs-+AH0-'],
    ['POST',health,json,'invalid'], ['GET',health,{...json,'content-length':'3'},'bad'],
    ['POST',email,{...json,'content-encoding':'unsupported'},'{}'],
    ['POST',email,{...json,'content-type':'text/plain','content-encoding':'unsupported'},'skipped'],
    ['POST',email,{...json,'content-encoding':'gzip'},'broken compressed body'],
    ['POST',recovery,{...json,'content-encoding':'GZip'},zlib.gzipSync(payload)],
    ['POST',recovery,{...json,'content-encoding':'deflate'},zlib.deflateSync(payload)],
    ['POST',recovery,{...json,'content-encoding':'br'},zlib.brotliCompressSync(payload)]
  ];
  if (zlib.zstdCompressSync) specs.push(['POST',recovery,{...json,'content-encoding':'zstd'},zlib.zstdCompressSync(payload)]);
  const results = [];
  for (const [method, pathname, headers, body] of specs) {
    results.push({method, pathname, result: await query(method, pathname, headers, body)});
  }
  return results;
}

test('Node → Rust → Node preserves encrypted mail, receipts and concurrent recovery', {
  skip: nativeBinary ? false : 'set MAILBRIDGE_TEST_BINARY to the compiled native binary',
  timeout: 45000
}, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mailbridge-upgrade-'));
  const dataDir = path.join(root, 'data');
  const secretsDbPath = path.join(root, 'secrets.db');
  const keyPath = path.join(root, 'fixture.pem');
  const binary = path.join(root, 'mailbridge' + binarySuffix);
  const masterKey = randomBytes(32).toString('base64');
  const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  fs.writeFileSync(keyPath, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.mkdirSync(dataDir);
  fs.writeFileSync(path.join(dataDir, 'plugins.lock.json'), JSON.stringify({ apiVersion: 1, plugins: {} }));
  fs.copyFileSync(nativeBinary, binary);
  fs.chmodSync(binary, 0o700);
  fs.copyFileSync(path.join(repo, 'test-support', 'server-1.4.5.cjs'), path.join(root, 'server.js'));
  fs.cpSync(path.join(repo, 'lib'), path.join(root, 'lib'), { recursive: true });
  fs.cpSync(path.join(repo, 'scripts'), path.join(root, 'scripts'), { recursive: true });
  fs.copyFileSync(path.join(repo, 'package.json'), path.join(root, 'package.json'));

  let rejectRecipient = 0;
  let smtpRecipients = 0;
  let gate;
  const delivered = [];
  const smtp = new SMTPServer({
    disabledCommands: ['AUTH', 'STARTTLS'],
    onRcptTo(address, session, done) {
      smtpRecipients++;
      const error = rejectRecipient ? Object.assign(new Error('Fixture rejection'), { responseCode: rejectRecipient }) : null;
      done(error);
    },
    onData(stream, session, done) {
      const chunks = [];
      stream.on('data', chunk => chunks.push(chunk));
      stream.on('end', async () => {
        const current = gate;
        if (current) {
          current.arrived.resolve();
          await current.resume.promise;
        }
        delivered.push(Buffer.concat(chunks));
        done();
      });
    }
  });
  await new Promise(resolve => smtp.listen(0, '127.0.0.1', resolve));
  const spamd = net.createServer(socket => {
    socket.resume();
    socket.on('end', () => socket.end('SPAMD/1.5 0 EX_OK\r\nSpam: False ; -1.0 / 5.0\r\n\r\n'));
  });
  spamd.listen(0, '127.0.0.1');
  await once(spamd, 'listening');
  const secret = 'test$LITERAL/only';
  fs.writeFileSync(path.join(root, '.env'), 'WEBHOOK_SECRET="test$LITERAL/only"\n');
  const env = {
    PATH: process.env.PATH,
    NODE_PATH: path.join(repo, 'node_modules'),
    ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
    DATA_DIR: dataDir, SECRETS_DB_PATH: secretsDbPath,
    QUEUE_MASTER_KEY: masterKey, MAILBRIDGE_PRIVATE_KEY_PATH: keyPath,
    MAILBRIDGE_BEHAVIOR_PROFILE: 'modern', PORT: '0',
    LOCAL_MAIL_HOST: '127.0.0.1', LOCAL_MAIL_REQUIRE_TLS: 'false', LOCAL_MAIL_PORT: String(smtp.server.address().port),
    SMTP_RELAY_ENABLED: 'false', SPAMD_HOST: '127.0.0.1', SPAMD_PORT: String(spamd.address().port)
  };

  let child, base;
  async function stop(signal = 'SIGTERM') {
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    const closed = once(child, 'exit');
    child.kill(signal);
    const [code, killedBy] = await closed;
    if (signal === 'SIGKILL' && process.platform !== 'win32') {
      assert.equal(killedBy, 'SIGKILL');
    } else if (process.platform !== 'win32') {
      assert.equal(killedBy,null,'the backend ran its shutdown handler');
      assert.equal(code,0);
    }
    child = undefined;
  }
  t.after(async () => {
    gate?.resume.resolve();
    await stop();
    await Promise.all([new Promise(done => smtp.close(done)), new Promise(done => spamd.close(done))]);
    fs.rmSync(root, { recursive: true, force: true });
  });

  async function start(native) {
    child = spawn(native ? binary : process.execPath, native ? ['start'] : ['server.js'], {
      env, cwd: root, stdio: ['ignore','pipe','pipe']
    });
    let logs = '';
    const port = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Fixture backend readiness timed out: ' + logs)), 10000);
      const onData = chunk => {
        logs += chunk;
        const match = logs.match(/HTTP listener running on port (\d+)/);
        if (match) { clearTimeout(timer); resolve(match[1]); }
      };
      child.stdout.on('data', onData);
      child.stderr.on('data', onData);
      child.once('exit', () => { clearTimeout(timer); reject(new Error('Fixture backend exited before readiness: '+logs)); });
      child.once('error', e => { clearTimeout(timer); reject(e); });
    });
    base = 'http://127.0.0.1:' + port + '/api/webhook/email';
  }
  const bodyBytes = Buffer.from([0xff,0,0x80,0x20,0x41,0x0d,0x0a,0x2e,0x42,0x0d,0x0a]);
  const raw = Buffer.concat([Buffer.from('From: User <user@example.test>\r\nTo: rcpt@example.test\r\nSubject: octets\r\nContent-Transfer-Encoding: binary\r\n\r\n'),bodyBytes]);
  function checkBody(message) {
    const sep = message.indexOf('\r\n\r\n');
    assert.ok(sep > 0);
    assert.deepEqual(message.subarray(sep + 4, sep + 4 + bodyBytes.length), bodyBytes);
  }
  async function encrypted() {
    return { encryptedPayload: await encryptPayloadWithPublicKey({
      publicKeyPem: keys.publicKey.export({type:'spki',format:'pem'}),
      payload: { from:'user@example.test', to:'rcpt@example.test', rawBase64:raw.toString('base64') }
    }) };
  }
  async function post(message, id, recovery=false) {
    const resp = await fetch(base+(recovery ? '/recovery' : ''), {method:'POST',headers:{
      'Content-Type':'application/json','X-Webhook-Secret':secret,'X-Mailbridge-Delivery-Id':id
    },body:JSON.stringify(message),signal:AbortSignal.timeout(8000)});
    const text = await resp.text();
    if (recovery && resp.ok) assert.equal(resp.headers.get('x-mailbridge-delivery-receipts'),'active');
    return [resp.status,text];
  }
  const cli = (...args) => execute(binary,['queue',...args],{cwd:root,env:{...env,QUEUE_MASTER_KEY:''}});
  async function inspectQueue() {
    const db = new sqlite3.Database(secretsDbPath);
    try {
      const store=createQueueStore({db,dataDir,queueCrypto:createQueueCrypto({masterKey})});
      const rows=await all(db,'SELECT * FROM queue_items ORDER BY created_at');
      for (const row of rows) {
        const message=await store.loadQueuedMessage(row);
        assert.ok(Buffer.isBuffer(message.rawContent));
        checkBody(message.rawContent);
        assert.equal(message.sender,'user@example.test');
      }
      return rows.map(r=>r.id);
    } finally { await close(db); }
  }

  async function receiptFailure() {
    const db = new sqlite3.Database(path.join(dataDir,'delivery-receipts.db'));
    const id = 'writefail/' + randomBytes(16).toString('hex');
    try {
      await run(db, "CREATE TRIGGER fail_receipt BEFORE UPDATE OF status_code ON delivery_receipts WHEN NEW.id LIKE 'object:writefail/%' BEGIN SELECT RAISE(FAIL, 'synthetic receipt write failure'); END");
      // A terminal parser result exercises the post-delivery receipt update without sending mail.
      const invalid = {encryptedPayload:{version:'bad',algorithm:'bad',wrappedKey:'x',iv:'x',ciphertext:'x'}};
      for (const [capability, expectedText] of [[null,'Mail processing temporarily unavailable'],['active','Delivery is already in progress']]) {
        const response = await fetch(base+'/recovery', {method:'POST',headers:{'content-type':'application/json','x-webhook-secret':secret,'x-mailbridge-delivery-id':id},body:JSON.stringify(invalid)});
        assert.equal(response.status,503);
        assert.equal(response.headers.get('x-mailbridge-delivery-receipts'),capability);
        assert.equal(await response.text(),expectedText);
      }
    } finally {
      await run(db,'DROP TRIGGER IF EXISTS fail_receipt');
      await close(db);
    }
  }

  async function edgeCaseReceipt() {
    // JSON.parse accepts lone UTF-16 escapes and converts overflowing numbers
    // to Infinity. The receipt hashes JSON.stringify, which emits null for Infinity.
    const encoded = String.raw`{"encryptedPayload":{"version":"bad","algorithm":"bad","wrappedKey":"x","iv":"x","ciphertext":"x"},"metadata":{"12":-0.0,"3":1.2500,"001":9223372036854775810,"str":"\ud800\n\u2028\ud83d\ude00","\udfff":[1e400,-1e400,1e-7]}}`;
    const response = await fetch(base+'/recovery', {method:'POST',headers:{'content-type':'application/json','x-webhook-secret':secret,'x-mailbridge-delivery-id':'inbound/edge-json'},body:encoded});
    assert.equal(response.status,400);
    assert.equal(await response.text(),'Invalid encrypted payload');
    assert.equal(response.headers.get('x-mailbridge-delivery-receipts'),'active');
    const db = new sqlite3.Database(path.join(dataDir,'delivery-receipts.db'));
    try {
      const row = await get(db, 'SELECT fingerprint FROM delivery_receipts WHERE id=?', ['object:inbound/edge-json']);
      const expected = require('node:crypto').createHash('sha256').update(JSON.stringify(JSON.parse(encoded))).digest('hex');
      assert.equal(row.fingerprint,expected);
    } finally { await close(db); }
  }

  // Existing installation accepts a queue write and saves a successful receipt.
  const queuedByNode = await encrypted(), acceptedByNode = await encrypted();
  await start(false);
  const nodeContracts = await readOnlyContracts(base, secret);
  await receiptFailure();
  await edgeCaseReceipt();
  rejectRecipient=451;
  assert.deepEqual(await post(queuedByNode,'inbound/node-queued'),[202,'Queued for later delivery']);
  rejectRecipient=0;
  assert.deepEqual(await post(acceptedByNode,'inbound/node-delivered'),[200,'OK']);
  assert.equal(delivered.length,1);checkBody(delivered[0]);
  await stop();
  const [oldId] = await inspectQueue();assert.ok(oldId);
  const existingDb = new sqlite3.Database(secretsDbPath);
  try {
    const store=createQueueStore({db:existingDb,dataDir});
    await store.parkQueueItem(oldId,'permanent_failure');
  } finally {await close(existingDb);}

  // The Rust service resumes both outcomes without another SMTP handoff.
  await start(true);
  const nativeContracts = await readOnlyContracts(base, secret);
  await receiptFailure();
  await edgeCaseReceipt();
  for (let i=0;i<nodeContracts.length;i++) assert.deepEqual(nativeContracts[i], nodeContracts[i]);
  assert.deepEqual(await post(queuedByNode,'inbound/node-queued',true),[202,'Queued for later delivery']);
  assert.deepEqual(await post(acceptedByNode,'inbound/node-delivered',true),[200,'OK']);
  assert.equal(delivered.length,1);
  const entry=JSON.parse((await cli('list')).stdout);
  assert.equal(entry.id,oldId); assert.equal(entry.status,'parked (waiting for you)');
  assert.equal(JSON.parse((await cli('retry',oldId)).stdout).status,'queued');
  await assert.rejects(cli('delete',oldId));

  // While SMTP is waiting, matching requests join and a different fingerprint conflicts.
  const shared = await encrypted();
  gate = {arrived:rendezvous(),resume:rendezvous()};
  const original = post(shared,'inbound/concurrent');
  const arrived = await Promise.race([gate.arrived.promise.then(()=>true),original.then(()=>false)]);
  assert.ok(arrived,'original webhook must reach SMTP');
  const same = post(shared,'inbound/concurrent',true);
  const alias = post(shared,'inbound/alias',true);
  try {
    assert.deepEqual(await post(await encrypted(),'inbound/concurrent'),[409,'Delivery identity does not match payload']);
  } finally {gate.resume.resolve();gate=undefined;}
  assert.deepEqual(await Promise.all([original,same,alias]),Array(3).fill([200,'OK']));
  assert.equal(delivered.length,2);checkBody(delivered[1]);

  // An operator retries a failed object after correcting its delivery failure.
  const failed = await encrypted();
  rejectRecipient=550;
  assert.deepEqual(await post(failed,'inbound/refused'),[422,'Permanently rejected by local mail server']);
  assert.deepEqual(await post(failed,'failed/copy',true),[422,'Permanently rejected by local mail server']);
  rejectRecipient=0;
  assert.deepEqual(await post(failed,'failed/copy',true),[200,'OK']);
  assert.deepEqual(await post(failed,'failed/copy',true),[200,'OK']);
  assert.equal(delivered.length,3);checkBody(delivered[2]);
  const queuedByRust=await encrypted();
  rejectRecipient=451;
  assert.deepEqual(await post(queuedByRust,'inbound/rust-queued'),[202,'Queued for later delivery']);
  await stop(process.platform === 'win32' ? 'SIGTERM' : 'SIGINT');

  // Roll back to Node. Its queue reader decrypts both generations and both
  // HTTP receipt identities replay, including one that the operator recovered.
  const both=await inspectQueue();assert.equal(both.length,2);assert.ok(both.includes(oldId));
  rejectRecipient=0;
  await start(false);
  assert.deepEqual(await post(queuedByRust,'inbound/rust-queued',true),[202,'Queued for later delivery']);
  assert.deepEqual(await post(failed,'failed/copy',true),[200,'OK']);
  assert.deepEqual(await post(shared,'inbound/concurrent',true),[200,'OK']);
  assert.equal(delivered.length,3);
  const db=new sqlite3.Database(secretsDbPath);
  try{
    assert.equal((await get(db,'SELECT attempts FROM queue_items WHERE id=?',[oldId])).attempts,0);
  }finally{await close(db);}
  assert.deepEqual(JSON.parse((await cli('delete',oldId,'--yes')).stdout),{id:oldId,status:'deleted'});
  assert.equal((await inspectQueue()).length,1);

  await t.test('crash after SMTP acceptance and before receipt commit is recoverable at least once', async () => {
    await stop();
    await start(true);
    const message = await encrypted();
    const id = 'inbound/crash-after-accept';
    const fingerprint = createHash('sha256').update(JSON.stringify(message)).digest('hex');
    const identities = ['object:' + id, 'encrypted:' + fingerprint];
    const receipts = new sqlite3.Database(path.join(dataDir, 'delivery-receipts.db'));
    const audit = new sqlite3.Database(path.join(dataDir, 'mailbridge.db'));
    const before = delivered.length;
    const pending = () => all(receipts,
      'SELECT status_code FROM delivery_receipts WHERE id IN (?, ?)', identities);
    try {
      const latest = await get(audit, 'SELECT max(id) AS id FROM audit_events');
      gate = { arrived: rendezvous(), resume: rendezvous() };
      const sending = post(message, id, true).then(() => 'response', () => 'disconnected');
      assert.equal(await Promise.race([gate.arrived.promise.then(() => 'smtp'), sending]), 'smtp');
      // The peer has the bytes. Block ONLY the receipt database so the gateway
      // can still receive the final SMTP 250 and record its delivery audit.
      await run(receipts, 'BEGIN IMMEDIATE');
      try {
        gate.resume.resolve();
        gate = undefined;
        const deadline = Date.now() + 4000;
        while (!await get(audit, "SELECT id FROM audit_events WHERE id > ? AND event_type = 'delivered'", [latest.id])) {
          assert.ok(Date.now() < deadline, 'the gateway must observe the final SMTP acknowledgement');
          await new Promise(resolve => setTimeout(resolve, 10));
        }
        assert.equal(delivered.length, before + 1);
        assert.deepEqual(await pending(), [{status_code: null}, {status_code: null}]);
        await stop('SIGKILL');
        assert.equal(await sending, 'disconnected');
      } finally {
        await run(receipts, 'ROLLBACK');
      }
      await start(true);
      assert.deepEqual(await post(message, id, true), [503, 'Delivery is already in progress']);
      assert.equal(delivered.length, before + 1);
      // Advance just these two persisted deadlines past their five-minute lease.
      const expired = await run(receipts,
        'UPDATE delivery_receipts SET lease_until = 0 WHERE id IN (?, ?) AND status_code IS NULL', identities);
      assert.equal(expired.changes, 2);
      assert.deepEqual(await post(message, id, true), [200, 'OK']);
      assert.equal(delivered.length, before + 2);
      for (const copy of delivered.slice(before)) checkBody(copy);
      assert.deepEqual(await pending(), [{status_code: 200}, {status_code: 200}]);
      await stop('SIGKILL');
      await start(true);
      assert.deepEqual(await post(message, id, true), [200, 'OK']);
      assert.equal(delivered.length, before + 2, 'durable terminal receipts suppress subsequent replays');
    } finally {
      gate?.resume.resolve();
      gate = undefined;
      await Promise.all([close(receipts), close(audit)]);
    }
  });

  await t.test('a committed inbound queue handoff survives a failed receipt write and restart', async () => {
    const receipts = new sqlite3.Database(path.join(dataDir, 'delivery-receipts.db'));
    const queue = new sqlite3.Database(secretsDbPath);
    const queueIds = async () => (await all(queue, 'SELECT id FROM queue_items ORDER BY id')).map(row => row.id);
    try {
      for (const encryptedInput of [true, false]) {
        const id = 'inbound/queue-receipt-' + encryptedInput;
        const message = encryptedInput ? await encrypted() : {
          from: 'user@example.test', to: 'rcpt@example.test', raw: 'Subject: queue receipt\r\n\r\nfixture'
        };
        const originalIds = await queueIds();
        rejectRecipient = 451;
        await run(receipts, `CREATE TRIGGER fail_queued_receipt BEFORE UPDATE OF status_code ON delivery_receipts
          WHEN NEW.status_code = 202 BEGIN SELECT RAISE(FAIL, 'synthetic receipt write failure'); END`);
        try {
          assert.equal((await post(message, id, encryptedInput))[0], 503);
        } finally {
          await run(receipts, 'DROP TRIGGER fail_queued_receipt');
        }
        const newIds = (await queueIds()).filter(value => !originalIds.includes(value));
        assert.equal(newIds.length, 1, 'the queue committed before the receipt write failed');
        await stop('SIGKILL');
        // Emptying the queue must not erase an already accepted handoff.
        if (!encryptedInput) await cli('delete', newIds[0], '--yes');
        const retained = await queueIds();
        const fingerprint = createHash('sha256').update(JSON.stringify(message)).digest('hex');
        const expired = await run(receipts,
          'UPDATE delivery_receipts SET lease_until = 0 WHERE id IN (?, ?) AND status_code IS NULL',
          ['object:' + id, 'encrypted:' + fingerprint]);
        assert.ok(expired.changes >= 1);
        rejectRecipient = 0;
        await start(true);
        const attempts = smtpRecipients;
        const replayId = encryptedInput ? id + '-alias' : id;
        assert.deepEqual(await post(message, replayId, encryptedInput), [202, 'Queued for later delivery']);
        assert.equal(smtpRecipients, attempts, 'a saved queue handoff bypasses SMTP even when the target is healthy');
        assert.deepEqual(await queueIds(), retained);
        if (!encryptedInput) {
          assert.deepEqual(await post(message, id + '-distinct'), [200, 'OK']);
          assert.equal(smtpRecipients, attempts + 1, 'separate plaintext object IDs are independent');
        }
      }
    } finally {
      rejectRecipient = 0;
      await Promise.all([close(receipts), close(queue)]);
    }
  });
});
