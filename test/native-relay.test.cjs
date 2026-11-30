// Offline process test of native SMTP submission, plugin administration and queue files.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const http = require('node:http');
const path = require('node:path');
const { execFile, spawn } = require('node:child_process');
const { promisify } = require('node:util');
const { once } = require('node:events');
const nodemailer = require('nodemailer');
const sqlite3 = require('sqlite3');
const { all, close } = require('../lib/sqlite-helpers');
const { createQueueCrypto } = require('../lib/queue-crypto');
const { createQueueStore } = require('../lib/queue-store');

const binaryPath = process.env.MAILBRIDGE_TEST_BINARY || process.env.MAILBRIDGE_BINARY;
const execute = promisify(execFile);
const repo = path.resolve(__dirname, '..');
const recipients = ['visible@example.invalid', 'copy@example.invalid', 'blind@example.invalid'];
const sender = 'sending@example.invalid';
const raw = Buffer.concat([
  Buffer.from(['From: sending@example.invalid', 'To: visible@example.invalid', 'Cc: copy@example.invalid',
    'Reply-To: reply@example.invalid', 'Subject: Offline relay fixture', '', '.first line', ''].join('\r\n')),
  Buffer.from([0xff, 0x80, 0x20, 0x41, 0x0d, 0x0a])
]);

// npm installations protect their managed release directories. Restore permissions
// only on this test's temporary files so ordinary service accounts can remove them.
function removeFixture(root) {
  function writable(p) {
    const stat = fs.lstatSync(p);
    if (stat.isSymbolicLink()) return;
    fs.chmodSync(p, stat.mode | (stat.isDirectory() ? 0o700 : 0o600));
    if (stat.isDirectory()) for (const name of fs.readdirSync(p)) writable(path.join(p,name));
  }
  writable(root);
  fs.rmSync(root,{ recursive:true, force:true });
}

test('native operator CLI and SMTP relay persist provider outcomes for each envelope recipient', {
  skip: binaryPath ? false : 'set MAILBRIDGE_TEST_BINARY to a compiled native binary',
  timeout: 40000
}, async t => {
  const binary = path.resolve(binaryPath);
  const root = fs.mkdtempSync(path.join(os.tmpdir(),'mailbridge-native-relay-'));
  const dataDir = path.join(root,'data');
  fs.mkdirSync(dataDir);
  const secretPath = path.join(root,'secrets.db');
  const masterKey = crypto.randomBytes(32).toString('base64');
  const env = { PATH:process.env.PATH, SystemRoot:process.env.SystemRoot, NODE_PATH:path.join(repo,'node_modules'),
    DATA_DIR:dataDir, SECRETS_DB_PATH:secretPath, QUEUE_MASTER_KEY:masterKey, WEBHOOK_SECRET:'fixture-webhook',
    PORT:'0', SMTP_RELAY_PORT:'0', SMTP_RELAY_ENABLED:'true', SMTP_RELAY_ALLOW_INSECURE:'true',
    SMTP_RELAY_ALLOWED_CIDRS:'127.0.0.1/32', SMTP_RELAY_INJECT_HEADERS:'false',
    MAILBRIDGE_VERBOSE_LOGGING:'true', MAILBRIDGE_BEHAVIOR_PROFILE:'modern', MAILBRIDGE_PLUGIN_SANDBOX:'process' };
  const queueCrypto = createQueueCrypto({masterKey});
  const childOptions = {cwd:root,env,windowsHide:true};
  const cli = async (...args) => JSON.parse((await execute(binary,['plugins',...args],childOptions)).stdout);
  let child, smtp, worker, audit, secrets;
  let serviceLogs = '';
  async function stopRelay() {
    if (smtp) { smtp.close(); smtp = null; }
    if (child && child.exitCode === null && child.signalCode === null) {
      const stopped = once(child,'exit');
      child.kill();
      await stopped;
    }
    child = null;
  }
  t.after(async () => {
    await stopRelay();
    if (worker) {
      const stopped = new Promise(resolve=>worker.close(resolve));
      worker.closeAllConnections();
      await stopped;
    }
    for (const db of [audit,secrets]) if (db) await close(db);
    removeFixture(root);
  });

  async function startRelay(provider, workerUrl) {
    await stopRelay();
    child = spawn(binary,['start'],{...childOptions,env:{...env,RELAY_UPSTREAM_PROVIDER:provider,
      SMTP_RELAY_VERBOSE_LOGGING:workerUrl ? 'false' : 'true',
      ...(workerUrl ? {CLOUDFLARE_SEND_WORKER_URL:workerUrl} : {})},stdio:['ignore','pipe','pipe']});
    const relayPort = await new Promise((resolve,reject) => {
      serviceLogs = '';
      const timer = setTimeout(()=>reject(new Error('SMTP fixture readiness timed out: '+serviceLogs)),7500);
      function inspect(chunk) {
        serviceLogs += chunk;
        const match = serviceLogs.match(/SMTP relay running on port (\d+)/);
        if (match) { clearTimeout(timer); resolve(Number(match[1])); }
      }
      child.stdout.on('data',inspect);
      child.stderr.on('data',inspect);
      child.once('exit',()=>{clearTimeout(timer); reject(new Error('SMTP fixture exited: '+serviceLogs));});
      child.once('error',err=>{clearTimeout(timer); reject(err);});
    });
    smtp = nodemailer.createTransport({host:'127.0.0.1',port:relayPort,secure:false,ignoreTLS:true,connectionTimeout:3000,socketTimeout:5000});
  }
  const submit = (to=recipients, bytes=raw) => smtp.sendMail({envelope:{from:sender,to},raw:bytes});
  const events = (target,eventType) => all(audit,
    'SELECT * FROM audit_events WHERE target=? AND event_type=? ORDER BY id', [target,eventType]);
  function verifyRecipients(rows) {
    assert.equal(rows.length,recipients.length);
    assert.deepEqual(rows.map(row=>row.recipient_hash).sort(),recipients.map(to=>queueCrypto.hashAuditValue('recipient',to)).sort());
    assert.ok(rows.every(row=>row.direction === 'outbound' && row.request_id === rows[0].request_id));
  }
  async function inspectQueued(target) {
    const store = createQueueStore({db:secrets,dataDir,queueCrypto});
    const rows = await all(secrets,'SELECT * FROM queue_items WHERE target=? ORDER BY created_at,id',[target]);
    const messages = await Promise.all(rows.map(row=>store.loadQueuedMessage(row)));
    assert.deepEqual(messages.map(m=>m.recipient).sort(),[...recipients].sort());
    assert.equal(new Set(rows.map(r=>r.id)).size,recipients.length);
    for (const [i,message] of messages.entries()) {
      assert.equal(message.target,target);
      assert.equal(message.sender,sender);
      assert.deepEqual(message.rawContent,raw);
      const stored = fs.readFileSync(path.join(dataDir,'queue',rows[i].file_name));
      assert.equal(stored.includes(Buffer.from('Offline relay fixture')),false);
    }
    verifyRecipients(await events(target,'queued'));
    return messages;
  }

  // Install the same executable v1 JS fixture used by the Rust host's contract tests.
  // Its npmRunner materializes package and integrity metadata locally.
  const installer = path.join(repo,'crates/plugins/tests/fixtures/install.cjs');
  await execute(process.execPath,[installer,dataDir,'install','relay@1.0.0','provider','','100','fail-closed'],childOptions);
  const list = async () => (await cli('list')).find(row=>row.id === 'relay');
  assert.deepEqual(await list(),{id:'relay',type:'provider',version:'1.0.0',enabled:false});
  await cli('enable','relay');
  assert.equal((await list()).enabled,true);
  if (process.getuid?.() === 0 || process.geteuid?.() === 0) {
    await assert.rejects(cli('test','relay'),/health check as root/);
  } else {
    assert.deepEqual(await cli('test','relay'),{id:'relay',message:'Plugin health check passed'});
  }
  await startRelay('relay');
  assert.deepEqual((await submit()).accepted,recipients);
  audit = new sqlite3.Database(path.join(dataDir,'mailbridge.db'));
  secrets = new sqlite3.Database(secretPath);
  assert.match(serviceLogs,/\[SMTP->relay\] MAIL FROM accepted/);
  assert.match(serviceLogs,/\[SMTP->relay\] RCPT accepted/);
  assert.match(serviceLogs,/Received message from local relay client/);
  assert.doesNotMatch(serviceLogs,/Offline relay fixture/);
  const delivered = await events('relay','delivered');
  verifyRecipients(delivered);
  for (const row of delivered) {
    assert.equal(row.status_code,'202');
    assert.equal(row.outcome,'delivered');
    const details = JSON.parse(row.details_json);
    assert.equal(details.pluginId,'relay');
    assert.equal(details.pluginVersion,'1.0.0');
  }
  await cli('disable','relay');
  assert.equal((await list()).enabled,false);
  assert.deepEqual((await submit()).accepted,recipients);
  await inspectQueued('relay');
  await cli('enable','relay');
  assert.equal((await list()).enabled,true);

  let status = 422;
  const calls = [];
  worker = http.createServer(async (request,response) => {
    const chunks=[];
    for await (const chunk of request) chunks.push(chunk);
    calls.push({url:request.url,secret:request.headers['x-webhook-secret'],payload:JSON.parse(Buffer.concat(chunks))});
    response.writeHead(status,{'Content-Type':'application/json'}).end(JSON.stringify(status===200 ? {messageId:'fixture-id'} : {error:'fixture rejection'}));
  });
  worker.listen(0,'127.0.0.1');
  await once(worker,'listening');
  await startRelay('cloudflare',`http://127.0.0.1:${worker.address().port}/api/send/email`);
  await assert.rejects(submit(),e=>e.responseCode===550);
  const refused = await events('cloudflare','delivery_failed');
  verifyRecipients(refused);
  assert.ok(refused.every(row=>row.status_code==='422' && row.outcome==='permanent_failure'));
  assert.deepEqual(await all(secrets,"SELECT id FROM queue_items WHERE target='cloudflare'"),[]);
  status=503;
  assert.deepEqual((await submit()).accepted,recipients);
  const retry = await inspectQueued('cloudflare');
  // Exercise the same per-recipient envelopes and decrypted bytes as scheduled retries.
  // The production scheduler runs every five minutes; its timer is independent of SMTP.
  status=200;
  for (const message of retry) {
    await submit([message.recipient],message.rawContent);
    const call = calls.at(-1);
    assert.equal(call.url,'/api/send/email');
    assert.equal(call.secret,'fixture-webhook');
    const key = ['to','cc','bcc'][recipients.indexOf(message.recipient)];
    assert.deepEqual(Object.fromEntries(['to','cc','bcc'].filter(k=>call.payload[k]).map(k=>[k,call.payload[k]])),{[key]:[message.recipient]});
    assert.equal(call.payload.replyTo,'reply@example.invalid');
  }
  assert.match(serviceLogs,/Prepared Worker Email Service payload/);
  assert.doesNotMatch(serviceLogs,/Received message from local relay client/);
});
