// Hold a real delivery on the loopback Worker endpoint while a second Rust process
// performs a full drain of the same SQLite queue. Both run the production drain once.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const sqlite = require('sqlite3');
const { createQueueStore } = require('../lib/queue-store');
const { createQueueCrypto } = require('../lib/queue-crypto');
const { createAuditLogStore } = require('../lib/audit-log-store');
const { all, close } = require('../lib/sqlite-helpers');

async function runFixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mailbridge-queue-workers-'));
  const dataDir = path.join(root,'data');
  fs.mkdirSync(dataDir);
  const dbPath = path.join(root, 'secrets.db');
  const masterKey = randomBytes(32).toString('base64');
  const queueCrypto = createQueueCrypto({masterKey});
  const db = new sqlite.Database(dbPath);
  const auditStore = createAuditLogStore({dbPath:path.join(dataDir,'mailbridge.db'), queueCrypto});
  const store = createQueueStore({db,dataDir,queueCrypto,auditStore});
  const children = new Set();
  const calls = [];
  let gate;
  const upstream = http.createServer(async (req,res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    calls.push(JSON.parse(Buffer.concat(chunks)));
    if (gate && !gate.held) {
      gate.held = true;
      gate.arrival.resolve();
      await gate.release.promise;
    }
    res.writeHead(200, {'Content-Type':'application/json'});
    res.end('{"messageId":"fixture"}');
  });
  function worker(daemon = false) {
    const child = spawn(process.argv[2], ['--exact','bridge::queue_tests::isolated_queue_worker','--nocapture'], {
      cwd:root, env:{PATH:process.env.PATH,SystemRoot:process.env.SystemRoot,
        QUEUE_MASTER_KEY:masterKey,DATA_DIR:dataDir,SECRETS_DB_PATH:dbPath,MAILBRIDGE_DRAIN_TEST_FIXTURE:root,
        CLOUDFLARE_SEND_WORKER_URL:`http://127.0.0.1:${upstream.address().port}/api/send/email`,
        ...(daemon ? {MAILBRIDGE_DRAIN_TEST_DAEMON:'1'} : {}), PORT:'0',
        WEBHOOK_SECRET:'fixture',MAILBRIDGE_VERBOSE_LOGGING:'true'}, stdio:['ignore','pipe','pipe'],
    });
    children.add(child);
    let log = '';
    const stopping = Promise.withResolvers();
    child.stdout.on('data', chunk => { log += chunk; if (log.includes('[Queue] Stopping queue worker')) stopping.resolve(); });
    child.stderr.on('data', chunk => { log += chunk; });
    const done = once(child,'exit').then(([code,signal]) => {
      children.delete(child);
      return {code,signal,log};
    });
    return {child,done,stopping:stopping.promise};
  }
  async function expectSuccess(worker) {
    const result = await worker.done;
    assert.equal(result.code,0,result.log);
    assert.match(result.log,/1 passed/);
  }
  const timer = setTimeout(() => {
    for (const child of children) child.kill('SIGKILL');
    console.error('Timed out waiting for overlapping queue workers');
    process.exit(1);
  },30000);
  try {
    await auditStore.init();
    await store.init();
    upstream.listen(0,'127.0.0.1'); await once(upstream,'listening');
    for (const killOwner of [false,true]) {
      const priorCalls = calls.length;
      gate = { arrival:Promise.withResolvers(), release:Promise.withResolvers(), held:false };
      const id = await store.addToQueue('sender@example.test','recipient@example.test',Buffer.from('Subject: fixture\r\n\r\nMail\r\n'),'cloudflare');
      const owner = worker();
      await Promise.race([gate.arrival.promise,owner.done.then(r=>{throw Error('Owner exited before handoff: '+r.log);})]);
      await expectSuccess(worker());  // Must finish while the original request is still held.
      assert.equal(calls.length-priorCalls,1,'competing process also submitted the queued mail');
      assert.equal((await all(db,'SELECT id FROM queue_items WHERE id=?',[id])).length,1);
      if (killOwner) {
        // No successful upstream response exists yet. Watch the OS release the drain lock.
        owner.child.kill('SIGKILL');
        await owner.done;
        gate.release.resolve();
        await expectSuccess(worker());
        assert.equal(calls.length-priorCalls,2);
      } else {
        gate.release.resolve();
        await expectSuccess(owner);
        await expectSuccess(worker());
        assert.equal(calls.length-priorCalls,1);
      }
      assert.equal((await all(db,'SELECT id FROM queue_items')).length,0);
      assert.equal((await all(auditStore.db,"SELECT id FROM audit_events WHERE queue_id=? AND event_type='delivered'",[id])).length,1);
    }
    if (process.platform !== 'win32') {
      // SIGTERM must finish the active acceptance and leave the next row for
      // the new daemon. Holding the upstream response makes this deterministic.
      const priorCalls = calls.length;
      gate = {arrival:Promise.withResolvers(),release:Promise.withResolvers(),held:false};
      const pluginDir = path.join(dataDir, 'plugins', 'queued-provider');
      fs.mkdirSync(pluginDir, {recursive:true});
      fs.writeFileSync(path.join(pluginDir,'mailbridge-plugin.json'), JSON.stringify({
        apiVersion:1,id:'queued-provider',version:'1.0.0',type:'provider',entrypoint:'index.js',
        capabilities:['deliver'],failurePolicy:'fail-closed',config:{},secrets:{},
      }));
      fs.writeFileSync(path.join(pluginDir,'target.json'), JSON.stringify('http://127.0.0.1:'+upstream.address().port));
      fs.writeFileSync(path.join(pluginDir,'index.js'), `
        (async () => {
          let input = '';
          for await (const chunk of process.stdin) input += chunk;
          const {requestId, payload} = JSON.parse(input);
          const response = await fetch(require('./target.json'), {method:'POST', body:JSON.stringify({recipient:payload.to[0]})});
          await response.text();
          process.stdout.write(JSON.stringify({requestId,ok:response.ok,result:{status:200}}));
        })().catch(error => { console.error(error); process.exitCode = 1; });
      `);
      const add = recipient => store.addToQueue('sender@example.test', recipient, Buffer.from('Subject: fixture\r\n\r\nMessage\r\n'), 'queued-provider');
      const first = await add('first@example.test');
      const next = await add('next@example.test');
      const owner = worker(true);
      await Promise.race([gate.arrival.promise,owner.done.then(r=>{throw Error('Daemon exited: '+r.log);})]);
      owner.child.kill('SIGTERM');
      await owner.stopping;
      await expectSuccess(worker());
      assert.equal(calls.length-priorCalls,1,'daemon released a live delivery on SIGTERM');
      gate.release.resolve();
      await expectSuccess(owner);
      assert.deepEqual((await all(db,'SELECT id FROM queue_items')).map(r=>r.id),[next]);
      await expectSuccess(worker());
      assert.deepEqual(calls.slice(priorCalls), [{recipient:'first@example.test'}, {recipient:'next@example.test'}]);
      for (const id of [first,next]) {
        assert.equal((await all(auditStore.db,"SELECT id FROM audit_events WHERE queue_id=? AND event_type='delivered'",[id])).length,1);
      }
    }
  } finally {
    clearTimeout(timer); gate?.release.resolve();
    await Promise.all(Array.from(children, child => {const done = once(child,'exit'); child.kill('SIGKILL'); return done;}));
    upstream.closeAllConnections();
    if (upstream.listening) await new Promise(done=>upstream.close(done));
    await close(db); await close(auditStore.db);
    fs.rmSync(root,{recursive:true,force:true});
  }
}
runFixture().catch(error => { console.error(error); process.exitCode = 1; });
