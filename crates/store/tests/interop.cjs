// Run from the Rust interoperability test against a checkout of the Node 1.4.5 backend.
const assert = require('node:assert/strict');
const {createRequire} = require('node:module');
const fs = require('node:fs');
const path = require('node:path');
const [reference, root, action] = process.argv.slice(2);
const load = createRequire(path.join(reference, 'package.json'));
const sqlite3 = load('sqlite3');
const {createQueueCrypto} = load('./lib/queue-crypto');
const {createQueueStore} = load('./lib/queue-store');
const {createAuditLogStore} = load('./lib/audit-log-store');
const {createDeliveryReceiptStore} = load('./lib/delivery-receipts');
const {all, close} = load('./lib/sqlite-helpers');
const dataDir = path.join(root, 'data');
const queueCrypto = createQueueCrypto({masterKey: Buffer.alloc(32,9).toString('base64')});
async function run() {
  fs.mkdirSync(dataDir, {recursive:true});
  const auditStore = createAuditLogStore({dbPath: path.join(dataDir,'mailbridge.db'),queueCrypto});
  await auditStore.init();
  const db = new sqlite3.Database(path.join(root,'secrets.db'));
  const store = createQueueStore({db,dataDir,queueCrypto,auditStore});
  await store.init();
  const receipts = createDeliveryReceiptStore({dbPath:path.join(dataDir,'delivery-receipts.db')});
  await receipts.init();
  const identity = {deliveryId:'object:node',fingerprint:'opaque'};
  const bytes = Buffer.from([0,13,10,255,128]);
  if (action === 'create') {
    await store.addToQueue('A@Example.Test','B@Example.Test',bytes,'local_mail',{queueId:'js-binary',sourceIp:'::ffff:192.0.2.1'});
    await store.addToQueue('n@example.test','b@example.test','text ☃\r\n','arbitrary-plugin',{queueId:'js-text'});
    await store.addToQueue('n@example.test','b@example.test','text \ud800\r\n','local_mail',{queueId:'js-surrogate'});
    await receipts.processOnce(identity,async()=>({statusCode:422,body:'Rejected'}));
  } else {
    const rows = await store.listQueueItems();
    for (const [id, expected] of [['rust-binary',bytes],['rust-text','text ☃\r\n']]) {
      const row = rows.find(r=>r.id===id);
      assert.equal(row.sender_hash,auditStore.hashEmail('A@Example.Test'));
      assert.equal(row.recipient_hash,auditStore.hashRecipient('B@Example.Test'));
      assert.equal(row.source_ip_hash,auditStore.hashIp('192.0.2.1'));
      const message = await store.loadQueuedMessage(row);
      assert.equal(message.sender,'A@Example.Test');
      assert.equal(message.recipient,'B@Example.Test');
      assert.deepEqual(message.rawContent,expected);
    }
    assert.deepEqual(await receipts.processOnce(identity,async()=>assert.fail('receipt replayed')),
        {statusCode:202,body:'Queued'});
    const audit = await all(auditStore.db,'SELECT * FROM audit_events ORDER BY id');
    let previous = null;
    for (const r of audit) {
      const payload = {
        eventTimestamp:r.event_timestamp,queueId:r.queue_id,requestId:r.request_id,eventType:r.event_type,
        direction:r.direction,target:r.target,outcome:r.outcome,attemptNumber:r.attempt_number,
        senderHash:r.sender_hash,recipientHash:r.recipient_hash,sourceIpHash:r.source_ip_hash,
        senderDomain:r.sender_domain,statusCode:r.status_code,errorCode:r.error_code,errorMessage:r.error_message,
        detailsJson:r.details_json,previousEventHmac:r.previous_event_hmac
      };
      assert.equal(previous,r.previous_event_hmac);
      assert.equal(queueCrypto.signAuditEvent(payload),r.event_hmac);
      previous=r.event_hmac;
    }
  }
  await Promise.all([close(db),close(receipts.db),close(auditStore.db)]);
}
run().catch(e=>{ console.error(e);process.exitCode=1; });
