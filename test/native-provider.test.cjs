// Exercise the packaged binary as a plugin host and an API v1 child, with
// synthetic credentials. All SMTP traffic in these tests stays on loopback.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const nodemailer = require('nodemailer');
const sqlite3 = require('sqlite3');
const { all, close } = require('../lib/sqlite-helpers');

const binary = process.env.MAILBRIDGE_TEST_BINARY;
const options = { skip: !binary, timeout: 30000 };
const ids = ['resend', 'sendgrid', 'aws', 'azure'];
const credentials = {
  MAILBRIDGE_PLUGIN_RESEND_API_KEY: 'fixture-resend',
  MAILBRIDGE_PLUGIN_SENDGRID_API_KEY: 'fixture-sendgrid',
  MAILBRIDGE_PLUGIN_AWS_REGION: 'us-east-1',
  MAILBRIDGE_PLUGIN_AWS_ACCESS_KEY_ID: 'EXAMPLEKEY',
  MAILBRIDGE_PLUGIN_AWS_SECRET_ACCESS_KEY: 'fixture-secret',
  MAILBRIDGE_PLUGIN_AZURE_ENDPOINT: 'https://fixture.communication.azure.com',
  MAILBRIDGE_PLUGIN_AZURE_ACCESS_KEY: Buffer.alloc(32, 1).toString('base64')
};

function fixture() {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'mailbridge-providers-'));
  const app = path.join(cwd, path.basename(binary));
  fs.copyFileSync(binary, app);
  const env = {
    ...(process.env.SystemRoot ? {SystemRoot: process.env.SystemRoot} : {}),
    PATH: cwd, DATA_DIR: path.join(cwd, 'data'), SECRETS_DB_PATH: path.join(cwd, 'keys.db'),
    MAILBRIDGE_BEHAVIOR_PROFILE: 'modern', QUEUE_MASTER_KEY: randomBytes(32).toString('base64')
  };
  return {app, cwd, env};
}

test('bundled Rust provider catalog and health probes work without npm or Node on PATH', options, t => {
  const {app, cwd, env} = fixture();
  t.after(() => fs.rmSync(cwd, {recursive:true, force:true}));
  const cli = (...args) => execFileSync(app, args, {cwd, env:{...env, ...credentials}, timeout:15000, encoding:'utf8'});
  assert.deepEqual(JSON.parse(cli('plugins', 'bundled')).map(e => e.id).sort(), ids.map(id => 'bundled:' + id).sort());
  // The host disallows process-mode administration probes under Unix root.
  if (process.getuid?.() !== 0) {
    for (const id of ids) {
      const result = cli('plugins', 'test', 'bundled:' + id);
      assert.equal(JSON.parse(result).id, 'bundled:' + id);
      assert.doesNotMatch(result, /fixture-resend|fixture-secret/);
    }
  }
  const wire = input => JSON.parse(execFileSync(app, ['provider-plugin','azure'], {
    cwd, env:{...env, MAILBRIDGE_PLUGIN_CONFIG_JSON:'{"ENDPOINT":"https://fixture.communication.azure.com"}',
      MAILBRIDGE_PLUGIN_SECRETS_JSON:JSON.stringify({ACCESS_KEY:credentials.MAILBRIDGE_PLUGIN_AZURE_ACCESS_KEY})},
    encoding:'utf8', input:JSON.stringify(input)+'\n'
  }));
  assert.equal(wire({apiVersion:1,requestId:'a',operation:'health',payload:{}}).ok,true);
  const rejected = wire({apiVersion:1,requestId:'b',operation:'deliver',payload:{}});
  assert.deepEqual([rejected.requestId, rejected.ok, rejected.permanent],['b',false,true]);
});

test('SMTP dispatches a blind Resend submission to Rust and queues each envelope recipient privately', options, async t => {
  const {app, cwd, env} = fixture();
  const child = spawn(app, ['start'], {cwd, env:{...env, ...credentials,
    WEBHOOK_SECRET:'bridge-test', PORT:'0', SMTP_RELAY_PORT:'0', SMTP_RELAY_ENABLED:'true',
    SMTP_RELAY_REQUIRE_TLS:'false', SMTP_RELAY_ALLOW_INSECURE:'true', RELAY_UPSTREAM_PROVIDER:'bundled:resend'
  }, stdio:['ignore','pipe','pipe']});
  const exited = once(child, 'exit');
  t.after(async () => {
    try {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await exited;
    } finally {
      // Windows keeps the running executable and SQLite files open until exit.
      fs.rmSync(cwd, {recursive:true, force:true, maxRetries:3, retryDelay:100});
    }
  });
  let output = '';
  const [httpPort, smtpPort] = await new Promise((resolve, reject) => {
    const append = chunk => {
      output += chunk.toString();
      const http = /HTTP listener running on port (\d+)/.exec(output);
      const smtp = /SMTP relay running on port (\d+)/.exec(output);
      if (http && smtp) resolve([+http[1],+smtp[1]]);
    };
    child.stdout.on('data',append); child.stderr.on('data',append);
    child.once('error',reject);
    exited.then(() => reject(Error('Gateway exited before readiness: '+output)),reject);
  });
  const status = async () => {
    const response = await fetch('http://127.0.0.1:'+httpPort+'/api/plugins/status',{headers:{'X-Webhook-Secret':'bridge-test'}});
    assert.equal(response.status,200);
    return response.json();
  };
  const ready = await status();
  assert.equal(ready.ready,true);
  assert.ok(ready.plugins.some(p => p.id === 'bundled:resend' && p.state === 'ready'));
  const smtp = nodemailer.createTransport({host:'127.0.0.1', port:smtpPort, ignoreTLS:true});
  const to = ['one@example.test','two@example.test'];
  try {
    const result = await smtp.sendMail({envelope:{from:'sender@example.test',to},
      raw:Buffer.from('From: sender@example.test\r\nSubject: private recipients\r\n\r\nbody\r\n')});
    assert.match(result.response,/^250 /);
  } finally { smtp.close(); }
  const db = new sqlite3.Database(env.SECRETS_DB_PATH);
  try {
    const rows = await all(db,'SELECT target,recipient_hash FROM queue_items');
    assert.deepEqual(rows.map(r=>r.target),['bundled:resend','bundled:resend']);
    assert.notEqual(rows[0].recipient_hash,rows[1].recipient_hash);
  } finally { await close(db); }
  assert.equal((await status()).execution.plugins['bundled:resend'].lastErrorCode,'PLUGIN_REPORTED_FAILURE');
  assert.doesNotMatch(output,/fixture-resend/);
});
