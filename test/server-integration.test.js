const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { SMTPServer } = require('smtp-server');
const { inventory } = require('../lib/plugin-install');
const { encryptPayloadWithPublicKey } = require('../lib/inbound-message-crypto');

// Two local managed releases with separate version directories, no package download.
function middlewareRecord(root, version, failurePolicy = 'fail-closed') {
  const release = '.versions/stamp/' + version;
  const directory = release + '/node_modules/stamp';
  const installed = path.join(root, directory);
  const contract = { type: 'middleware', capabilities: [], failurePolicy };
  fs.mkdirSync(installed, { recursive: true });
  fs.writeFileSync(path.join(installed, 'mailbridge-plugin.json'), JSON.stringify({
    apiVersion: 1, id: 'stamp', version, entrypoint: 'index.js', config: { label: { type: 'string', required: true } }, secrets: {}, ...contract
  }));
  fs.writeFileSync(path.join(installed, 'index.js'), `
    const input = require('node:readline').createInterface({ input: process.stdin });
    input.once('line', line => {
      const { requestId, payload } = JSON.parse(line);
      const { label } = JSON.parse(process.env.MAILBRIDGE_PLUGIN_CONFIG_JSON);
      const result = { action: 'continue', rawEmail: 'X-Test-Release: ${version} ' + label + '\\r\\n' + payload.rawEmail };
      if (payload.rawEmail.includes('clipped-preview')) result.reason = '😀'.slice(0, 1);
      process.stdout.write(JSON.stringify({ requestId, ok: true, result }) + '\\n');
      input.close();
    });
  `);
  const integrity = 'sha512-Zml4dHVyZQ==';
  fs.writeFileSync(path.join(root, release, 'package-lock.json'), JSON.stringify({
    lockfileVersion: 3, packages: { 'node_modules/stamp': { version, resolved: 'https://fixture.invalid/stamp.tgz', integrity } }
  }));
  return { ...contract, directory, release, version, package: 'stamp', enabled: true, integrity, files: inventory(path.join(root, release)) };
}

for (const profile of ['legacy', 'modern']) test(`running ${profile} backend preserves delivery and authentication contracts`, { timeout: 20000 }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mailbridge-integration-'));
  const keys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const privateKeyPath = path.join(root, 'fixture.pem');
  fs.writeFileSync(privateKeyPath, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  // Run the real sources with an isolated cwd and legacy-db location; never load a developer's .env or queue.
  fs.copyFileSync(path.join(__dirname, '..', 'test-support', 'server-1.4.5.cjs'), path.join(root, 'server.js'));
  fs.cpSync(path.join(__dirname, '..', 'lib'), path.join(root, 'lib'), { recursive: true });
  fs.mkdirSync(path.join(root, 'data'));
  fs.writeFileSync(path.join(root, 'data', 'plugins.lock.json'), JSON.stringify({ apiVersion: 1, plugins: {} }));
  let smtpCode = 0;
  const messages = [];
  const smtp = new SMTPServer({ disabledCommands: ['AUTH', 'STARTTLS'],
    onRcptTo(address, session, callback) {
      callback(smtpCode ? Object.assign(new Error('Synthetic refusal'), { responseCode: smtpCode }) : undefined);
    },
    onData(stream, session, callback) {
      let raw = '';
      stream.on('data', chunk => { raw += chunk; });
      stream.on('end', () => { messages.push({ from: session.envelope.mailFrom, raw }); callback(); });
    }
  });
  await new Promise(resolve => smtp.listen(0, '127.0.0.1', resolve));
  let onSpamCheck = () => {};
  const spamd = net.createServer(socket => {
    socket.resume();
    socket.on('end', () => {
      onSpamCheck();
      socket.end('SPAMD/1.5 0 EX_OK\r\nSpam: False ; -1.0 / 5.0\r\n\r\n');
    });
  });
  spamd.listen(0, '127.0.0.1');
  await once(spamd, 'listening');
  const nativeBinary = process.env.MAILBRIDGE_TEST_BINARY;
  const child = spawn(nativeBinary || process.execPath, nativeBinary ? ['start'] : ['server.js'], { cwd: root, windowsHide: true,
    env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, NODE_PATH: path.join(__dirname, '..', 'node_modules'),
      PORT: '0', WEBHOOK_SECRET: 'synthetic-webhook', QUEUE_MASTER_KEY: crypto.randomBytes(32).toString('base64'),
      DATA_DIR: path.join(root, 'data'), SECRETS_DB_PATH: path.join(root, 'secrets.db'), MAILBRIDGE_PRIVATE_KEY_PATH: privateKeyPath,
      LOCAL_MAIL_HOST: '127.0.0.1', LOCAL_MAIL_PORT: String(smtp.server.address().port), LOCAL_MAIL_REQUIRE_TLS: 'false',
      SPAMD_HOST: '127.0.0.1', SPAMD_PORT: String(spamd.address().port), SMTP_RELAY_ENABLED: 'false',
      MAILBRIDGE_VERBOSE_LOGGING: 'true', ...(profile === 'modern' ? { MAILBRIDGE_BEHAVIOR_PROFILE: 'modern' } : {}) }
  });
  let logs = '';
  child.stdout.on('data', chunk => { logs += chunk; });
  child.stderr.on('data', chunk => { logs += chunk; });
  t.after(async () => {
    if (child.exitCode === null) { const exited = once(child, 'exit'); child.kill(); await exited; }
    await Promise.all([new Promise(resolve => smtp.close(resolve)), new Promise(resolve => spamd.close(resolve))]);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const httpPort = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Synthetic backend did not become ready')), 8000);
    child.on('exit', () => { clearTimeout(timer); reject(new Error('Synthetic backend exited before readiness')); });
    child.stdout.on('data', () => {
      const match = logs.match(/HTTP listener running on port (\d+)/);
      if (match) { clearTimeout(timer); resolve(match[1]); }
    });
  });
  const url = `http://127.0.0.1:${httpPort}/api/webhook/email`;
  const payload = { from: '', to: 'recipient@example.com', raw: 'From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: synthetic\r\n\r\nSynthetic test body' };
  const encryptedPayload = await encryptPayloadWithPublicKey({ publicKeyPem: keys.publicKey.export({ type: 'spki', format: 'pem' }), payload });
  const post = (body, id = 'fixture-1', secret = 'synthetic-webhook') => fetch(url, { method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': secret, 'X-Mailbridge-Delivery-Id': id }, body: JSON.stringify(body) });
  assert.equal((await post({ encryptedPayload }, 'fixture-1', 'wrong')).status, 403);
  assert.equal((await post({ encryptedPayload })).status, 200);
  assert.equal((await post({ encryptedPayload })).status, 200);
  assert.equal(messages.length, profile === 'modern' ? 1 : 2);
  assert.equal(fs.existsSync(path.join(root, 'data', 'delivery-receipts.db')), profile === 'modern');
  const healthUrl = `http://127.0.0.1:${httpPort}/health`;
  const publicHealth = await fetch(healthUrl);
  assert.equal(publicHealth.status, 200);
  assert.equal(publicHealth.headers.get('X-Mailbridge-Delivery-Receipts'), null);
  const authenticatedHealth = await fetch(healthUrl, { headers: { 'X-Webhook-Secret': 'synthetic-webhook' } });
  assert.equal(authenticatedHealth.status, 200);
  assert.equal(authenticatedHealth.headers.get('X-Mailbridge-Delivery-Receipts'), profile === 'modern' ? 'active' : null);
  const inboundHealthUrl = healthUrl + '?scope=inbound';
  assert.equal((await fetch(inboundHealthUrl)).status, 403);
  const probe = () => fetch(inboundHealthUrl, { headers: { 'X-Webhook-Secret': 'synthetic-webhook' } });
  const inboundHealth = await probe();
  assert.equal(inboundHealth.status, 200);
  assert.equal(inboundHealth.headers.get('X-Mailbridge-Delivery-Receipts'), profile === 'modern' ? 'active' : null);
  const recovered = await fetch(`${url}/recovery`, { method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': 'synthetic-webhook', 'X-Mailbridge-Delivery-Id': 'fixture-1' },
    body: JSON.stringify({ encryptedPayload }) });
  assert.equal(recovered.status, profile === 'modern' ? 200 : 503);
  assert.equal(recovered.headers.get('X-Mailbridge-Delivery-Receipts'), profile === 'modern' ? 'active' : null);
  assert.equal(messages.length, profile === 'modern' ? 1 : 2);
  assert.equal((await fetch(`http://127.0.0.1:${httpPort}/api/plugins/status`)).status, 403);
  const statusResponse = await fetch(`http://127.0.0.1:${httpPort}/api/plugins/status`, { headers: { 'X-Webhook-Secret': 'synthetic-webhook' } });
  assert.equal(statusResponse.status, 200);
  const status = await statusResponse.json();
  assert.equal(status.profile, profile);
  assert.equal(status.execution.active, 0);
  assert.deepEqual(status.plugins, []);
  assert.equal(messages[0].from.address, '');
  assert.match(messages[0].raw, /Synthetic test body/);
  smtpCode = 550;
  assert.equal((await post(payload, 'fixture-550')).status, 422);
  smtpCode = 451;
  assert.equal((await post(payload, 'fixture-451')).status, 202);
  const marker = '<script>private</script>\r\nFORGED-LOG';
  const bad = await post({ encryptedPayload: { ...encryptedPayload, version: marker } }, 'bad-crypto');
  assert.equal(bad.status, 400);
  assert.match(bad.headers.get('content-type'), /^text\/plain/);
  assert.equal(await bad.text(), 'Invalid encrypted payload');
  assert.ok(!logs.includes(marker));
  const invalidJson = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"private":' });
  assert.equal(invalidJson.status, 400);
  assert.equal(await invalidJson.text(), 'Invalid JSON');
  assert.equal(messages.length, profile === 'modern' ? 1 : 2);
  if (profile === 'modern') {
    // Upgrade while the webhook awaits spamd, between verification and middleware dispatch.
    const pluginsDir = path.join(root, 'data', 'plugins');
    const oldRelease = middlewareRecord(pluginsDir, '1.0.0');
    const newRelease = middlewareRecord(pluginsDir, '2.0.0');
    const configPath = path.join(root, 'data', 'plugins.config.json');
    const writeRegistry = stamp => fs.writeFileSync(path.join(root, 'data', 'plugins.lock.json'), JSON.stringify({ apiVersion: 1, plugins: { stamp } }));
    const select = (stamp, label) => {
      fs.writeFileSync(configPath, JSON.stringify({ stamp: { label } }));
      writeRegistry(stamp);
    };
    select(oldRelease, 'old-setting');
    smtpCode = 0;
    onSpamCheck = () => { select(newRelease, 'new-setting'); onSpamCheck = () => {}; };
    assert.equal((await post(payload, 'in-flight-release')).status, 200);
    assert.match(messages.at(-1).raw, /X-Test-Release: 1\.0\.0 old-setting/);
    assert.equal((await post(payload, 'next-release')).status, 200);
    assert.match(messages.at(-1).raw, /X-Test-Release: 2\.0\.0 new-setting/);
    const preview = { ...payload, raw: payload.raw + ' clipped-preview' };
    const count = messages.length;
    assert.equal((await post(preview, 'clipped-plugin-reason')).status, 200);
    assert.equal(messages.length, count + 1);
    assert.match(messages.at(-1).raw, /X-Test-Release: 2\.0\.0 new-setting/);
    assert.match(messages.at(-1).raw, /clipped-preview/);
    fs.writeFileSync(configPath, 'invalid JSON');
    assert.equal((await post(payload, 'invalid-required-config')).status, 503);
    writeRegistry(middlewareRecord(pluginsDir, '3.0.0', 'fail-open'));
    assert.equal((await post(payload, 'invalid-optional-config')).status, 200);
    assert.doesNotMatch(messages.at(-1).raw, /X-Test-Release:/);
    writeRegistry({ ...newRelease, enabled: false });
    assert.equal((await post(payload, 'disabled-config')).status, 200);
    const setMissingPlugin = type => fs.writeFileSync(path.join(root, 'data', 'plugins.lock.json'), JSON.stringify({
      apiVersion: 1, plugins: { missing: { version: '1.0.0', enabled: true, type, failurePolicy: 'fail-closed' } }
    }));
    const refresh = async () => (await fetch(`http://127.0.0.1:${httpPort}/api/plugins/status`,
      { headers: { 'X-Webhook-Secret': 'synthetic-webhook' } })).json();
    setMissingPlugin('provider');
    assert.equal((await post(payload, 'unrelated-provider')).status, 200);
    assert.equal((await refresh()).ready, false);
    assert.equal((await fetch(healthUrl)).status, 503);
    const inboundOnly = await probe();
    assert.equal(inboundOnly.status, 200);
    assert.equal(inboundOnly.headers.get('X-Mailbridge-Delivery-Receipts'), 'active');

    setMissingPlugin('middleware');
    assert.equal((await probe()).status, 200, 'health reads the current cached snapshot');
    assert.equal((await post({ ...payload, raw: payload.raw + 'missing required plugin' }, 'plugin-unavailable')).status, 503);
    await refresh();
    const unavailable = await probe();
    assert.equal(unavailable.status, 503);
    assert.equal(unavailable.headers.get('X-Mailbridge-Delivery-Receipts'), null);
  }
});
