// Exercise real HTTP intake, SMTP delivery and outbound relay against loopback peers.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { SMTPServer } = require('smtp-server');
const nodemailer = require('nodemailer');

const repo = path.resolve(__dirname, '..');
const binary = process.env.MAILBRIDGE_TEST_BINARY;
const kinds = binary ? ['node', 'native'] : ['node'];
const raw = 'From: from@example.test\r\nTo: to@example.test\r\nSubject: fixture\r\n\r\nfixture';
const message = { from: 'from@example.test', to: 'to@example.test', raw };

function workspace(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mailbridge-transport-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.copyFileSync(path.join(repo, 'test-support/server-1.4.5.cjs'), path.join(root, 'server.cjs'));
  fs.cpSync(path.join(repo, 'lib'), path.join(root, 'lib'), { recursive: true });
  return root;
}

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return (server.server || server).address().port;
}
const close = server => new Promise(resolve => server.close(resolve));

async function gateway(root, kind, config, action, dotenv = '') {
  const cwd = fs.mkdtempSync(path.join(root, 'run-'));
  if (dotenv) fs.writeFileSync(path.join(cwd, '.env'), dotenv);
  const child = spawn(kind === 'native' ? binary : process.execPath,
    kind === 'native' ? ['start'] : [path.join(root, 'server.cjs')], {
      cwd, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, NODE_PATH: path.join(repo, 'node_modules'),
        PORT: '0', WEBHOOK_SECRET: 'fixture', QUEUE_MASTER_KEY: randomBytes(32).toString('base64'),
        DATA_DIR: path.join(cwd, 'data'), SECRETS_DB_PATH: path.join(cwd, 'secrets.db'),
        LOCAL_MAIL_HOST: '127.0.0.1', MAILBRIDGE_VERBOSE_LOGGING: 'false', ...config }
    });
  const stopped = once(child, 'exit');
  let logs = '';
  const isRelay = config.SMTP_RELAY_ENABLED === 'true';
  try {
    const port = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error('gateway startup timed out: ' + logs)), 10000);
      function check(chunk) {
        logs += chunk;
        const match = logs.match(/HTTP listener running on port (\d+)/);
        if (match && (!isRelay || logs.includes('SMTP relay running on port'))) {
          clearTimeout(timer);
          resolve(Number(match[1]));
        }
      }
      child.stdout.on('data', check);
      child.stderr.on('data', check);
      stopped.then(() => { clearTimeout(timer); reject(Error('gateway startup failed: ' + logs)); }, reject);
    });
    return await action(async () => {
      const response = await fetch('http://127.0.0.1:' + port + '/api/webhook/email', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': 'fixture' },
        body: JSON.stringify(message), signal: AbortSignal.timeout(7000)
      });
      await response.text();
      return response.status;
    }, cwd);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await stopped;
  }
}

function credentials(root) {
  const openssl = (...args) => execFileSync('openssl', args, { cwd: root, stdio: 'pipe',
    env: { ...process.env, MSYS2_ARG_CONV_EXCL: '*' } });
  openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=Fixture CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-keyout', 'ca.key', '-out', 'ca.pem');
  openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost',
    '-keyout', 'leaf.key', '-out', 'leaf.csr');
  fs.writeFileSync(path.join(root, 'extensions'), 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n');
  openssl('x509', '-req', '-days', '2', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
    '-CAcreateserial', '-extfile', 'extensions', '-out', 'leaf.pem');
  return { key: fs.readFileSync(path.join(root, 'leaf.key')), cert: fs.readFileSync(path.join(root, 'leaf.pem')) };
}

test('extra CA trust reaches Postmark, local SMTP and the outbound Worker in both backends', { timeout: 75000 }, async t => {
  const root = workspace(t);
  const tls = credentials(root);
  const ca = path.join(root, 'ca.pem');
  const bad = path.join(root, 'bad.pem');
  const empty = path.join(root, 'empty.pem');
  const mixed = path.join(root, 'mixed.pem');
  const legacy = path.join(root, 'legacy-x509.pem');
  const mismatched = path.join(root, 'mismatched-x509.pem');
  const trustedLabel = path.join(root, 'trusted-label.pem');
  const missing = path.join(root, 'absent.pem');
  const caPem = fs.readFileSync(ca, 'utf8');
  fs.writeFileSync(legacy, caPem.replaceAll(' CERTIFICATE-----', ' X509 CERTIFICATE-----'));
  fs.writeFileSync(mismatched, caPem.replace('BEGIN CERTIFICATE', 'BEGIN X509 CERTIFICATE') + caPem);
  fs.writeFileSync(trustedLabel, caPem.replaceAll(' CERTIFICATE-----', ' TRUSTED CERTIFICATE-----'));
  fs.writeFileSync(bad, '-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n');
  fs.writeFileSync(mixed, fs.readFileSync(ca, 'utf8') + fs.readFileSync(bad, 'utf8'));
  fs.writeFileSync(empty, '');
  let mail = 0, checks = 0, sends = 0;
  const smtp = new SMTPServer({ ...tls, secure: true, disabledCommands: ['AUTH'], onData(stream, session, callback) {
    stream.resume(); stream.once('end', () => { mail++; callback(); });
  } });
  smtp.on('error', () => {}); // Negative trust checks abort the handshake.
  const smtpPort = await listen(smtp);
  const peer = https.createServer(tls, (req, res) => {
    req.resume();
    req.once('end', () => {
      if (req.url === '/check') checks++;
      else if (req.url === '/send' && req.headers['x-webhook-secret'] === 'fixture') sends++;
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ score: 0, messageId: 'fixture' }));
    });
  });
  const peerPort = await listen(peer);
  try {
    for (const kind of kinds) {
      const common = { LOCAL_MAIL_PORT: String(smtpPort), LOCAL_MAIL_SECURE: 'true', LOCAL_MAIL_TLS_SERVERNAME: 'localhost',
        SPAMASSASSIN_MODE: 'postmark', POSTMARK_SPAMCHECK_URL: 'https://127.0.0.1:' + peerPort + '/check' };
      const probe = net.createServer();
      const relayPort = await listen(probe);
      await close(probe);
      const relay = { SMTP_RELAY_ENABLED: 'true', SMTP_RELAY_PORT: String(relayPort),
        SMTP_RELAY_REQUIRE_TLS: 'false', SMTP_RELAY_ALLOW_INSECURE: 'true', SMTP_RELAY_ALLOWED_CIDRS: '127.0.0.1/32',
        RELAY_UPSTREAM_PROVIDER: 'cloudflare', CLOUDFLARE_SEND_WORKER_URL: 'https://127.0.0.1:' + peerPort + '/send' };
      async function submit() {
        const sender = nodemailer.createTransport({ host: '127.0.0.1', port: relayPort, ignoreTLS: true });
        try { await sender.sendMail({ envelope: { from: message.from, to: [message.to] }, raw }); } finally { sender.close(); }
      }
      await gateway(root, kind, { ...common, ...relay, NODE_EXTRA_CA_CERTS: mixed }, async post => {
        const before = [mail, checks, sends];
        assert.equal(await post(), 200, kind + ' trusted inbound');
        await submit();
        assert.deepEqual([mail, checks, sends], before.map(n => n + 1), kind + ' verified TLS deliveries');
      });
      await gateway(root, kind, { ...common, ...relay, NODE_EXTRA_CA_CERTS: bad }, async (_post, cwd) => {
        const before = sends;
        await submit();
        assert.equal(sends, before, kind + ' rejects an untrusted Worker');
        assert.equal(fs.readdirSync(path.join(cwd, 'data/queue')).filter(f => f.endsWith('.eml')).length, 1);
      });
      for (const [label, config, status, dotenv] of [
        ['legacy X509 certificate label', { NODE_EXTRA_CA_CERTS: legacy }, 200],
        ['mismatched legacy certificate labels', { NODE_EXTRA_CA_CERTS: mismatched }, 503],
        ['trusted certificate label is ignored', { NODE_EXTRA_CA_CERTS: trustedLabel }, 503],
        ['absent extra file', { NODE_EXTRA_CA_CERTS: missing }, 503],
        ['malformed extra file', { NODE_EXTRA_CA_CERTS: bad }, 503],
        ['dotenv-only extra file', {}, 503, 'NODE_EXTRA_CA_CERTS=' + JSON.stringify(ca.replaceAll('\\', '/')) + '\n'],
        ['explicit untrusted CA overrides extras', { NODE_EXTRA_CA_CERTS: ca, LOCAL_MAIL_TLS_CA_FILE: bad }, 202],
        ['empty explicit file retains extras', { NODE_EXTRA_CA_CERTS: ca, LOCAL_MAIL_TLS_CA_FILE: empty }, 200],
        ['wrong SMTP hostname', { NODE_EXTRA_CA_CERTS: ca, LOCAL_MAIL_TLS_SERVERNAME: 'wrong.invalid' }, 202],
      ]) {
        await gateway(root, kind, { ...common, ...config }, async post => {
          const before = mail;
          assert.equal(await post(), status, kind + ' ' + label);
          assert.equal(mail, before + Number(status === 200));
        }, dotenv);
      }
      await assert.rejects(gateway(root, kind, { ...common, LOCAL_MAIL_TLS_CA_FILE: missing }, async () => {}),
        /gateway startup failed/, kind + ' missing explicit CA');
    }
  } finally { await close(smtp); await close(peer); }
});

test('local spamd honors activity and a stalled connection times out in both backends', { timeout: 30000 }, async t => {
  const root = workspace(t);
  let stall = false, mail = 0;
  const spamd = net.createServer({ allowHalfOpen: true }, socket => {
    socket.on('error', () => {});
    socket.resume();
    socket.on('end', () => {
      if (stall) return;
      const chunks = ['SPAMD', '/1.5 ', '0 ', 'EX_OK', '\r\n', 'Spam: ', 'False ; ', '0 / 5', '\r\n'];
      const timer = setInterval(() => {
        socket.write(chunks.shift());
        if (!chunks.length) { clearInterval(timer); socket.end(); }
      }, 120);
      socket.on('close', () => clearInterval(timer));
    });
  });
  const open = new Set();
  spamd.on('connection', socket => { open.add(socket); socket.on('close', () => open.delete(socket)); });
  const spamPort = await listen(spamd);
  const smtp = new SMTPServer({ disabledCommands: ['AUTH', 'STARTTLS'], onData(stream, session, cb) {
    stream.resume(); stream.on('end', () => { mail++; cb(); });
  } });
  const smtpPort = await listen(smtp);
  try {
    for (const kind of kinds) {
      await gateway(root, kind, { LOCAL_MAIL_PORT: String(smtpPort), LOCAL_MAIL_REQUIRE_TLS: 'false',
        SPAMD_HOST: '127.0.0.1', SPAMD_PORT: String(spamPort), SPAMC_TIMEOUT_MS: '650' }, async post => {
        stall = false;
        const before = mail;
        assert.equal(await post(), 200, kind + ' active spamd');
        stall = true;
        assert.equal(await post(), 503, kind + ' stalled spamd');
        assert.equal(mail, before + 1);
      });
      stall = false;
      await gateway(root, kind, { LOCAL_MAIL_PORT: '  +' + smtpPort + ' trailing', LOCAL_MAIL_REQUIRE_TLS: 'false',
        SPAMD_HOST: '127.0.0.1', SPAMD_PORT: String(spamPort) }, async post => {
        assert.equal(await post(), 200, kind + ' decimal port prefix');
      });
    }
  } finally {
    for (const socket of open) socket.destroy();
    await close(spamd); await close(smtp);
  }
});
