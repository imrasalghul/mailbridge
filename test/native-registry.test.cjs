// The Rust CLI must install real npm tarballs into the same immutable releases
// the v1 CLI reads. Serve both versions on loopback with a private fixture CA.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');

const execute = promisify(execFile);
const binary = process.env.MAILBRIDGE_TEST_BINARY;
const name = 'mailbridge-fixture-provider';
const versions = ['1.0.0', '1.1.0'];

test('native npm install, upgrade and rollback retain the v1 registry contract', {
  skip: !binary && 'requires a compiled backend', timeout: 45000
}, async t => {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mb-local-registry-'));
  t.after(() => {
    function makeWritable(dir) {
      fs.chmodSync(dir, 0o700);
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.isDirectory()) makeWritable(path.join(dir, entry.name));
      }
    }
    makeWritable(root);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const material = file => path.join(root, file);
  await execute('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', material('key.pem'), '-out', material('cert.pem')], { env: {...process.env, MSYS2_ARG_CONV_EXCL: '*'} });
  const archive = new Map();
  for (const version of versions) {
    const dir = material('package');
    fs.mkdirSync(dir, { recursive: true });
    const manifest = { apiVersion: 1, id: 'fixture-provider', type: 'provider', version,
      entrypoint: 'index.cjs', failurePolicy: 'fail-closed', config: {}, secrets: {}, capabilities: ['deliver'] };
    fs.writeFileSync(path.join(dir, 'mailbridge-plugin.json'), JSON.stringify(manifest));
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version }));
    fs.writeFileSync(path.join(dir, 'index.cjs'), 'const fs=require("node:fs");const q=JSON.parse(fs.readFileSync(0));console.log(JSON.stringify({apiVersion:1,requestId:q.requestId,ok:true,result:{}}));');
    await execute('tar', ['czf', material(version + '.tgz'), '-C', root, 'package']);
    archive.set(version, fs.readFileSync(material(version + '.tgz')));
  }
  const metadata = {};
  const server = https.createServer({key:fs.readFileSync(material('key.pem')), cert:fs.readFileSync(material('cert.pem'))}, (req,res) => {
    if (req.url === '/' + name) {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({name, versions:metadata, 'dist-tags':{latest:versions[1]}}));
    } else {
      const version = versions.find(v => req.url === '/' + v + '.tgz');
      if (!version) { res.writeHead(404); return res.end(); }
      res.end(archive.get(version));
    }
  });
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const registry = 'https://127.0.0.1:' + server.address().port;
  for (const version of versions) {
    metadata[version] = {name, version, dist:{tarball:registry + '/' + version + '.tgz',
      integrity:'sha512-' + crypto.createHash('sha512').update(archive.get(version)).digest('base64')}};
  }
  const env = { ...process.env, npm_config_cache:material('npm-cache'), npm_config_cafile:material('cert.pem'),
    npm_config_registry:registry, npm_config_fetch_retries:'0', DATA_DIR:material('data'), MAILBRIDGE_BEHAVIOR_PROFILE:'modern' };
  const native = async (...args) => JSON.parse((await execute(binary, ['plugins',...args], {env, cwd:root})).stdout);
  const reference = async () => JSON.parse((await execute(process.execPath,
    [path.resolve(__dirname, '../scripts/plugins.js'), 'list'], {env, cwd:root})).stdout);
  const id = 'fixture-provider';
  const first = await native('install', name+'@1.0.0');
  assert.deepEqual(first, {id, version:'1.0.0', enabled:false});
  await native('enable',id);
  const upgraded = await native('upgrade',name+'@1.1.0');
  assert.deepEqual(upgraded, {id, version:'1.1.0', enabled:true});
  assert.deepEqual(await native('list'), await reference());
  const reverted = await native('rollback',id);
  assert.deepEqual(reverted, {id, version:'1.0.0'});
  assert.equal((await native('list'))[0].enabled, true);
  assert.deepEqual(await native('list'), await reference());
  await native('disable',id);
  await native('remove',id);
  assert.deepEqual(await reference(), []);
});
