// Runs as root inside the disposable package build container after apt install.
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const app = '/opt/mailbridge/app';
const binary = '/usr/bin/mailbridge';
const scripts = require(path.join(app, 'package.json')).scripts;
const commands = {
  start: ['server.js', []],
  setup: ['scripts/setup.js', []],
  queue: ['scripts/queue.js', [[], ['list'], ['retry', 'example-id'], ['retry', '--all'], ['delete', 'example-id', '--yes']]],
  plugins: ['scripts/plugins.js', [[], ['list'], ['enable', 'example'], ['disable', 'example'], ['test', 'example'],
    ['install', '@example/pkg@1.2.3'], ['upgrade', '@example/pkg@2.0.0'], ['rollback', 'example'], ['remove', 'example']]]
};
assert.deepEqual(Object.keys(scripts).filter(command => command !== 'test').sort(), Object.keys(commands).sort());

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mailbridge-cli-'));
try {
  // Observe Node's actual entry point without starting the service, prompting for keys,
  // modifying the plugin registry or deleting mail. A nonzero exit also stops setup's shell wrapper.
  fs.chmodSync(dir, 0o755);
  const probe = path.join(dir, 'argv.cjs');
  fs.writeFileSync(probe, 'process.stdout.write(JSON.stringify(process.argv.slice(1))); process.exit(42);', { mode: 0o644 });
  function check(argv, script, args) {
    const child = spawnSync(binary, argv, { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '--require=' + probe } });
    assert.equal(child.status, 42, child.stderr || 'Unexpected exit from mailbridge ' + argv.join(' '));
    assert.deepEqual(JSON.parse(child.stdout), [path.join(app, script), ...args]);
  }
  check([], 'server.js', []);
  for (const [command, [script, cases]] of Object.entries(commands)) {
    for (const args of cases.length ? cases : [[]]) {
      const operatorArgs = args.length ? args : ['list'];
      const expected = command === 'start' ? [] : command === 'setup' ? ['--system'] : ['--system', ...operatorArgs];
      check([command, ...args], script, expected);
      check(['run', command, ...args], script, expected);
    }
  }
  check(['run', 'queue', '--', 'retry', '--all'], 'scripts/queue.js', ['--system', 'retry', '--all']);
  assert.notEqual(spawnSync(binary, ['run', 'unknown']).status, 0);
  assert.match(execFileSync(binary, ['--help'], { encoding: 'utf8' }), /queue delete ID --yes/);
  assert.equal(execFileSync(binary, ['run', 'queue'], { encoding: 'utf8' }), '');
  assert.equal(execFileSync(binary, ['queue', 'retry', '--all'], { encoding: 'utf8' }), '');
  assert.deepEqual(JSON.parse(execFileSync(binary, ['plugins', 'list'], { encoding: 'utf8' })), []);
  const serviceUid = Number(execFileSync('id', ['-u', 'mailbridge'], { encoding: 'utf8' }));
  assert.equal(fs.statSync('/var/lib/mailbridge/secrets.db').uid, serviceUid);
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
