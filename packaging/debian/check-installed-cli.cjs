// Runs after apt install in the disposable native package build container.
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const binary = '/usr/bin/mailbridge';
const run = args => execFileSync(binary, args, { encoding: 'utf8' });
for (const prefix of [[], ['run']]) {
  for (const command of ['setup', 'start', 'plugins', 'queue']) {
    assert.match(run([...prefix, command, '--help']), /queue delete ID --yes/);
  }
  assert.equal(run([...prefix, 'queue']), '');
  assert.equal(run([...prefix, 'queue', '--', 'retry', '--all']), '');
  assert.deepEqual(JSON.parse(run([...prefix, 'plugins', 'list'])), []);
  assert.deepEqual(JSON.parse(run([...prefix, 'plugins', 'bundled'])).map(row => row.id).sort(),
    ['bundled:aws', 'bundled:azure', 'bundled:resend', 'bundled:sendgrid']);
}
assert.notEqual(spawnSync(binary, ['run', 'unknown']).status, 0);
assert.notEqual(spawnSync(binary, ['queue', 'delete', 'unknown']).status, 0);
const uid = Number(execFileSync('id', ['-u', 'mailbridge'], { encoding: 'utf8' }));
assert.equal(fs.statSync('/var/lib/mailbridge/secrets.db').uid, uid);

const probe = execFileSync('runuser', ['-u', 'mailbridge', '--', 'env', 'MAILBRIDGE_PLUGIN_RESEND_API_KEY=fixture',
  binary, 'plugins', 'test', 'bundled:resend'], { encoding: 'utf8' });
assert.equal(JSON.parse(probe).id, 'bundled:resend');
