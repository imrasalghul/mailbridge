// Run the production binary through the same mail fixtures as the 1.4.5 server.
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const env = { ...process.env };
// macOS may spell a temporary directory through /var or /tmp symlinks.
// Plugin directory integrity checks compare the canonical release path.
if (process.platform === 'darwin') env.TMPDIR = fs.realpathSync(require('node:os').tmpdir());

function run(executable, args, settings = env) {
  const child = spawnSync(executable, args, { cwd: root, env: settings, stdio: 'inherit' });
  if (child.error) console.error(child.error.message);
  if (child.status !== 0) process.exit(child.status ?? 1);
}

run('cargo', ['test', '--workspace', '--locked', '--', '--include-ignored']);
run('cargo', ['build', '--locked', '--bin', 'mailbridge']);
const binary = path.resolve(root, env.CARGO_TARGET_DIR || 'target', 'debug',
  process.platform === 'win32' ? 'mailbridge.exe' : 'mailbridge');
const args = process.argv.slice(2);
if (!args.length) {
  const reference = { ...env };
  delete reference.MAILBRIDGE_TEST_BINARY;
  run(process.execPath, ['--test', 'test/server-integration.test.js'], reference);
}
run(process.execPath, ['--test', ...args], { ...env, MAILBRIDGE_TEST_BINARY: binary });
