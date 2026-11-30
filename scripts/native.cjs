// Source installations keep the established npm commands and packaged installations
// use the prebuilt binary adjacent to this project's package.json.
const { spawn, spawnSync } = require('node:child_process');
const { existsSync } = require('node:fs');
const { constants } = require('node:os');
const path = require('node:path');

function main(args) {
  const root = path.resolve(__dirname, '..');
  const name = process.platform === 'win32' ? 'mailbridge.exe' : 'mailbridge';
  let executable = path.join(root, name);
  if (!existsSync(executable)) {
    const build = spawnSync('cargo', ['build', '--locked', '--release', '--bin', 'mailbridge'], { cwd: root, stdio: 'inherit' });
    if (build.error || build.status !== 0) {
      if (build.error) console.error('Building the Mailbridge backend requires Cargo on PATH.');
      process.exitCode = build.status || 1;
      return;
    }
    executable = path.resolve(root, process.env.CARGO_TARGET_DIR || 'target', 'release', name);
  }
  const child = spawn(executable, args, { stdio: 'inherit', windowsHide: true });
  const handlers = new Map(['SIGTERM', 'SIGINT'].map(signal => [signal, () => child.kill(signal)]));
  for (const [signal, handler] of handlers) process.on(signal, handler);
  child.once('error', error => { console.error(error.message); process.exitCode = 1; });
  child.once('exit', (code, signal) => {
    for (const [signal, handler] of handlers) process.off(signal, handler);
    process.exitCode = code ?? (128 + (constants.signals[signal] || 0));
  });
}
if (require.main === module) main(process.argv.slice(2));
module.exports = { main };
