// Source installations keep the established npm commands and packaged installations
// use the prebuilt binary adjacent to this project's package.json.
const { spawn, spawnSync } = require('node:child_process');
const { existsSync } = require('node:fs');
const { constants } = require('node:os');
const path = require('node:path');

function buildBinary(root, { release = false, env = process.env } = {}) {
  const args = ['build', '--locked', '--bin', 'mailbridge', '--message-format=json-render-diagnostics'];
  if (release) args.push('--release');
  const build = spawnSync('cargo', args, {
    cwd: root, env, stdio: ['inherit', 'pipe', 'inherit'], encoding: 'utf8', maxBuffer: 32 * 1024 * 1024,
  });
  if (build.error) throw build.error;
  if (build.status !== 0) throw Object.assign(new Error('Cargo could not build Mailbridge.'), { exitCode: build.status || 1 });
  for (const line of build.stdout.trimEnd().split(/\r?\n/)) {
    const message = JSON.parse(line);
    if (message.reason === 'compiler-artifact' && message.target.name === 'mailbridge' && message.executable) {
      return message.executable;
    }
  }
  throw new Error('Cargo did not report a Mailbridge executable.');
}

function main(args) {
  const root = path.resolve(__dirname, '..');
  const name = process.platform === 'win32' ? 'mailbridge.exe' : 'mailbridge';
  let executable = path.join(root, name);
  if (!existsSync(executable)) {
    try {
      executable = buildBinary(root, { release: true });
    } catch (error) {
      console.error(error.code === 'ENOENT' ? 'Building the Mailbridge backend requires Cargo on PATH.' : error.message);
      process.exitCode = error.exitCode || 1;
      return;
    }
  }
  const child = spawn(executable, args, { stdio: 'inherit', windowsHide: true });
  const handlers = new Map(['SIGTERM', 'SIGINT'].map(signal => [signal, () => child.kill(signal)]));
  for (const [signal, handler] of handlers) process.on(signal, handler);
  child.once('error', error => { console.error(error.message); process.exitCode = 1; });
  child.once('close', (code, signal) => {
    for (const [signal, handler] of handlers) process.off(signal, handler);
    process.exitCode = code ?? (128 + (constants.signals[signal] || 0));
  });
}
if (require.main === module) main(process.argv.slice(2));
module.exports = { main, buildBinary };
