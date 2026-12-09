// The source launcher must use the binary Cargo built, including target-directory
// overrides, while leaving the mail gateway's working directory up to its caller.
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

test('source launcher honors Cargo target configuration and the caller working directory', t => {
  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'mailbridge-launcher-'));
  t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
  const project = path.join(fixture, 'source');
  const caller = path.join(fixture, 'operator');
  fs.mkdirSync(path.join(project, 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(project, 'src'));
  fs.mkdirSync(caller);
  fs.mkdirSync(path.join(project, '.cargo'));
  fs.writeFileSync(path.join(project, '.cargo/config.toml'), '[build]\ntarget-dir = "operator-build"\n');
  fs.writeFileSync(path.join(project, 'Cargo.toml'), '[package]\nname="mailbridge"\nversion="0.1.0"\nedition="2024"\n');
  fs.writeFileSync(path.join(project, 'src/main.rs'),
    'fn main() { println!("{}", std::env::current_dir().unwrap().display()); println!("{}", std::env::args().skip(1).collect::<Vec<_>>().join(" ")); }');
  const launcher = path.join(project, 'scripts/native.cjs');
  fs.copyFileSync(path.resolve(__dirname, '../scripts/native.cjs'), launcher);
  const env = { ...process.env, CARGO_NET_OFFLINE: 'true' };
  delete env.CARGO_TARGET_DIR;
  delete env.CARGO_BUILD_TARGET_DIR;
  const lock = spawnSync('cargo', ['generate-lockfile'], { cwd: project, env, encoding: 'utf8' });
  assert.equal(lock.status, 0, lock.stderr);
  const child = spawnSync(process.execPath, [launcher, 'queue', 'list'], { cwd: caller, env, encoding: 'utf8' });
  assert.equal(child.status, 0, child.stderr);
  const [directory, args] = child.stdout.trimEnd().split(/\r?\n/);
  assert.equal(fs.realpathSync(directory), fs.realpathSync(caller));
  assert.equal(args, 'queue list');
});
