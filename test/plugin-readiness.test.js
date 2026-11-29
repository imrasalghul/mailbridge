const test = require('node:test');
const assert = require('node:assert/strict');
const { createPluginReadinessMonitor, pluginReadiness } = require('../lib/plugin-readiness');

test('disabled plugins do not need settings and missing configured providers affect general readiness only', () => {
  const entries = [{ id: 'outgoing', type: 'provider', enabled: false, error: 'missing release' }];
  const options = { strict: true, environment: () => assert.fail('disabled plugin settings must not be loaded') };
  const snapshot = pluginReadiness(entries, options);
  assert.equal(snapshot.ready, true);
  assert.equal(snapshot.inboundReady, true);
  assert.equal(snapshot.plugins[0].state, 'disabled');
  const configured = pluginReadiness(entries, { ...options, requiredProvider: 'outgoing' });
  assert.equal(configured.ready, false);
  assert.equal(configured.inboundReady, true);
});

test('cached readiness expires during a stalled verification and recovers after a fresh scan', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval'] });
  const healthy = { ready: true, inboundReady: true, plugins: [] };
  let read = () => healthy;
  const monitor = createPluginReadinessMonitor(() => read(), 1000);
  t.after(() => monitor.close());
  assert.equal(monitor.current().inboundReady, false);
  await monitor.start();
  assert.deepEqual(monitor.current(), healthy);

  let complete;
  read = () => new Promise(resolve => { complete = resolve; });
  t.mock.timers.tick(1000);
  await Promise.resolve();
  assert.equal(typeof complete, 'function', 'interval must refresh without a public probe');
  const pending = monitor.refresh();
  t.mock.timers.tick(1001);
  assert.equal(monitor.current().ready, false);
  complete(healthy);
  await pending;
  assert.equal(monitor.current().ready, true);

  read = () => { throw new Error('inspection failed'); };
  await monitor.refresh();
  assert.equal(monitor.current().inboundReady, false);
  read = () => healthy;
  await monitor.refresh();
  assert.deepEqual(monitor.current(), healthy);
});
