// Copyright (c) 2026 Ra's al Ghul

function pluginReadiness(entries, { strict, requiredProvider, environment }) {
  let ready = true;
  let inboundReady = true;
  const plugins = entries.map(entry => {
    let state = 'disabled';
    if (entry.enabled) {
      let available = !entry.error;
      if (available) {
        try { environment(entry.manifest); } catch { available = false; }
      }
      state = available ? 'ready' : 'unavailable';
      if (!available && (strict || !entry.error)) {
        ready = false;
        // An unreadable registry or an unclassified record may include inbound plugins.
        if (entry.type !== 'provider') inboundReady = false;
      }
    }
    return { id: entry.id, version: entry.version, type: entry.type, enabled: entry.enabled, state };
  });
  if (requiredProvider && !plugins.some(p => p.id === requiredProvider && p.type === 'provider' && p.state === 'ready')) ready = false;
  return { ready, inboundReady, plugins };
}

function createPluginReadinessMonitor(read, intervalMs = 30_000) {
  const unavailable = { ready: false, inboundReady: false, plugins: [] };
  let snapshot = unavailable;
  let checkedAt;
  let pending;
  let timer;

  function refresh() {
    if (!pending) {
      pending = Promise.resolve().then(read).catch(() => unavailable).then(value => {
        snapshot = value;
        checkedAt = Date.now();
        return value;
      }).finally(() => { pending = null; });
    }
    return pending;
  }

  async function start() {
    await refresh();
    timer = setInterval(refresh, intervalMs);
    timer.unref();
  }

  const current = () => checkedAt === undefined || Date.now() - checkedAt > intervalMs * 2 ? unavailable : snapshot;
  return { start, current, refresh, close: () => clearInterval(timer) };
}

module.exports = { pluginReadiness, createPluginReadinessMonitor };
