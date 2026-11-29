// Copyright (c) 2026 Ra's al Ghul

const { Worker, isMainThread, parentPort, workerData } = require('node:worker_threads');
const { createPluginManager } = require('./plugin-manager');

// No plugin code runs in this thread. Only the host's registry and integrity checks run here.
if (!isMainThread && workerData?.inspectMailbridgePlugins) {
  const manager = createPluginManager(workerData.options);
  parentPort.on('message', () => {
    try { parentPort.postMessage({ entries: manager.status({ activeOnly: true }) }); }
    catch { parentPort.postMessage({ failed: true }); }
  });
}

function createPluginInspector(options) {
  let worker;
  let active;
  let next;
  let previous = Promise.resolve();
  let closed = false;
  const unavailable = () => new Error('Plugin integrity inspection unavailable');

  function startWorker() {
    const thread = new Worker(__filename, { env: {}, workerData: { inspectMailbridgePlugins: true, options } });
    thread.on('message', ({ entries, failed }) => {
      if (!active || worker !== thread) return;
      if (failed) active.reject(unavailable());
      else active.resolve(entries);
      active = null;
    });
    const stopped = () => {
      if (worker !== thread) return;
      worker = null;
      active?.reject(unavailable());
      active = null;
    };
    thread.on('error', stopped);
    thread.on('exit', stopped);
    return thread;
  }

  function inspect() {
    // Readers arriving during an inventory share the following scan. A mail operation
    // never reuses a scan that began before it requested verification.
    if (next) return next;
    next = previous.catch(() => {}).then(() => {
      next = null;
      if (closed) throw unavailable();
      worker ??= startWorker();
      return new Promise((resolve, reject) => {
        active = { resolve, reject };
        worker.postMessage(null);
      });
    });
    previous = next;
    return next;
  }

  async function close() {
    closed = true;
    if (worker) await worker.terminate();
  }

  return { inspect, close };
}

module.exports = { createPluginInspector };
