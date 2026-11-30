// Copyright (c) 2026 Ra's al Ghul
// The Rust host shares registry integrity, npm layout and setting validation
// with the v1 operator CLI. This helper never loads a plugin entrypoint.
'use strict';

const fs = require('node:fs');
const { createPluginManager } = require('./plugin-manager');
const { loadPluginConfig, pluginEnvironment } = require('./plugin-environment');

function inspect(options) {
  if (options.command) return require('./plugin-admin').administer(options);
  const { strict, scope } = options;
  const manager = createPluginManager(options);
  const entries = manager.status({ activeOnly: true });
  const applies = manifest => scope === 'all' || (scope === 'inbound'
    ? manifest.type === 'middleware' || (manifest.type === 'scanner' && manifest.capabilities.some(c => c === 'classification' || c === 'reputation'))
    : manifest.type === 'provider' && manifest.id === scope.provider);
  let config = options.legacyConfig;
  let configError;
  if (strict && entries.some(e => e.enabled && !e.error && applies(e.manifest))) {
    try { config = loadPluginConfig(options.configFile, { strict }); }
    catch (error) { configError = error.message; }
  }
  const ordered = [...entries].filter(e => e.manifest).sort((a, b) =>
    a.manifest.priority - b.manifest.priority || a.id.localeCompare(b.id));
  const ranks = new Map(ordered.map((e, index) => [e, index]));
  return entries.map(entry => {
    const { manifest, id, version, type, enabled, capabilities, directory, releaseDirectory, error } = entry;
    let settings, settingsError;
    if (enabled && manifest && applies(manifest)) {
      try {
        if (configError) throw new Error(configError);
        settings = pluginEnvironment(manifest, { strict, config });
      } catch (cause) { settingsError = cause.message; }
    }
    return { id, version: typeof version === 'string' ? version : undefined,
      type: typeof type === 'string' ? type : undefined, enabled,
      capabilities: capabilities?.filter(c => typeof c === 'string'), directory, releaseDirectory, error, settings, settingsError,
      entrypoint: manifest?.entrypoint, failurePolicy: manifest?.failurePolicy, rank: ranks.get(entry) };
  });
}

try {
  const options = JSON.parse(fs.readFileSync(0, 'utf8'));
  process.stdout.write(JSON.stringify(inspect(options)));
} catch {
  // The parent emits a host-generated error. Never print settings or secrets.
  process.exitCode = 1;
}
