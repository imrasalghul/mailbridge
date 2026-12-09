// Administrative calls into the v1 npm registry and release-integrity implementation.
// This module never executes a plugin. The native host runs health checks.
const { createPluginManager } = require('./plugin-manager');
const { pluginEnvironment, loadPluginConfig } = require('./plugin-environment');

exports.administer = function administer(options) {
  const { command, target, strict } = options;
  const manager = createPluginManager(options);
  const environment = manifest => pluginEnvironment(manifest, {
    strict, config: loadPluginConfig(options.configFile, { strict })
  });
  try {
    if (command === 'list') {
      return { result: manager.status().map(({ id, version, type, enabled, error }) =>
        ({ id, version, type, enabled, ...(error ? { error } : {}) })) };
    }
    if (command === 'test') {
      const entry = manager.status({ verifyManaged: true }).find(e => e.id === target);
      if (!entry || entry.error) throw new Error(entry?.error || 'Plugin is not installed');
      const { id, version, type, enabled, capabilities, directory, releaseDirectory, manifest } = entry;
      return { result: { id, version, type, enabled, capabilities, directory, releaseDirectory,
        rank: 0, entrypoint: manifest.entrypoint, failurePolicy: manifest.failurePolicy, settings: environment(manifest) } };
    }
    if (!['install', 'enable', 'disable', 'upgrade', 'rollback', 'remove'].includes(command)) throw new Error('Unknown plugin operation');
    const validate = ['enable', 'upgrade', 'rollback'].includes(command);
    const result = manager[command](target, validate ? { validateManifest: environment } : {});
    if (!result.manifest) return { result };
    const { id, version } = result.manifest;
    return { result: { id, version, enabled: manager.status().find(entry => entry.id === id)?.enabled } };
  } catch (error) {
    return { error: error.message || 'Plugin command failed' };
  }
};
