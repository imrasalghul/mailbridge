// Copyright (c) 2026 Ra's al Ghul

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { readOptionalFile } = require('./atomic-files');
const { within, assertNoLinks, readRegistry, recordLocations, verifyRecord, mutateRegistry, installVersion } = require('./plugin-install');
const { pluginEnvironmentPrefix, pluginEnvironmentKeys } = require('./plugin-environment');

const PLUGIN_API_VERSION = 1;
const PLUGIN_TYPES = ['scanner', 'provider', 'middleware'];
const EXACT_PACKAGE_SPECIFIER = /^(?:@[a-z0-9._~-]+\/[a-z0-9._~-]+|[a-z0-9._~-]+)@(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9a-z-]+(?:\.[0-9a-z-]+)*)?(?:\+[0-9a-z-]+(?:\.[0-9a-z-]+)*)?$/i;
const PLUGIN_ID = /^[a-z][a-z0-9_-]{1,63}$/;

function assertExactPackageSpecifier(specifier) {
  const value = String(specifier || '').trim();
  if (!EXACT_PACKAGE_SPECIFIER.test(value)) throw new Error('Plugin package must use an exact name@x.y.z version');
  return value;
}

function normalizeManifest(manifest, source = 'plugin', { strict = false } = {}) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) throw new Error(source + ': manifest must be an object');
  if (manifest.apiVersion !== PLUGIN_API_VERSION) throw new Error(source + ': unsupported plugin API version');
  if (typeof manifest.id !== 'string' || !PLUGIN_ID.test(manifest.id)) throw new Error(source + ': invalid plugin id');
  if (!PLUGIN_TYPES.includes(manifest.type)) throw new Error(source + ': invalid plugin type');
  if (!['fail-open', 'fail-closed'].includes(manifest.failurePolicy)) throw new Error(source + ': invalid failure policy');
  if (typeof manifest.entrypoint !== 'string' || !manifest.entrypoint) throw new Error(source + ': entrypoint is required');
  if (path.isAbsolute(manifest.entrypoint) || manifest.entrypoint.split(/[\\/]/).includes('..')) throw new Error(source + ': entrypoint must stay inside the plugin directory');
  const normalizeFields = (value, label) => {
    if (Array.isArray(value)) return value.map(String);
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, schema]) => [String(key), schema && typeof schema === 'object' ? schema : { type: 'string' }]));
    throw new Error(source + ': ' + label + ' must be an array or schema object');
  };
  const config = normalizeFields(manifest.config, 'config');
  const secrets = normalizeFields(manifest.secrets, 'secrets');
  pluginEnvironmentKeys({ id: manifest.id, config, secrets }, { strict });
  return { apiVersion: PLUGIN_API_VERSION, id: manifest.id, version: String(manifest.version || ''), type: manifest.type, failurePolicy: manifest.failurePolicy, priority: Number.isFinite(manifest.priority) ? manifest.priority : 100, entrypoint: manifest.entrypoint, config, secrets, capabilities: Array.isArray(manifest.capabilities) ? manifest.capabilities.map(String) : [] };
}

function readManifest(pluginDirectory, { strict = false, expectedHash, manifestOnly = false } = {}) {
  if (strict) assertNoLinks(pluginDirectory);
  let contents;
  try { contents = readOptionalFile(path.join(pluginDirectory, 'mailbridge-plugin.json'), null, { allowSymlinks: !strict && expectedHash === undefined }); }
  catch { throw new Error('Plugin manifest is missing, unreadable, or invalid JSON'); }
  if (expectedHash !== undefined && (!contents || createHash('sha256').update(contents).digest('hex') !== expectedHash)) throw new Error('Plugin manifest integrity verification failed');
  let parsed;
  try { parsed = JSON.parse(contents); }
  catch { throw new Error('Plugin manifest is missing, unreadable, or invalid JSON'); }
  let manifest;
  try { manifest = normalizeManifest(parsed, 'plugin', { strict }); }
  catch (error) {
    // A broken loose manifest still owns its declared ID until it is repaired or removed.
    if (typeof parsed?.id === 'string' && PLUGIN_ID.test(parsed.id)) {
      error.pluginId = parsed.id;
      error.pluginVersion = String(parsed.version || '');
    }
    throw error;
  }
  if (strict && !manifestOnly) {
    const entrypoint = within(pluginDirectory, manifest.entrypoint);
    assertNoLinks(pluginDirectory, entrypoint);
    if (!fs.statSync(entrypoint).isFile()) throw new Error('Plugin entrypoint must be a regular file');
  }
  return manifest;
}

function runPluginProcess(options) { return require('./plugin-process').runPluginProcess(options); }
function createPluginExecutor(options) { return require('./plugin-process').createPluginExecutor(options); }

function managedRelease(record) {
  return Boolean(record?.release || record?.files || record?.legacySnapshot || (typeof record?.directory === 'string' && record.directory.startsWith('.versions/')));
}

function npmRelease(record) {
  if (!record || record.legacySnapshot || (record.source !== undefined && record.source !== 'npm')) return undefined;
  if (typeof record.release === 'string' && record.release.startsWith('.versions/') &&
      record.directory === `${record.release}/node_modules/${record.package}` && record.files?.['package-lock.json']) return record.release;
}

// The separator between an ID and field is also valid inside both. Compare
// complete environment keys across the entire registry, including disabled IDs.
function checkNamespaces(entries) {
  const ids = new Map();
  const keys = new Map();
  const unknown = [];
  const conflicts = new Map();
  const conflict = (first, second, repair) => {
    const error = `Plugin environment namespace collision between ${first.id} and ${second.id}; ${repair}`;
    conflicts.set(first, error);
    conflicts.set(second, error);
  };
  for (const entry of entries) {
    const prefix = pluginEnvironmentPrefix(entry.id);
    if (ids.has(prefix)) conflict(ids.get(prefix), entry, 'remove one registration or use distinct plugin IDs');
    else ids.set(prefix, entry);
    if (!entry.manifest) {
      unknown.push(entry);
      continue;
    }
    for (const key of pluginEnvironmentKeys(entry.manifest)) {
      if (keys.has(key)) conflict(keys.get(key), entry, 'remove one registration or upgrade to a release with distinct fields');
      else keys.set(key, entry);
    }
  }
  // An unreadable plugin still owns its namespace. Unrelated plugins can run.
  for (const entry of unknown) {
    const prefix = pluginEnvironmentPrefix(entry.id);
    for (const [key, owner] of keys) {
      if (key.startsWith(prefix)) conflict(owner, entry, 'restore or remove the unreadable registration before using overlapping keys');
    }
  }
  return entries.map(entry => {
    if (!conflicts.has(entry) || entry.error) return entry;
    const { manifest, directory, releaseDirectory, npmRelease, ...status } = entry;
    return { ...status, error: conflicts.get(entry) };
  });
}

function createPluginManager({ pluginDirectory, lockfilePath, strict = false, env = process.env, executor, log = () => {} } = {}) {
  let directory = path.resolve(pluginDirectory || path.join(process.cwd(), 'plugins'));
  if (!strict && fs.existsSync(directory)) directory = fs.realpathSync(directory);
  const lockPath = path.resolve(lockfilePath || path.join(directory, 'plugins.lock.json'));
  const loadLockfile = () => readRegistry(lockPath, { strict }) || { apiVersion: PLUGIN_API_VERSION, plugins: {} };
  function matches(entry, { type, capability }) {
    if (type && type !== entry.type) return Boolean(entry.error) && !PLUGIN_TYPES.includes(entry.type);
    if (!capability) return true;
    return Array.isArray(entry.capabilities) ? entry.capabilities.includes(capability) : Boolean(entry.error);
  }

  function legacyDirectory(id) {
    if (fs.existsSync(directory)) {
      for (const entry of fs.readdirSync(directory, { withFileTypes: true }).filter(item => item.isDirectory() && !item.name.startsWith('.'))) {
        const candidate = path.join(directory, entry.name);
        try { if (readManifest(candidate).id === id) return candidate; } catch { /* Preserve legacy discovery of other valid plugins. */ }
      }
    }
    return within(directory, id);
  }

  function registryPlugin(id, record, verify = strict, manifestOnly = false) {
    if (!PLUGIN_ID.test(id) || !record || typeof record !== 'object') throw new Error('Invalid plugin registry entry');
    let locations;
    let expectedHash;
    if (verify && !manifestOnly) {
      locations = verifyRecord(directory, record, { allowLegacy: !strict });
    } else if (verify || managedRelease(record)) {
      locations = recordLocations(directory, record);
      const filename = path.relative(locations.releaseDirectory, path.join(locations.directory, 'mailbridge-plugin.json')).split(path.sep).join('/');
      expectedHash = record.files[filename];
      if (typeof expectedHash !== 'string') throw new Error('Plugin manifest integrity inventory is missing');
    } else {
      locations = { directory: record.directory ? within(directory, record.directory) : legacyDirectory(id) };
    }
    const manifest = readManifest(locations.directory, { strict: verify && !record.legacySnapshot, expectedHash, manifestOnly });
    if (manifest.id !== id || record.version !== manifest.version) throw new Error('Installed plugin identity or version does not match lockfile');
    if (verify && (record.type !== manifest.type || record.failurePolicy !== manifest.failurePolicy || JSON.stringify(record.capabilities) !== JSON.stringify(manifest.capabilities))) throw new Error('Plugin contract does not match its locked metadata');
    return { ...locations, manifest };
  }

  function registryStatus(id, record, { verifyManaged = false, activeOnly = false, manifestOnly = false } = {}) {
    const enabled = record?.enabled !== false;
    const status = { id, enabled, package: record?.package, version: record?.version, type: record?.type, capabilities: Array.isArray(record?.capabilities) ? record.capabilities : undefined };
    try {
      const verify = strict || (verifyManaged && managedRelease(record));
      const onlyManifest = manifestOnly || (activeOnly && !verifyManaged && !enabled);
      const plugin = registryPlugin(id, record, verify, onlyManifest);
      if (verify && !onlyManifest && npmRelease(record)) status.npmRelease = record.release;
      return { ...status, type: plugin.manifest.type, capabilities: plugin.manifest.capabilities, ...plugin };
    } catch (error) { return { ...status, error: error.message }; }
  }

  function assertNamespaceAvailable(registry, manifest) {
    const candidate = { id: manifest.id, manifest };
    const prefix = pluginEnvironmentPrefix(manifest.id);
    const peers = Object.entries(registry.plugins).filter(([id]) => {
      if (id === manifest.id) return false;
      const peerPrefix = pluginEnvironmentPrefix(id);
      return peerPrefix.startsWith(prefix) || prefix.startsWith(peerPrefix);
    });
    const [checked] = checkNamespaces([candidate, ...peers.map(([id, record]) => registryStatus(id, record, { manifestOnly: true }))]);
    if (checked.error) throw new Error(checked.error);
  }

  function statuses(options = {}) {
    let registry;
    try { registry = readRegistry(lockPath, { strict }); }
    catch (error) { return [{ id: '(registry)', enabled: true, error: error.message }]; }
    if (registry) return checkNamespaces(Object.entries(registry.plugins).map(([id, record]) => registryStatus(id, record, options)));
    if (!fs.existsSync(directory)) return [];
    if (strict) return fs.readdirSync(directory, { withFileTypes: true }).some(item => (!item.name.startsWith('.') || item.name === '.versions') && (item.isDirectory() || item.isSymbolicLink()))
      ? [{ id: '(registry)', enabled: true, error: 'Strict plugin discovery requires an explicit registry lockfile' }] : [];
    return checkNamespaces(looseStatuses());
  }

  function looseStatuses() {
    if (!fs.existsSync(directory)) return [];
    return fs.readdirSync(directory, { withFileTypes: true }).filter(item => item.isDirectory() && !item.name.startsWith('.')).map(item => {
      const pluginDirectoryPath = path.join(directory, item.name);
      try {
        const manifest = readManifest(pluginDirectoryPath);
        return { id: manifest.id, enabled: true, version: manifest.version, type: manifest.type, capabilities: manifest.capabilities, directory: pluginDirectoryPath, manifest };
      } catch (error) { return { id: error.pluginId || item.name, version: error.pluginVersion, directory: pluginDirectoryPath, enabled: true, error: error.message }; }
    });
  }

  function discover(scope = {}, entries = statuses({ activeOnly: true })) {
    const result = [];
    for (const entry of entries) {
      if (!entry.enabled) continue;
      // Unknown contract metadata cannot safely be classified as unaffected.
      if (!matches(entry, scope)) continue;
      if (entry.error) {
        if (strict) throw new Error('Enabled plugin ' + entry.id + ' is unavailable: ' + entry.error);
        log('[Plugin]', 'Ignoring invalid plugin', { id: entry.id, error: entry.error });
      } else result.push({ directory: entry.directory, releaseDirectory: entry.releaseDirectory, manifest: entry.manifest });
    }
    return result;
  }

  function find(id, entries = statuses({ activeOnly: true })) {
    const plugin = entries.find(entry => entry.id === id);
    if (!plugin) throw new Error('Plugin is not installed: ' + id);
    if (!plugin.enabled) throw new Error('Plugin is disabled: ' + id);
    if (plugin.error) throw new Error('Plugin ' + id + ' is unavailable: ' + plugin.error);
    return { directory: plugin.directory, releaseDirectory: plugin.releaseDirectory, manifest: plugin.manifest };
  }

  async function invokeResolved(plugin, operation, payload, options = {}) {
    const request = { ...options, pluginDirectory: plugin.directory, releaseDirectory: plugin.releaseDirectory, manifest: plugin.manifest, operation, payload, strict, env, log };
    return executor ? executor.run(request) : runPluginProcess(request);
  }

  async function invoke(id, operation, payload, options = {}) {
    return invokeResolved(find(id), operation, payload, options);
  }

  function ensureRecord(registry, id) {
    if (!PLUGIN_ID.test(String(id))) throw new Error('Invalid plugin ID');
    if (Object.hasOwn(registry.plugins, id)) return registry.plugins[id];
    if (strict) throw new Error('Plugin is not installed: ' + id);
    const plugin = find(id);
    return registry.plugins[id] = { directory: path.relative(directory, plugin.directory).split(path.sep).join('/'), version: plugin.manifest.version, type: plugin.manifest.type, capabilities: plugin.manifest.capabilities, failurePolicy: plugin.manifest.failurePolicy, enabled: true };
  }

  function initialPlugins() {
    if (strict) return {};
    const entries = looseStatuses().filter(entry => entry.version !== undefined);
    if (new Set(entries.map(entry => entry.id)).size !== entries.length) throw new Error('Duplicate loose plugin IDs; move one directory out of the plugin root before creating a registry');
    return Object.fromEntries(entries.map(entry => {
      let packageName;
      try { packageName = JSON.parse(readOptionalFile(path.join(entry.directory, 'package.json'), 'utf8', { allowSymlinks: true })).name; } catch { /* Loose development plugins need not have package metadata. */ }
      return [entry.id, { directory: path.relative(directory, entry.directory).split(path.sep).join('/'), version: entry.version, type: entry.type, capabilities: entry.capabilities, failurePolicy: entry.manifest?.failurePolicy, enabled: true, ...(packageName ? { package: packageName } : {}) }];
    }));
  }

  function validateActivation(registry, id, record, validateManifest) {
    const { manifest } = registryPlugin(id, record, strict || managedRelease(record));
    assertNamespaceAvailable(registry, manifest);
    if (validateManifest) validateManifest(manifest);
    return manifest;
  }

  function setEnabled(id, enabled, { validateManifest } = {}) {
    return mutateRegistry(directory, lockPath, registry => {
      const record = ensureRecord(registry, id);
      if (enabled) validateActivation(registry, id, record, validateManifest);
      record.enabled = enabled;
      return { id, enabled };
    }, { strict, initialPlugins });
  }

  // Setup can spend minutes prompting. Recheck every selected immutable
  // release under the writer lock before saving settings or enabling any ID.
  function enableConfigured(selections, { validateManifest, requiredProvider, beforeEnable = () => {} } = {}) {
    return mutateRegistry(directory, lockPath, registry => {
      if (requiredProvider) {
        const record = Object.hasOwn(registry.plugins, requiredProvider) && registry.plugins[requiredProvider];
        if (!record || record.enabled === false) throw new Error(`Selected provider ${requiredProvider} is disabled or unavailable; rerun setup`);
        if (validateActivation(registry, requiredProvider, record, validateManifest).type !== 'provider') throw new Error(`Selected provider ${requiredProvider} changed type; rerun setup`);
      }
      for (const selection of selections) {
        const record = Object.hasOwn(registry.plugins, selection.id) && registry.plugins[selection.id];
        if (!selection.npmRelease || npmRelease(record) !== selection.npmRelease) throw new Error(`Selected release for ${selection.id} changed or is not a managed npm release; rerun setup`);
        validateActivation(registry, selection.id, record, validateManifest);
      }
      beforeEnable();
      for (const { id } of selections) registry.plugins[id].enabled = true;
      return selections.map(({ id }) => id);
    }, { strict, initialPlugins, publish: selections.length > 0 });
  }

  function remove(id) {
    return mutateRegistry(directory, lockPath, registry => {
      ensureRecord(registry, id);
      delete registry.plugins[id];
      // Retired trees are retained: a process may still have dependencies to load.
      return { id, removed: true };
    }, { strict, initialPlugins });
  }

  function rollback(id, { validateManifest } = {}) {
    return mutateRegistry(directory, lockPath, registry => {
      const current = ensureRecord(registry, id);
      const [previous, ...older] = current.previous || [];
      if (!previous) throw new Error('Plugin has no previous version: ' + id);
      const plugin = registryPlugin(id, previous, true);
      assertNamespaceAvailable(registry, plugin.manifest);
      if (validateManifest) validateManifest(plugin.manifest);
      registry.plugins[id] = { ...previous, enabled: current.enabled !== false, previous: [{ ...current, previous: undefined }, ...older] };
      return { id, version: previous.version };
    }, { strict, initialPlugins });
  }

  const install = (specifier, options = {}) => installVersion(specifier, { ...options, root: directory, lockPath, strict, readManifest, initialPlugins, resolveLegacyDirectory: legacyDirectory, assertSpecifier: assertExactPackageSpecifier, assertNamespaceAvailable, log });
  return { directory, lockfilePath: lockPath, apiVersion: PLUGIN_API_VERSION, discover, status: statuses, list: statuses, find, invoke, invokeResolved, loadLockfile, install, upgrade: (specifier, options = {}) => install(specifier, { ...options, upgrade: true }), rollback, enableConfigured, enable: (id, options) => setEnabled(id, true, options), disable: id => setEnabled(id, false), remove };
}

function installExactPlugin(specifier, options = {}) { return createPluginManager(options).install(specifier, options); }

module.exports = { PLUGIN_API_VERSION, assertExactPackageSpecifier, createPluginManager, createPluginExecutor, installExactPlugin, normalizeManifest, readManifest, runPluginProcess };
