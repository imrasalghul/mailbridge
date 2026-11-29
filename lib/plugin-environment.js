const { readOptionalFile } = require('./atomic-files');

const pluginPrefix = 'MAILBRIDGE_PLUGIN_';
// Runtime, setup, and child protocol variables share the historical plugin prefix.
const hostPluginKeys = new Set([
  'DIR', 'LOCKFILE', 'CONFIG_FILE', 'STRICT', 'MAX_CONCURRENT', 'MAX_PENDING',
  'WAIT_TIMEOUT_MS', 'TIMEOUT_MS', 'MEMORY_MB', 'SANDBOX', 'DOCKER_IMAGE', 'DOCKER_NETWORK',
  'ID', 'API_VERSION', 'CONFIG_JSON', 'SECRETS_JSON'
].map(suffix => pluginPrefix + suffix));
const protectedSecrets = new Set(['QUEUE_MASTER_KEY', 'WEBHOOK_SECRET', 'CLOUDFLARE_SEND_WEBHOOK_SECRET', 'CLOUDFLARED_TUNNEL_TOKEN']);
// These settings belong to Mailbridge, its older built-in providers, or its
// host tooling. A plugin may have a scoped setting of its own with that name.
const hostGlobalNames = new Set([
  'PORT', 'PATH', 'HOME', 'DATA_DIR', 'EMAIL', 'MAIL_QUEUE', 'MAIL_STORE',
  'SENDGRID_FROM_FALLBACK', 'RESEND_BASE_URL', 'MAILGUN_BASE_URL', 'MAILGUN_DOMAIN'
]);
const hostGlobalPrefixes = [
  'AI_', 'AUDIT_LOG_', 'AWS_', 'CF_', 'CLOUDFLARE_', 'CLOUDFLARED_', 'DOCKER_', 'GITHUB_', 'GPG_',
  'LOCAL_MAIL_', 'MAILBRIDGE_', 'MAIL_QUEUE_', 'MAIL_STORE_', 'NODE_', 'NPM_', 'POSTMARK_', 'QUEUE_',
  'R2_', 'RELAY_', 'SA_', 'SECRETS_DB_', 'SMTP_RELAY_', 'SPAM_', 'SPAMASSASSIN_', 'SPAMC_',
  'SPAMD_', 'SPAMHAUS_', 'SSH_', 'WRANGLER_'
];

function allowsGlobalFallback(name) {
  const upper = name.toUpperCase();
  return !hostGlobalNames.has(upper) && !hostGlobalPrefixes.some(prefix => upper.startsWith(prefix));
}

function ownValue(object, name) {
  if (Object.hasOwn(object, name)) return object[name];
}

function pluginEnvironmentPrefix(pluginId) {
  return pluginPrefix + pluginId.toUpperCase().replace(/-/g, '_') + '_';
}

function pluginEnvironmentKey(pluginId, name) {
  const key = pluginEnvironmentPrefix(pluginId) + name;
  if (hostPluginKeys.has(key.toUpperCase())) throw new Error(`Plugin ${pluginId} field ${name} uses a reserved host environment key; rename the field`);
  return key;
}

function fields(definition) {
  return Array.isArray(definition) ? definition.map(name => [name, {}]) : Object.entries(definition || {});
}

function pluginEnvironmentKeys(manifest, { strict = false } = {}) {
  const keys = new Set();
  for (const kind of ['config', 'secrets']) {
    for (const [name] of fields(manifest[kind])) {
      if (typeof name !== 'string' || !name || /[\x00-\x1f\x7f=]/.test(name) || ['__proto__', 'prototype', 'constructor'].includes(name) || (strict && !/^[a-zA-Z][a-zA-Z0-9_]*$/.test(name))) {
        throw new Error('Invalid plugin field name');
      }
      const upper = name.toUpperCase();
      if (kind === 'secrets' && (upper.startsWith('MAILBRIDGE_') || protectedSecrets.has(upper))) {
        throw new Error(`Plugin ${manifest.id} cannot request a protected secret; rename the field and use a scoped credential`);
      }
      const key = pluginEnvironmentKey(manifest.id, name).toUpperCase();
      if (keys.has(key)) throw new Error(`Duplicate plugin field namespace in ${manifest.id}; rename the overlapping field`);
      keys.add(key);
    }
  }
  return keys;
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function loadPluginConfig(filePath, { strict = false, allowSymlinks = !strict, log = () => {} } = {}) {
  try {
    const contents = readOptionalFile(filePath, 'utf8', { allowSymlinks });
    if (contents === undefined) return {};
    const config = JSON.parse(contents);
    if (!isRecord(config) || Object.values(config).some(value => !isRecord(value))) throw new Error('Invalid shape');
    return config;
  } catch {
    if (strict) throw new Error('Invalid plugin configuration; check its file and settings');
    log('[Plugin] Ignoring invalid plugin configuration');
    return {};
  }
}

function typedValue(value, schema, label) {
  if (value === undefined || value === null || value === '') {
    if (schema.default !== undefined) value = schema.default;
    else if (schema.required) throw new Error(`Missing required plugin setting ${label}`);
    else return undefined;
  }
  const type = schema.type || 'string';
  if (type === 'boolean') {
    if (typeof value !== 'boolean') {
      if (/^(true|false)$/i.test(String(value))) value = String(value).toLowerCase() === 'true';
      else throw new Error(`Invalid boolean plugin setting ${label}`);
    }
  } else if (type === 'number' || type === 'integer') {
    if (typeof value === 'string' && value.trim()) value = Number(value);
    if (typeof value !== 'number' || !Number.isFinite(value) || (type === 'integer' && !Number.isInteger(value))) throw new Error(`Invalid numeric plugin setting ${label}`);
    if ((schema.minimum !== undefined && value < schema.minimum) || (schema.maximum !== undefined && value > schema.maximum)) throw new Error(`Plugin setting outside allowed range: ${label}`);
  } else if (type === 'string' || type === 'secret') {
    if (typeof value !== 'string') throw new Error(`Invalid string plugin setting ${label}`);
  } else {
    throw new Error(`Unsupported plugin setting type: ${label}`);
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) throw new Error(`Invalid choice for plugin setting ${label}`);
  return value;
}

function pluginEnvironment(manifest, { env = process.env, config = {}, strict = false } = {}) {
  pluginEnvironmentKeys(manifest, { strict });
  const configured = ownValue(config, manifest.id) || {};
  const result = { config: strict ? {} : { ...configured }, secrets: {} };
  for (const [name, schema] of fields(manifest.config)) {
    const key = pluginEnvironmentKey(manifest.id, name);
    const scoped = ownValue(env, key);
    const value = scoped !== undefined ? scoped : ownValue(configured, name);
    if (strict) {
      const validated = typedValue(value, schema, `${manifest.id}.${name}`);
      if (validated !== undefined) result.config[name] = validated;
    } else if (value !== undefined) result.config[name] = value;
  }
  for (const [name, schema] of fields(manifest.secrets)) {
    const key = pluginEnvironmentKey(manifest.id, name);
    let value = ownValue(env, key);
    if (value === undefined && !strict && allowsGlobalFallback(name)) value = ownValue(env, name);
    if (strict && schema.required && (value === undefined || value === '')) throw new Error(`Missing required secret ${manifest.id}.${name}`);
    if (value !== undefined) result.secrets[name] = value;
  }
  return result;
}

module.exports = { pluginEnvironment, pluginEnvironmentKey, pluginEnvironmentPrefix, pluginEnvironmentKeys, loadPluginConfig };
