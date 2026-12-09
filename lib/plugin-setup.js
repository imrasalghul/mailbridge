// Copyright (c) 2026 Ra's al Ghul
// The Rust wizard shares its npm registry with the v1 CLI. The writer lock
// stays held while Rust publishes settings. EOF aborts activation.
'use strict';

const fs = require('node:fs');
const { createPluginManager, assertExactPackageSpecifier } = require('./plugin-manager');
const { pluginEnvironment } = require('./plugin-environment');

function readLine() {
  const parts = [];
  const buffer = Buffer.alloc(32 * 1024);
  for (;;) {
    const size = fs.readSync(0, buffer, 0, buffer.length, null);
    if (!size) throw new Error('Setup communication closed');
    const chunk = buffer.subarray(0, size);
    const newline = chunk.indexOf(10);
    if (newline >= 0) {
      parts.push(Buffer.from(chunk.subarray(0, newline)));
      return Buffer.concat(parts).toString('utf8');
    }
    parts.push(Buffer.from(chunk));
  }
}

function reply(result) {
  fs.writeSync(1, JSON.stringify(result) + '\n');
}

function candidate(manager, specifier) {
  const spec = assertExactPackageSpecifier(specifier);
  const existing = manager.status({ verifyManaged: true }).find(entry =>
    !entry.enabled && entry.package && entry.package + '@' + entry.version === spec);
  if (existing?.error) throw new Error('Cannot configure ' + existing.id + ': ' + existing.error);
  if (existing && !existing.npmRelease) {
    throw new Error('Upgrade ' + existing.id + ' to a verified npm release before selecting it in setup');
  }
  const { manifest, npmRelease } = existing || manager.install(spec);
  return { manifest, npmRelease };
}

function handle(request) {
  const manager = createPluginManager(request.registry);
  const validateManifest = manifest => pluginEnvironment(manifest, {
    strict: request.registry.strict,
    config: request.config,
    env: request.env
  });

  switch (request.op) {
    case 'providers':
      return manager.discover().filter(entry => entry.manifest.type === 'provider').map(entry => entry.manifest.id);
    case 'candidate':
      return candidate(manager, request.spec);
    case 'validate':
      validateManifest(request.manifest || manager.find(request.id).manifest);
      return true;
    case 'commit':
      manager.enableConfigured(request.selections, {
        requiredProvider: request.requiredProvider,
        validateManifest,
        beforeEnable() {
          reply({ locked: true });
          if (readLine() !== 'saved') throw new Error('Configuration was not saved');
        }
      });
      return { committed: true };
    default:
      throw new Error('Unrecognized registry operation');
  }
}

try {
  reply(handle(JSON.parse(readLine())));
} catch (error) {
  // Only host-generated validation errors are returned. When Rust rejects a
  // stale configuration, it already has the diagnostic and closes both pipes.
  try {
    reply({ error: error.message });
  } catch (writeError) {
    if (writeError.code !== 'EPIPE') throw writeError;
  }
  process.exitCode = 1;
}
