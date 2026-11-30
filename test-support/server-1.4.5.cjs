// Copyright (c) 2026 Ra's al Ghul

require('dotenv').config();
const express = require('express');
const fs = require('fs');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const { randomUUID } = require('node:crypto');
const { createDeliveryReceiptStore } = require('./lib/delivery-receipts');
const { deliverInboundMessage } = require('./lib/inbound-delivery');
const { createWebhookHandler } = require('./lib/webhook-handler');

const { createAuditLogStore } = require('./lib/audit-log-store');
const { createCloudflareDelivery } = require('./lib/cloudflare-delivery');
const { extractDomainFromAddress } = require('./lib/email-metadata');
const { createInboundMessageDecryptor } = require('./lib/inbound-message-crypto');
const { createLocalMailTransport } = require('./lib/local-mail-transport');
const { createPluginManager, createPluginExecutor } = require('./lib/plugin-manager');
const { getCompatibility, getPluginExecutionOptions } = require('./lib/compatibility');
const { registerPluginShutdown } = require('./lib/plugin-shutdown');
const { createPluginInspector } = require('./lib/plugin-inspection');
const { pluginReadiness, createPluginReadinessMonitor } = require('./lib/plugin-readiness');
const { pluginEnvironment: resolvePluginEnvironment, loadPluginConfig } = require('./lib/plugin-environment');
const { formatLog } = require('./lib/log-format');
const { createQueueCrypto } = require('./lib/queue-crypto');
const { createQueueManager } = require('./lib/queue-manager');
const { createQueueStore } = require('./lib/queue-store');
const { createSpamAssassinClient } = require('./lib/spamassassin-client');
const {
  containsGtube,
  prependHeadersToRaw,
  applySpamSubjectTag,
  buildInboundHeaders
} = require('./lib/spam-pipeline');
const { buildSmtpRelayPolicy } = require('./lib/smtp-relay-policy');
const { rawToText } = require('./lib/raw-message');
const { createSmtpRelayServer } = require('./lib/smtp-relay-server');

function parseBoolean(value, defaultValue) {
  if (value === undefined || value === null || value === '') return defaultValue;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}

const port = Number.parseInt(process.env.PORT || '3090', 10);
const smtpRelayPort = Number.parseInt(process.env.SMTP_RELAY_PORT || '2525', 10);
const smtpRelayMaxMessageBytes = Number.parseInt(process.env.SMTP_RELAY_MAX_MESSAGE_BYTES || String(50 * 1024 * 1024), 10);
const maxQueueAttempts = Number.parseInt(process.env.QUEUE_MAX_ATTEMPTS || '20', 10);
const queueParkedRetryMinutes = Number.parseInt(process.env.QUEUE_PARKED_RETRY_MINUTES || '60', 10);
if (!Number.isSafeInteger(queueParkedRetryMinutes) || queueParkedRetryMinutes < 1) {
  throw new Error('Invalid QUEUE_PARKED_RETRY_MINUTES; use a whole number of minutes, 1 or more');
}
const compatibility = getCompatibility();
const logLine = message => formatLog(message, compatibility.logFormat);
const dataDir = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const dbPath = path.join(dataDir, 'mailbridge.db');
const secretsDbPath = path.resolve(process.env.SECRETS_DB_PATH || path.join(__dirname, 'secrets', 'secrets.db'));
const legacyDbPath = path.join(__dirname, 'mail_queue.sqlite');
const spamcTimeoutMs = Number.parseInt(process.env.SPAMC_TIMEOUT_MS || '10000', 10);
const spamAssassinMode = (process.env.SPAMASSASSIN_MODE || 'local').toLowerCase();
const hardBlockThreshold = Number.parseFloat(process.env.SA_BLOCK_THRESHOLD || '12');
const questionableThreshold = Number.parseFloat(process.env.SA_QUESTIONABLE_THRESHOLD || '5');
const spamSclScore = Number.parseInt(process.env.SPAM_SCL_SCORE || '9', 10);
const spamSubjectTag = process.env.SPAM_SUBJECT_TAG || '[SPAM]';
const mailbridgeHostname = process.env.MAILBRIDGE_HOSTNAME || 'mailbridge.example.com';
const verboseAppLogging = parseBoolean(process.env.MAILBRIDGE_VERBOSE_LOGGING, true);
const verboseSmtpRelayLogging = parseBoolean(process.env.SMTP_RELAY_VERBOSE_LOGGING, true);
const smtpRelayEnabled = parseBoolean(process.env.SMTP_RELAY_ENABLED, false);
const smtpRelayInjectHeaders = parseBoolean(process.env.SMTP_RELAY_INJECT_HEADERS, true);
const spamcFailOpen = parseBoolean(process.env.SPAMC_FAIL_OPEN, false);
const configuredUpstreamProvider = String(process.env.RELAY_UPSTREAM_PROVIDER || 'cloudflare').trim().toLowerCase();
const relayFromFallback = process.env.RELAY_FROM_FALLBACK || process.env.SENDGRID_FROM_FALLBACK || 'postmaster@localhost';
const pluginExecutor = createPluginExecutor(getPluginExecutionOptions());
const pluginPaths = {
  pluginDirectory: process.env.MAILBRIDGE_PLUGIN_DIR || path.join(dataDir, 'plugins'),
  lockfilePath: process.env.MAILBRIDGE_PLUGIN_LOCKFILE || path.join(dataDir, 'plugins.lock.json'),
  strict: compatibility.pluginStrict
};
const pluginInspector = createPluginInspector(pluginPaths);
const pluginManager = createPluginManager({
  ...pluginPaths, executor: pluginExecutor,
  log: (...args) => logVerbose(...args)
});
const pluginConfigPath = process.env.MAILBRIDGE_PLUGIN_CONFIG_FILE || path.join(dataDir, 'plugins.config.json');
const legacyPluginConfig = compatibility.pluginStrict ? {} : loadPluginConfig(pluginConfigPath, { log: message => console.warn(logLine(message)) });

async function inspectPlugins(applies = () => true) {
  const entries = await pluginInspector.inspect();
  let config = legacyPluginConfig;
  let configError;
  if (compatibility.pluginStrict && entries.some(entry => entry.enabled && !entry.error && applies(entry.manifest))) {
    try { config = loadPluginConfig(pluginConfigPath, { strict: true }); }
    catch (error) { configError = error; }
  }
  function environment(manifest) {
    // Fail under the selected plugin's own policy only when that plugin is used.
    if (configError) throw configError;
    return resolvePluginEnvironment(manifest, { config, strict: compatibility.pluginStrict });
  }
  return { entries, environment };
}

function isInboundPlugin(manifest) {
  return manifest.type === 'middleware' || (manifest.type === 'scanner' &&
    manifest.capabilities.some(capability => capability === 'reputation' || capability === 'classification'));
}

const readiness = createPluginReadinessMonitor(async () => {
  const { entries, environment } = await inspectPlugins();
  return pluginReadiness(entries, {
    strict: compatibility.pluginStrict,
    requiredProvider: smtpRelayEnabled && configuredUpstreamProvider !== 'cloudflare' ? configuredUpstreamProvider : null,
    environment
  });
});
registerPluginShutdown({
  async close() {
    readiness.close();
    await Promise.all([pluginInspector.close(), pluginExecutor.close()]);
  }
});

async function invokeCapability({ entries, environment }, type, capability, operation, payload) {
  const plugins = pluginManager.discover({ type, capability }, entries)
    .sort((a, b) => a.manifest.priority - b.manifest.priority || a.manifest.id.localeCompare(b.manifest.id));
  const results = [];
  for (const plugin of plugins) {
    const { manifest } = plugin;
    try {
      const response = await pluginManager.invokeResolved(plugin, operation, { requestId: `${payload.requestId}:${manifest.id}`, payload }, environment(manifest));
      if (!response.ok) throw new Error(response.error || `Plugin ${manifest.id} failed`);
      results.push({ plugin: manifest, result: response.result || {} });
    } catch (error) {
      if (manifest.failurePolicy === 'fail-closed') throw error;
      console.warn(logLine(`[${payload.requestId}] Plugin ${manifest.id} failed open: ${error.message}`));
    }
  }
  return results;
}

async function applyMiddlewarePlugins({ entries, environment }, { requestId, from, to, rawEmail, sourceIp }) {
  // Plugins get text; the exact bytes are kept unless a plugin changes the message.
  const originalText = Buffer.isBuffer(rawEmail) ? rawEmail.toString('utf8') : null;
  let current = { from, to, rawEmail: originalText ?? rawEmail };
  const middleware = pluginManager.discover({ type: 'middleware' }, entries)
    .sort((a, b) => a.manifest.priority - b.manifest.priority || a.manifest.id.localeCompare(b.manifest.id));
  for (const plugin of middleware) {
    const { manifest } = plugin;
    try {
      const response = await pluginManager.invokeResolved(plugin, 'transform', {
        requestId: `${requestId}:${manifest.id}`,
        payload: { ...current, sourceIp }
      }, environment(manifest));
      if (!response.ok) throw Object.assign(new Error(response.error || `Middleware ${manifest.id} failed`), { permanent: response.permanent });
      const result = response.result || {};
      if (result.action === 'reject') return { rejected: true, reason: result.reason || manifest.id, pluginId: manifest.id, pluginVersion: manifest.version };
      if (typeof result.rawEmail === 'string') current.rawEmail = result.rawEmail;
      if (typeof result.from === 'string') current.from = result.from;
      if (typeof result.to === 'string') current.to = result.to;
    } catch (error) {
      if (manifest.failurePolicy === 'fail-closed') throw error;
      console.warn(logLine(`[${requestId}] Middleware ${manifest.id} failed open: ${error.message}`));
    }
  }
  if (originalText !== null && current.rawEmail === originalText) current.rawEmail = rawEmail;
  return { rejected: false, ...current };
}

function logVerbose(scope, message, details = {}) {
  if (!verboseAppLogging) return;
  const formattedDetails = Object.entries(details)
    .filter(([, value]) => value !== undefined && value !== null && value !== '')
    .map(([key, value]) => {
      if (Array.isArray(value)) return `${key}=${value.join(',')}`;
      if (typeof value === 'object') return `${key}=${JSON.stringify(value)}`;
      return `${key}=${value}`;
    })
    .join(' ');
  console.log(logLine(`${scope} ${message}${formattedDetails ? ` ${formattedDetails}` : ''}`));
}

function logSmtpRelay(scope, message, details = {}) {
  if (!verboseSmtpRelayLogging) return;
  logVerbose(scope, message, details);
}

async function start() {
  await fs.promises.mkdir(path.join(dataDir, 'queue'), { recursive: true, mode: 0o700 });
  await fs.promises.mkdir(path.dirname(secretsDbPath), { recursive: true, mode: 0o700 });

  const app = express();
  const webhookSecret = process.env.WEBHOOK_SECRET;
  const receiptStore = compatibility.receipts ? createDeliveryReceiptStore({ dbPath: path.join(dataDir, 'delivery-receipts.db') }) : null;
  app.use(express.json({ limit: '50mb' }));
  app.get('/health', (req, res) => {
    res.set('Cache-Control', 'no-store');
    const authenticated = webhookSecret && req.headers['x-webhook-secret'] === webhookSecret;
    const inbound = req.query.scope === 'inbound';
    if (inbound && !authenticated) return res.sendStatus(403);
    const snapshot = readiness.current();
    const ready = !compatibility.pluginStrict || (inbound ? snapshot.inboundReady : snapshot.ready);
    if (ready && receiptStore && authenticated) {
      res.set('X-Mailbridge-Delivery-Receipts', 'active');
    }
    res.type('text/plain').status(ready ? 200 : 503).send(ready ? 'OK' : 'Required plugin unavailable');
  });
  app.get('/api/plugins/status', async (req, res) => {
    if (!webhookSecret || req.headers['x-webhook-secret'] !== webhookSecret) return res.status(403).json({ error: 'Forbidden' });
    const { plugins, ready } = await readiness.refresh();
    return res.json({ profile: compatibility.profile, ready, plugins, execution: pluginExecutor.status() });
  });

  const queueCrypto = createQueueCrypto();
  const auditStore = createAuditLogStore({
    dbPath,
    queueCrypto,
    log: logVerbose
  });
  await auditStore.init();
  if (receiptStore) await receiptStore.init();
  const secretsDb = new sqlite3.Database(secretsDbPath);

  const queueStore = createQueueStore({
    db: secretsDb,
    dataDir,
    queueCrypto,
    auditStore,
    log: logVerbose
  });
  await queueStore.init();
  await queueStore.migrateQueueItemsFromDatabase(auditStore.db, 'audit-db');
  await queueStore.migrateLegacyQueueFromDatabase(auditStore.db, 'audit-db');
  await queueStore.migrateLegacyQueue(legacyDbPath);

  const localMailTransport = createLocalMailTransport();
  const sendViaCloudflare = createCloudflareDelivery({
    workerUrl: process.env.CLOUDFLARE_SEND_WORKER_URL,
    webhookSecret: process.env.CLOUDFLARE_SEND_WEBHOOK_SECRET || process.env.WEBHOOK_SECRET,
    injectHeaders: smtpRelayInjectHeaders,
    relayHostname: mailbridgeHostname,
    fromFallback: relayFromFallback,
    allowRedirects: compatibility.allowRedirects,
    log: logVerbose
  });
  const sendViaUpstream = async ({ provider = configuredUpstreamProvider, from, to, rawInput }) => {
    const providerId = String(provider || configuredUpstreamProvider).trim().toLowerCase();
    if (providerId === 'cloudflare') return sendViaCloudflare(from, to, rawInput);
    const { entries, environment } = await inspectPlugins(manifest => manifest.id === providerId && manifest.type === 'provider');
    const plugin = pluginManager.find(providerId, entries);
    const { manifest } = plugin;
    if (manifest.type !== 'provider') throw new Error(`Plugin ${providerId} is not an outbound provider`);
    const response = await pluginManager.invokeResolved(plugin, 'deliver', {
      requestId: `${providerId}-${Date.now()}`,
      payload: { from, to, rawInput: Buffer.from(rawInput).toString('base64'), context: { relayHostname: mailbridgeHostname, injectHeaders: smtpRelayInjectHeaders, fromFallback: relayFromFallback } }
    }, environment(manifest));
    if (!response.ok) throw Object.assign(new Error(response.error || `Provider ${providerId} failed`), { permanent: response.permanent, statusCode: response.statusCode, pluginId: manifest.id, pluginVersion: manifest.version });
    return { ...(response.result || {}), pluginId: manifest.id, pluginVersion: manifest.version };
  };
  const spamAssassinClient = createSpamAssassinClient({
    host: process.env.SPAMD_HOST || '127.0.0.1',
    port: Number.parseInt(process.env.SPAMD_PORT || '783', 10),
    timeoutMs: spamcTimeoutMs,
    mode: spamAssassinMode,
    postmarkUrl: process.env.POSTMARK_SPAMCHECK_URL,
    log: logVerbose
  });
  const classifyWithPlugins = async (snapshot, rawEmail, requestId) => {
    const results = await invokeCapability(snapshot, 'scanner', 'classification', 'scan', { rawEmail: rawToText(rawEmail), requestId });
    const match = results.find(({ result }) => result.spam === '1' || result.spam === '0');
    return match ? { ...match.result, pluginId: match.plugin.id, pluginVersion: match.plugin.version } : null;
  };
  const inboundMessageDecryptor = createInboundMessageDecryptor();

  const queueManager = createQueueManager({
    store: queueStore,
    auditStore,
    maxQueueAttempts,
    keepFailed: compatibility.keepFailed,
    parkedRetryIntervalMs: queueParkedRetryMinutes * 60 * 1000,
    async deliverQueuedMessage(row) {
      if (row.target && row.target !== 'local_mail') {
        const providerLabel = String(row.target);
        logSmtpRelay(`[Queue->${providerLabel}]`, 'Retrying delivery', {
          queueId: row.id,
          from: row.sender,
          to: row.recipient,
          attempts: row.attempts
        });
        const upstreamResult = await sendViaUpstream({
          provider: row.target,
          from: row.sender,
          to: [row.recipient],
          rawInput: row.raw_content
        });
        logSmtpRelay(`[Queue->${providerLabel}]`, `Delivery accepted by ${providerLabel}`, {
          queueId: row.id,
          status: upstreamResult?.status,
          messageId: upstreamResult?.messageId
        });
        return upstreamResult;
      }

      await localMailTransport.sendMail({
        envelope: { from: row.sender, to: [row.recipient] },
        raw: row.raw_content
      });
    },
    onLog(level, message) {
      if (level === 'error') console.error(message);
      else console.log(message);
    }
  });
  queueManager.start(5 * 60 * 1000);

  async function logClassificationEvent({ requestId, from, to, sourceIp, senderDomain, result, stage }) {
    await auditStore.logEvent({
      requestId,
      eventType: 'classification_result',
      direction: 'inbound',
      target: 'local_mail',
      outcome: result?.spam === '1' ? 'spam' : result?.spam === '0' ? 'not_spam' : 'inconclusive',
      sender: from,
      recipient: to,
      sourceIp,
      senderDomain,
      details: {
        stage,
        reason: result?.reason || null,
        score: result?.score ?? null,
        pluginId: result?.pluginId || null,
        pluginVersion: result?.pluginVersion || null
      }
    });
  }

  const processWebhook = async (req, validation) => {
    const requestId = randomUUID();

    let resolvedPayload = validation.payload;
    if (validation.payload.encryptedPayload) {
      try {
        resolvedPayload = inboundMessageDecryptor.decryptPayload(validation.payload.encryptedPayload);
      } catch (error) {
        const statusCode = error.statusCode || 500;
        if (statusCode >= 500) {
          console.error(logLine(`[${requestId}] Encrypted payload could not be processed`));
        } else {
          console.warn(logLine(`[${requestId}] Invalid encrypted payload rejected`));
        }
        return { statusCode, body: statusCode >= 500 ? 'Encrypted mail processing unavailable' : 'Invalid encrypted payload' };
      }
    }

    const { from, to, raw } = resolvedPayload;
    const sourceIp = resolvedPayload.senderIp || validation.messageSourceIp;
    const requestIp = validation.requestIp;

    logVerbose('[Webhook]', 'Inbound payload accepted', {
      requestId,
      from,
      to,
      sourceIp,
      requestIp,
      rawSizeBytes: typeof raw === 'string' ? Buffer.byteLength(raw) : Buffer.byteLength(raw || ''),
      encryptedWebhookPayload: Boolean(validation.payload.encryptedPayload)
    });

    let isHardSpam = false;
    let isQuestionable = false;
    let pluginConfirmedSpam = false;
    let pluginClassification = null;
    let spamSource = 'spamassassin';
    let spamReason = 'clean';
    let spamScore = null;
    const gtubeDetected = containsGtube(raw);

    try {
      const snapshot = await inspectPlugins(isInboundPlugin);
      const reputationResults = await invokeCapability(snapshot, 'scanner', 'reputation', 'scan', { senderIp: sourceIp, envelopeFrom: from, rawEmail: rawToText(raw), requestId });
      const reputationMatch = reputationResults.find(({ result }) => result.blocked);
      const reputationCheck = reputationMatch ? { ...reputationMatch.result, pluginId: reputationMatch.plugin.id, pluginVersion: reputationMatch.plugin.version } : {};
      const senderDomain = reputationCheck.senderDomain || extractDomainFromAddress(from);

      if (reputationCheck.blocked) {
        console.warn(logLine(`[${requestId}] Rejected sender by reputation plugin. domain=${senderDomain || 'n/a'}`));
        await auditStore.logEvent({
          requestId,
          eventType: 'reputation_plugin_blocked',
          direction: 'inbound',
          target: 'local_mail',
          outcome: 'blocked',
          sender: from,
          recipient: to,
          sourceIp,
          senderDomain,
          details: {
            ipHit: reputationCheck.ipHit,
            domainHit: reputationCheck.domainHit,
            datasets: reputationCheck.datasets || [],
            pluginId: reputationCheck.pluginId,
            pluginVersion: reputationCheck.pluginVersion
          }
        });
        return { statusCode: 406, body: 'Rejected by reputation filter' };
      }

      let spamAssassinResult;
      try {
        spamAssassinResult = await spamAssassinClient.checkMessage(raw, requestId);
        spamScore = spamAssassinResult.score;
      } catch (spamError) {
        console.warn(logLine(`[${requestId}] ${spamError.message}. Falling back to classification plugins.`));
        spamSource = 'plugin-fallback';
        const classificationFallback = await classifyWithPlugins(snapshot, raw, requestId);
        await logClassificationEvent({
          requestId,
          from,
          to,
          sourceIp,
          senderDomain,
          result: classificationFallback,
          stage: 'fallback'
        });
        pluginClassification = classificationFallback;
        if (classificationFallback?.spam === '1') {
          pluginConfirmedSpam = true;
          spamReason = 'plugin_fallback_spam';
        } else if (classificationFallback?.spam === '0') {
          spamReason = 'plugin_fallback_not_spam';
        } else if (!spamcFailOpen) {
          console.error(logLine(`[${requestId}] SpamAssassin and classification plugins unavailable. Rejecting inbound mail (SPAMC_FAIL_OPEN=false).`));
          await auditStore.logEvent({
            requestId,
            eventType: 'delivery_failed',
            direction: 'inbound',
            target: 'local_mail',
            outcome: 'spam_filter_unavailable',
            sender: from,
            recipient: to,
            sourceIp,
            senderDomain,
            errorMessage: 'SpamAssassin and classification plugins unavailable'
          });
          return { statusCode: 503, body: 'Spam filter unavailable' };
        } else {
          console.warn(logLine(`[${requestId}] SpamAssassin and classification plugins unavailable. Continuing with fail-open behavior (SPAMC_FAIL_OPEN=true).`));
          spamReason = 'fail_open';
        }
        spamAssassinResult = { score: 0 };
      }

      logVerbose('[Spam]', 'Spam thresholds loaded', {
        requestId,
        hardBlockThreshold,
        questionableThreshold,
        score: spamAssassinResult.score
      });

      if (gtubeDetected) {
        isHardSpam = true;
        spamReason = 'gtube_test_string';
        spamSource = 'gtube';
      } else if (spamAssassinResult.score >= hardBlockThreshold) {
        isHardSpam = true;
        spamReason = 'sa_hard_block';
      } else if (spamAssassinResult.score >= questionableThreshold) {
        isQuestionable = true;
      }

      if (isQuestionable) {
        const classificationResult = await classifyWithPlugins(snapshot, raw, requestId);
        await logClassificationEvent({
          requestId,
          from,
          to,
          sourceIp,
          senderDomain,
          result: classificationResult,
          stage: 'questionable'
        });
        pluginClassification = classificationResult;
        spamSource = 'spamassassin+plugin';
        if (classificationResult?.spam === '1') {
          pluginConfirmedSpam = true;
          spamReason = 'sa_questionable_plugin_spam';
        } else if (classificationResult?.spam === '0') {
          spamReason = 'sa_questionable_plugin_not_spam';
        } else {
          spamReason = 'sa_questionable_plugin_inconclusive';
        }

        logVerbose('[Spam]', 'Classification plugin executed', {
        requestId,
        classificationResult: classificationResult?.spam || null,
        pluginReason: classificationResult?.reason || null,
        pluginScore: classificationResult?.score ?? null,
        pluginConfirmedSpam
      });
    }

      if (!isHardSpam && !isQuestionable && !pluginConfirmedSpam) {
        spamReason = 'sa_clean';
      }

      const finalSpamVerdict = isHardSpam || pluginConfirmedSpam;
      const mailbridgeProbabilityScore = pluginClassification?.score ?? null;
      const mailbridgeReason = finalSpamVerdict
        ? pluginClassification?.spam === '1'
          ? pluginClassification.reason
          : gtubeDetected
            ? 'gtube'
            : isHardSpam
              ? 'spam_score'
              : 'spam'
        : pluginClassification?.spam === '0'
          ? pluginClassification.reason
          : 'not_spam';
      logVerbose('[Spam]', 'Final verdict resolved', {
        requestId,
        finalSpamVerdict,
        spamReason,
        mailbridgeReason,
        mailbridgeProbabilityScore,
        spamSource,
        spamScore,
        gtubeDetected,
        pluginReason: pluginClassification?.reason || null,
        pluginScore: pluginClassification?.score ?? null
      });

      const headers = buildInboundHeaders({
        mailbridgeHostname,
        sourceIp,
        spamSource,
        spamReason,
        mailbridgeReason,
        mailbridgeProbabilityScore,
        spamScore,
        finalSpamVerdict,
        spamSclScore,
        pluginConfirmedSpam
      });

      const taggedRaw = applySpamSubjectTag(raw, finalSpamVerdict, spamSubjectTag);
      const finalRaw = prependHeadersToRaw(taggedRaw, headers);
      const middlewareResult = await applyMiddlewarePlugins(snapshot, { requestId, from, to, rawEmail: finalRaw, sourceIp });
      if (middlewareResult.rejected) {
        await auditStore.logEvent({ requestId, eventType: 'middleware_blocked', direction: 'inbound', target: 'local_mail', outcome: 'blocked', sender: from, recipient: to, sourceIp, errorMessage: middlewareResult.reason, details: { pluginId: middlewareResult.pluginId, pluginVersion: middlewareResult.pluginVersion } });
        return { statusCode: 406, body: 'Rejected by middleware' };
      }
      const transformedFrom = middlewareResult.from;
      const transformedTo = middlewareResult.to;
      const transformedRaw = middlewareResult.rawEmail;
      logVerbose('[Webhook]', 'Injected inbound local-mail headers', {
        requestId,
        isQuestionable,
        pluginConfirmedSpam,
        injectedHeaderLines: headers.split('\r\n').filter(Boolean).length
      });

      const delivered = await deliverInboundMessage({
        transport: localMailTransport, queueManager, auditStore,
        from: transformedFrom, to: transformedTo, raw: transformedRaw,
        context: { requestId, sourceIp, senderDomain }
      });
      if (delivered.statusCode === 200) console.log(logLine(`[${requestId}] Direct delivery successful.`));
      return delivered;
    } catch (error) {
      console.error(logLine(`[${requestId}] Error: ${error.message}`));
      return { statusCode: 503, body: 'Mail processing temporarily unavailable' };
    }
  };
  const webhookOptions = { webhookSecret, receiptStore, processWebhook, receiptsEnabled: compatibility.receipts };
  app.post('/api/webhook/email', createWebhookHandler(webhookOptions));
  app.post('/api/webhook/email/recovery', createWebhookHandler({ ...webhookOptions, requireDeliveryReceipt: true }));

  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    const statusCode = error.type === 'entity.too.large' ? 413 : error.type === 'entity.parse.failed' ? 400 : 503;
    res.type('text/plain').set('X-Content-Type-Options', 'nosniff').status(statusCode).send(
      statusCode === 413 ? 'Payload too large' : statusCode === 400 ? 'Invalid JSON' : 'Mail processing temporarily unavailable'
    );
  });
  if (compatibility.pluginStrict) await readiness.start();
  const httpServer = app.listen(port, '0.0.0.0', () => console.log(`Mail Bridge HTTP listener running on port ${httpServer.address().port}`));

  if (smtpRelayEnabled) {
    const smtpRelayPolicy = buildSmtpRelayPolicy();
    const smtpRelayServer = createSmtpRelayServer({
      verboseAppLogging,
      socketTimeoutMs: Number.parseInt(process.env.SMTP_RELAY_SOCKET_TIMEOUT_MS || '120000', 10),
      maxMessageSizeBytes: smtpRelayMaxMessageBytes,
      logSmtpRelay,
      sendViaUpstream,
      addToQueue: queueManager.addToQueue,
      relayFromFallback,
      upstreamProvider: configuredUpstreamProvider,
      policy: smtpRelayPolicy,
      auditStore
    });

    smtpRelayServer.listen(smtpRelayPort, '0.0.0.0', () => {
      console.log(logLine(`Mail Bridge SMTP relay running on port ${smtpRelayPort}`));
    });
  } else {
    console.log('Mail Bridge SMTP relay disabled. Set SMTP_RELAY_ENABLED=true to enable outbound relay.');
  }
}

start().catch((error) => {
  console.error(logLine(`[Startup] ${error?.message || error}`));
  process.exit(1);
});

process.on('unhandledRejection', (error) => {
  console.error(logLine(`[Process] Unhandled rejection: ${error?.message || error}`));
});
