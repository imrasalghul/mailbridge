# Develop a Mailbridge plugin

Mailbridge supports installed JavaScript plugins packaged with npm and first-party Rust providers compiled into the backend. Both use API v1. The Rust implementations live under `plugins/` and use the `bundled:` prefix. See the [bundled provider configuration](../README.md#bundled-outbound-providers). Mailbridge starts the program for one operation, sends one JSON line on stdin, closes stdin and reads one JSON line from stdout. Once the program exits, that invocation is over. A second message, a delivery retry and a health check each get a fresh process.

The Rust backend implements API v1. Existing npm packages keep their entrypoint, manifest, lockfile, and JSON request and response frames. The host resolves the selected release and its scoped settings once per message. A plugin upgrade takes effect on subsequent messages while the current message finishes with the release it selected.

Choose the plugin type according to where you need to act.

| Type | When Mailbridge calls it | What it decides |
| --- | --- | --- |
| `scanner` | During inbound filtering | Check sender reputation or help classify a questionable message |
| `middleware` | After inbound spam headers and subject tagging, before local SMTP delivery | Pass the message through, change its envelope or contents, or reject it |
| `provider` | When the outbound SMTP relay or its retry queue selects this provider | Submit the message to the upstream service and report the outcome |

## Build a small middleware plugin

Suppose the help desk has moved. During the transition you want mail to the old address delivered to the new mailbox. Later you want to reject mail to the retired address. The following plugin does both and keeps the original message bytes when it changes the envelope.

Create an empty directory with three files. In `package.json`, replace `your-scope` with an npm scope you control before publishing.

```json
{
  "name": "@your-scope/mailbridge-retired-alias",
  "version": "1.0.0",
  "type": "commonjs",
  "files": ["index.js", "mailbridge-plugin.json"],
  "engines": { "node": ">=22.23.5" }
}
```

Save the manifest as `mailbridge-plugin.json` at the package root. The package name identifies the download. The manifest ID identifies this plugin in configuration, the registry and administration commands. Keep the same ID across upgrades.

```json
{
  "apiVersion": 1,
  "id": "retired-alias",
  "version": "1.0.0",
  "type": "middleware",
  "failurePolicy": "fail-closed",
  "priority": 50,
  "entrypoint": "index.js",
  "config": {
    "MODE": { "type": "string", "enum": ["forward", "reject"], "default": "forward" }
  },
  "secrets": {},
  "capabilities": []
}
```

Put the handler in `index.js`. It returns only the fields it wants to change. A successful rejection means the plugin made a policy decision. A failed response means it could not complete the operation.

```js
const { readFileSync } = require('node:fs');

const retired = 'old-help@example.org';
const replacement = 'support@example.org';

function handle({ operation, payload }) {
  const { MODE = 'forward' } = JSON.parse(process.env.MAILBRIDGE_PLUGIN_CONFIG_JSON || '{}');
  if (MODE !== 'forward' && MODE !== 'reject') throw new Error('Invalid routing mode');
  if (operation === 'health') return {};
  if (operation !== 'transform') throw new Error('Unsupported operation');
  if (typeof payload?.to !== 'string') throw new Error('Missing envelope recipient');
  if (payload.to !== retired) return { action: 'continue' };
  if (MODE === 'reject') return { action: 'reject', reason: 'alias_retired' };
  return { action: 'continue', to: replacement };
}

const request = JSON.parse(readFileSync(0, 'utf8'));
let response;
try {
  if (request.apiVersion !== 1) throw new Error('Unsupported API version');
  response = { requestId: request.requestId, ok: true, result: handle(request) };
} catch {
  response = { requestId: request.requestId, ok: false, error: 'Routing check failed' };
}
process.stdout.write(JSON.stringify(response) + '\n');
```

### Try the handler locally

These fixtures run in the example directory with Node alone. The first checks startup and settings. The second exercises the envelope rewrite with a synthetic message.

```sh
node index.js <<'JSON'
{"apiVersion":1,"requestId":"probe-1","operation":"health","payload":{}}
JSON

node index.js <<'JSON'
{"apiVersion":1,"requestId":"mail-1:retired-alias","operation":"transform","payload":{"from":"sender@example.net","to":"old-help@example.org","sourceIp":"192.0.2.10","rawEmail":"Subject: Test\r\n\r\nHello\r\n"}}
JSON
```

The second invocation should print exactly this line.

```json
{"requestId":"mail-1:retired-alias","ok":true,"result":{"action":"continue","to":"support@example.org"}}
```

To exercise the rejection path, change the configured mode and send the same recipient.

```sh
MAILBRIDGE_PLUGIN_CONFIG_JSON='{"MODE":"reject"}' node index.js <<'JSON'
{"apiVersion":1,"requestId":"mail-2:retired-alias","operation":"transform","payload":{"from":"sender@example.net","to":"old-help@example.org","sourceIp":"192.0.2.10","rawEmail":"Subject: Test\r\n\r\nHello\r\n"}}
JSON
```

Expect `{"action":"reject","reason":"alias_retired"}` in `result`. Try a different recipient as well. It should get `{"action":"continue"}` and proceed with its original envelope.

## Implement the wire contract

Echo the outer `requestId` exactly. A successful response has boolean `ok: true` and an object `result`, even for a health check. A failed response has `ok: false` and a string `error`. If you include `apiVersion` in the response, set it to `1`. Keep stdout exclusively for the response and exit with code zero after writing it. A timeout, nonzero exit or malformed response is an execution failure. Keep all diagnostics free of message bodies and credentials. Strict execution discards child stderr and replaces plugin-supplied error text with a host message.

The host calls `scan`, `transform` and `deliver` in the mail paths. The administrative `test` command calls `health` with an empty object. Implementing `health` lets operators test a disabled candidate. Make the probe read-only and safe to repeat. Startup and shutdown have no plugin protocol hooks. Initialize what you need within the invocation and finish your work before exiting.

### Scanner

Declare `"type": "scanner"` and list `"reputation"`, `"classification"` or both in `capabilities`. Both stages use `scan`. A reputation request includes `envelopeFrom` and `senderIp` (the IP can be unavailable). A classification request carries only the message and its inbound request ID. A plugin that supports both can distinguish them with `Object.hasOwn(payload, 'envelopeFrom')`.

Here is a reputation request followed by its response. The outer ID identifies this plugin invocation. The inner ID identifies the inbound message.

```jsonl
{"apiVersion":1,"operation":"scan","requestId":"mail-3:sender-check","payload":{"requestId":"mail-3","envelopeFrom":"sender@example.net","senderIp":"192.0.2.10","rawEmail":"Subject: Test\r\n\r\nHello\r\n"}}
{"requestId":"mail-3:sender-check","ok":true,"result":{"blocked":true,"senderDomain":"example.net","reason":"domain_policy"}}
```

Mailbridge runs reputation scanners before SpamAssassin. It collects results from the matching scanners. The first positive `blocked` result in execution order determines the rejection (HTTP 406). Return `{"blocked":false}` to pass the sender. Classification runs if SpamAssassin fails or gives a questionable score. The first conclusive verdict in order supplies the classification.

```jsonl
{"apiVersion":1,"operation":"scan","requestId":"mail-4:classifier","payload":{"requestId":"mail-4","rawEmail":"Subject: Test\r\n\r\nHello\r\n"}}
{"requestId":"mail-4:classifier","ok":true,"result":{"spam":"0","score":0.05,"reason":"ordinary_message"}}
```

Use the strings `"1"` for spam and `"0"` for clean. An empty result abstains. A supplied score must be a finite number. A spam verdict contributes to tagging and headers. A reputation block stops delivery. If SpamAssassin is unavailable and classification has no verdict, the host follows `SPAMC_FAIL_OPEN`.

### Middleware

The example above receives one envelope sender (`from`), one envelope recipient (`to`), `sourceIp` and the full RFC 822 message as UTF-8 text (`rawEmail`). The envelope sender can be the empty string for a bounce. Return `action: "continue"` plus any replacement `from`, `to` or `rawEmail` strings. A replacement `rawEmail` is the whole message, including headers, the blank line and the MIME body. Leave it out for envelope-only changes. When the text is unchanged, Mailbridge can pass along the original bytes, including non-UTF-8 content.

Mailbridge orders middleware and scanners within each stage by ascending numeric `priority` (default `100`), breaking ties by ID. Each middleware sees changes made by the previous one. Returning `action: "reject"` stops the chain and local delivery, records the plugin ID and reason, and returns HTTP 406. Use short, non-sensitive reason codes. If a scanner or middleware crashes or returns `ok: false`, `fail-open` skips that invocation. With `fail-closed`, inbound processing returns HTTP 503 so the sender of the webhook can retry.

### Outbound provider

Declare `"type": "provider"`, enable the plugin and set `RELAY_UPSTREAM_PROVIDER` to its manifest ID on a host with `SMTP_RELAY_ENABLED=true`. `cloudflare` selects the built-in delivery path. The `to` array contains the actual envelope recipients, including recipients who may be absent from the message headers. Decode `rawInput` with `Buffer.from(payload.rawInput, 'base64')` to recover the original bytes. The context supplies the relay hostname, the operator's header-injection setting and a fallback sender.

```jsonl
{"apiVersion":1,"operation":"deliver","requestId":"example-provider-100","payload":{"from":"sender@example.net","to":["recipient@example.org"],"rawInput":"U3ViamVjdDogVGVzdA0KDQpIaQ0K","context":{"relayHostname":"bridge.example.org","injectHeaders":true,"fromFallback":"postmaster@example.org"}}}
{"requestId":"example-provider-100","ok":true,"result":{"status":202,"messageId":"fixture-42"}}
```

Report success once the upstream has accepted the message. Mailbridge uses optional `status` and `messageId` in delivery records. If the upstream is busy, report a transient failure. For a permanent refusal, set `permanent: true`. The optional integer `statusCode` (100–599) belongs on the failure response beside `permanent`.

```json
{"requestId":"example-provider-100","ok":false,"error":"Upstream busy","permanent":false,"statusCode":429}
```

The relay queues a temporary failure per recipient and returns SMTP success once queueing succeeds. A permanent refusal at submission returns SMTP 550. Queue retries call the same provider with a one-recipient array and a fresh request ID. Design upstream deduplication around the delivery you are performing. Treat the request ID as a correlation value. The scanner and middleware `fail-open` policy cannot mark a failed outbound delivery successful.

## Declare settings and keep secrets scoped

The manifest requires API version 1, an ID, a supported type, a failure policy, an entrypoint, `config` and `secrets`. Managed installs also require matching manifest, package and requested versions. IDs are 2–64 characters, start with a lowercase letter and otherwise contain lowercase letters, digits, underscores or hyphens. Use a relative entrypoint that ships in the package. Installation verifies that it is a regular file inside the package. An empty schema object declares no fields. For a new plugin, start field names with a letter and use letters, digits and underscores. A scanner's capabilities determine its hooks. Middleware and providers can leave the list empty.

For ordinary settings use a schema keyed by field name. Strict mode supports strings, booleans, numbers and integers. Use `default` for a missing or empty value, `required` for a value the operator must supply, `enum` for choices and `minimum` or `maximum` for numeric bounds. Boolean environment values use `true` or `false`. Put non-secret settings in `plugins.config.json`, keyed by manifest ID.

```json
{
  "retired-alias": { "MODE": "reject" }
}
```

A namespaced environment variable can override a config field. For the example, that key is `MAILBRIDGE_PLUGIN_RETIRED_ALIAS_MODE`. Operators can set `MAILBRIDGE_PLUGIN_CONFIG_FILE` to change the JSON file location. The default is `data/plugins.config.json` in a checkout and `/etc/mailbridge/plugins.config.json` with the Debian setup.

A provider that needs a credential can declare `"secrets": {"API_TOKEN": {"type":"secret","required":true}}`. If its ID is `example-provider`, the operator sets `MAILBRIDGE_PLUGIN_EXAMPLE_PROVIDER_API_TOKEN` in the host environment or its protected environment file. Read it in the child with `JSON.parse(process.env.MAILBRIDGE_PLUGIN_SECRETS_JSON).API_TOKEN`. Read ordinary settings from `MAILBRIDGE_PLUGIN_CONFIG_JSON`. Each is a JSON object. Keep credential values out of manifests, configuration JSON, package files, error messages and logs.

Uppercase the plugin ID and replace hyphens with underscores when forming environment keys. Keep the field's declared spelling. Mailbridge compares the complete keys case-insensitively across config fields, secrets, registered plugins (including disabled ones) and host controls. For example, `sender` declaring `CHECK_TOKEN` would collide with `sender-check` declaring `TOKEN`. A plugin called `docker` declaring `NETWORK` would collide with the host switch `MAILBRIDGE_PLUGIN_DOCKER_NETWORK`. Both profiles reserve `MAILBRIDGE_*` secret names and protected credentials such as `WEBHOOK_SECRET` and `QUEUE_MASTER_KEY` in any case. To repair a collision, remove one registration or upgrade the package with distinct field names. Update its scoped settings and remove stale values.

Fresh setup selects the modern profile with strict plugins. Strict mode loads enabled plugins from the registry, verifies release integrity, checks schemas and response types, and requires namespaced secrets. An existing installation without a profile setting defaults to legacy. It supports older loose plugin directories, name arrays in manifests and a global-name fallback for eligible legacy secrets such as `API_KEY`. Host settings and earlier built-in provider credentials require an explicitly scoped value. For example, move a provider's `RELAY_API_KEY` value to its plugin-specific environment key. During migration, move secrets into the plugin namespace and install or upgrade pinned packages to produce a full dependency lock. Test health before switching `MAILBRIDGE_PLUGIN_STRICT` on. An older rollback snapshot with only a file inventory still requires legacy mode.

## Package and operate a release

1. Run the local fixtures, including a failure case. From the package directory run `npm pack --dry-run --ignore-scripts` and check that the manifest, entrypoint and any required assets will ship. Build generated files before packing. Mailbridge installs with lifecycle scripts disabled and without npm executable links.
2. When you're ready to distribute, publish the reviewed version under your own name to the npm registry your operators use. For a public scoped package the command is `npm publish --access public --ignore-scripts`. Keep `package.json` and the manifest at the same exact version for each release. Use dependencies available as HTTPS registry artifacts with integrity metadata.
3. On the Mailbridge host, run the following commands from the Mailbridge checkout. Substitute the package you published. The CLI installs it disabled. Set its configuration, run health under an unprivileged account, then enable it. The service also needs any new environment settings at startup.

```sh
npm run plugins -- install @your-scope/mailbridge-retired-alias@1.0.0
npm run plugins -- list
npm run plugins -- test retired-alias
npm run plugins -- enable retired-alias
```

The Debian and Ubuntu packages also ship this guide at `/usr/share/doc/mailbridge/docs/PLUGIN_DEVELOPMENT.md`. The packaged `mailbridge plugins` command uses the system configuration. Run changes to the root-owned registry as the administrator. Run process-mode health as the service user, even for a disabled plugin. For example, install, test and activate a published release with the installed executable.

```sh
sudo mailbridge plugins install @your-scope/mailbridge-retired-alias@1.0.0
sudo -u mailbridge -- mailbridge plugins test retired-alias
sudo mailbridge plugins enable retired-alias
```

The CLI verifies a managed release before running its health handler in either profile. A passed probe confirms only what the handler checked. Use synthetic mail in a staging service to verify delivery, rejection and retry behavior.

You can also install a plugin through the setup assistant. If a required value is missing or invalid, the candidate stays disabled. Correct the value and rerun setup with the same package and version to reuse the verified download. Setup checks the selected releases again before saving. If someone has changed the settings or replaced a release while you were answering the prompts, rerun setup to pick up their changes.

To upgrade, publish the next version, prepare any new fields and run `npm run plugins -- upgrade @your-scope/mailbridge-retired-alias@1.0.1`. Activation checks the candidate before switching the registry to the new release. Upgrades preserve the enabled flag. To probe the new version before it handles production mail, use staging or disable the plugin before upgrading. Disabling removes it from processing, so account for the traffic that would normally use it.

```sh
npm run plugins -- rollback retired-alias
npm run plugins -- test retired-alias
npm run plugins -- disable retired-alias
npm run plugins -- remove retired-alias
```

Rollback verifies the saved release and its current configuration and preserves the enabled flag. It works without a download. Removal unregisters the ID. Old release directories stay on disk for in-flight processes. Back up the registry, release tree, configuration and protected environment together. Registry mutations share a lock. If a crash leaves a `.operation` file beside the registry, check the recorded PID and confirm the writer has stopped before clearing it.

## Choose how plugins run

In process mode (`MAILBRIDGE_PLUGIN_SANDBOX=process`, the default), the child has the parent account's filesystem and network permissions. It receives a small environment including its ID, API version and scoped JSON values. It can still read any host files its OS account can open. Use this mode for trusted code. The CLI refuses process-mode health checks under Unix root.

In Docker mode, every invocation gets a new unprivileged container with dropped capabilities, resource limits, a read-only root and a read-only mount of the release. A small writable `/tmp` is available. The host running Mailbridge needs a Docker CLI and access to a local engine that can mount that release path. The standard Compose service does not supply a Docker engine. Pre-pull the digest-pinned runner image on the engine, since the runner uses `--pull=never`. Set `MAILBRIDGE_PLUGIN_DOCKER_IMAGE` to override the pinned Node image.

Networking defaults to `MAILBRIDGE_PLUGIN_DOCKER_NETWORK=none`. An offline middleware can work with that setting. A provider calling an HTTPS API needs an explicitly selected network with the required egress. This setting applies to every plugin. Host and container network sharing are rejected. Docker startup errors fail the invocation. An administrator may probe using a configured Docker runner, which runs the child as UID and GID 65534.

The default wire limits are 64 MiB for a response and 64 MiB for an ordinary request, including JSON framing. The provider's `deliver` request allows about 85⅓ MiB to accommodate base64 encoding of messages at the relay's default 50 MiB raw limit. Raising the SMTP size limit can leave a message too large for a plugin request.

Both profiles default to a 15-second execution timeout. Strict defaults allow four active invocations, 100 waiting and a 15-second queue wait. Its default 128 MiB limit covers V8 old space. Total process memory can exceed it. Legacy defaults leave concurrency and old-space limits unset. See the [operator settings](../README.md#managing-plugins) for the override names.

## When a plugin does not behave as expected

| Symptom | What to check |
| --- | --- |
| Installation rejects the specifier or package | Supply an exact `name@x.y.z`. Compare both version fields and inspect the packed files. Ranges, tags, local paths and Git URLs are unsupported. |
| Health passes but the plugin never sees mail | Check `plugins -- list`, the manifest type and capability, and the pipeline stage. Clean mail usually skips classification. A provider also needs an enabled relay and matching provider ID. |
| Health fails | Reproduce `health` locally with an empty payload. Check the service user's file access and settings, one JSON result line, the echoed request ID, exit status, timeout and Docker prerequisites. |
| Enable or setup rejects a field | Check its declaration, normalized environment key, type and required value. Restart the service after editing its environment. |
| A managed release fails integrity | Restore the matching trusted release and registry from backup or upgrade to a clean exact version. Editing installed files or their recorded hashes obscures the cause. |
| A strict mail path returns HTTP 503 | Inspect authenticated `GET /api/plugins/status` using the inbound `X-Webhook-Secret`. Check unavailable entries, active/pending counts and the last execution error code. An invalid enabled plugin can stop affected processing before its failure policy runs. |

Service readiness checks configuration and availability. The public health endpoint reads a periodically refreshed snapshot. The authenticated inbound probe lets the Worker's recovery sweep continue when only an outbound provider is unavailable. Use the CLI probe when you need to execute the handler itself.
