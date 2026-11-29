# Mailbridge

Mailbridge is a security-focused Node.js mail gateway that connects Cloudflare Email Routing to a private SMTP server. It can also relay trusted outbound SMTP traffic through SendGrid, Resend, Mailgun, or Cloudflare Email Service.

For complete installation, architecture, configuration, security, operations, and troubleshooting documentation, use the **[Mailbridge Wiki](https://github.com/imrasalghul/mailbridge/wiki)**.

## Architecture

```text
Inbound:
Cloudflare Email Routing
-> Worker encryption
-> ciphertext-only R2 storage
-> Cloudflare Queue object reference
-> authenticated Mailbridge webhook
-> local decryption and spam screening
-> private SMTP server

Outbound:
trusted CIDR-restricted SMTP client
-> Mailbridge relay
-> SendGrid / Resend / Mailgun / Cloudflare Email Service
```

## Highlights

- Public-key envelope encryption before inbound mail reaches R2
- Authenticated Worker-to-Mailbridge webhook delivery
- SpamAssassin with local `spamd` or Postmark SpamCheck mode
- Optional Spamhaus and AI secondary screening
- Exchange-friendly spam headers and optional subject tagging
- Verified TLS support for private SMTP delivery
- Optional STARTTLS and CIDR-restricted outbound SMTP relay
- Configurable SMTP DATA size limit
- Four outbound provider integrations
- Encrypted local retry queue with separate secret storage
- Audit-only SQLite event database
- Optional in-container Cloudflare Tunnel
- Interactive configuration generator
- Exact-version plugins for inbound scanning, message transformation and outbound delivery

## Quick Start

Requirements:

- Node.js 22.23.4 or newer (packaged runtime: 22.23.4)
- Docker with Docker Compose
- Cloudflare Email Routing, Workers, R2, and Queues
- A private SMTP server

Clone the repository, install dependencies, and start the interactive setup:

```bash
npm install
npm run setup
```

The assistant creates `.env`, `wrangler.toml`, runtime directories, independent webhook secrets, the local queue master key, and the RSA keypair used for encrypted R2 handoff. It asks before overwriting existing configuration. Reruns retain existing secrets, keypairs, provider selection, and plugin settings. Restore a missing queue master key from backup before running setup when queued mail exists; generating a replacement cannot decrypt that mail. Secret values are not printed in setup's deployment instructions.

Cloudflare Email Service is built in. For another outbound provider or an optional inbound plugin, choose a trusted npm package and supply its exact version. Setup prompts for the settings declared in its manifest and checks them before enabling the selected plugin.

- A **provider** receives the SMTP envelope and base64 message in a `deliver` request.
- A **scanner** receives a `scan` request for each stage it supports. The available capabilities are `reputation` and `classification`.
- **Middleware** receives a `transform` request just before inbound delivery. It can change the envelope, replace the message or reject it.

Mailbridge starts a fresh process for each request. To build a plugin, try the runnable middleware example, then follow the wire examples for the type you need. [Plugin development guide](docs/PLUGIN_DEVELOPMENT.md)

Then run the Cloudflare commands printed by the assistant and start Mailbridge:

```bash
docker compose up -d --build
docker compose ps
docker logs -f mail-bridge
```

Check the health endpoint:

```bash
curl http://127.0.0.1:3090/health
```

Expected response: `OK`.

See the wiki [Quick Start](https://github.com/imrasalghul/mailbridge/wiki/Quick-Start) for resource creation, Worker secrets, deployment, and validation.

## Upgrades and compatibility

**New installations use the new behavior by default; compatibility is retained for existing installations.** Fresh setup and `.env.example` select `MAILBRIDGE_BEHAVIOR_PROFILE=modern`. An existing environment without that setting stays in `legacy`, and rerunning setup preserves that choice. Upgrading the package or container does not silently enable stricter plugin contracts or create a receipt database. Compatibility mode remains supported for at least the next three releases; any later removal will be announced before it takes effect.

Compatibility concerns configuration and plugin interfaces. Both profiles keep the current Node.js requirement and dependency pins, authenticated webhooks, encrypted storage, safe error responses, correct SMTP retries, Unicode handling, and fixes that prevent audit failures from duplicating delivery. Envelope-only outbound recipients remain hidden in Bcc in both profiles.

| Setting | Existing environment / `legacy` | Fresh setup / `modern` |
| --- | --- | --- |
| `MAILBRIDGE_PLUGIN_STRICT` | `false`: existing discovery, response conventions, fallback for eligible unscoped secrets | `true`: explicit enabled registry, installed-file verification, typed configuration/responses, namespaced secrets |
| `MAILBRIDGE_DELIVERY_RECEIPTS` | `false`: repeated handoffs remain separate deliveries | `true`: durable deduplication and delivery-ID checks |
| `MAILBRIDGE_HTTP_ALLOW_REDIRECTS` | `true`: preserve redirect-based routes | `false`: require the final backend/Worker URL |
| `MAILBRIDGE_HTTP_TIMEOUT_MS` | No additional Worker handoff timeout | `120000` ms; `0` disables it |
| `MAILBRIDGE_LOG_FORMAT` | `text`, preserving prefixes with escaped control characters | `json` |
| `MAILBRIDGE_STRICT_FILE_READS` | `false`: preserve operator-configured file links during setup | `true`: reject linked setup configuration/key files |
| `MAILBRIDGE_DEAD_LETTER_QUEUE` | Setup retains an existing binding without requiring a new queue | Setup creates/configures a dead-letter queue |
| `MAILBRIDGE_KEEP_FAILED` (backend and Worker) | `false`: the Worker deletes rejected mail; the local queue drops items at `QUEUE_MAX_ATTEMPTS` or on a permanent failure | `true`: rejected mail is kept under `failed/` in R2; queue items are parked instead of dropped |
| `MAILBRIDGE_RAW_ENCODING` (Worker) | `text`: the message is decoded as UTF-8, as earlier backends expect | `base64`: the message's exact bytes, so 8-bit mail in any charset and its DKIM signature survive |
| `MAILBRIDGE_SWEEP` (Worker) | Not set: no scheduled re-send | Setup sets it with a 30-minute cron trigger when delivery receipts are on |

Each setting can override the profile in `.env` (or `/etc/mailbridge/mailbridge.env` on Debian). Before enabling strict plugins, reinstall or upgrade each plugin to produce the full dependency lock and integrity inventory, configure namespaced secrets, and run its health check. Disable unused plugins explicitly. Legacy rollback snapshots without a full dependency lock remain usable in legacy mode.

Restart Mailbridge after environment changes. Worker settings are separate: setup copies the profile, HTTP, recovery and raw-encoding overrides into `wrangler.toml`. For manual deployments, set those variables in the Worker's `[vars]` block or dashboard. Editing only the backend `.env` does not change an already-deployed Worker. Setup preserves existing Worker compatibility dates.

## Managing plugins

From a checkout, run these commands on the host that owns the plugin files. The standard Compose service mounts the plugin tree read-only. The CLI maps its `/app/data` paths back to the checkout's `data` directory. Substitute the published package name and manifest ID.

```bash
npm run plugins -- install your-plugin-package@1.2.3
npm run plugins -- list
# Set the plugin's configuration and namespaced secrets, then probe it as an unprivileged user.
npm run plugins -- test your-plugin-id
npm run plugins -- enable your-plugin-id
```

On Debian, use the packaged Node and CLI with `--system`. The installer and registry changes require administrator permissions. Run a process-mode probe as the `mailbridge` service user. This also works while the plugin is disabled.

```bash
sudo /opt/mailbridge/node/bin/node /opt/mailbridge/app/scripts/plugins.js --system install your-plugin-package@1.2.3
sudo -u mailbridge -- /opt/mailbridge/node/bin/node /opt/mailbridge/app/scripts/plugins.js --system test your-plugin-id
sudo /opt/mailbridge/node/bin/node /opt/mailbridge/app/scripts/plugins.js --system enable your-plugin-id
```

The CLI refuses process-mode probes as Unix root. A probe runs the package's own optional `health` handler with an empty payload. It checks the managed release against its integrity inventory in both profiles. Installation disables npm lifecycle scripts, records the full dependency lock and starts a new CLI installation disabled.

Store non-secret settings under the plugin ID in `MAILBRIDGE_PLUGIN_CONFIG_FILE`. For secrets, set `MAILBRIDGE_PLUGIN_<PLUGIN_ID>_<FIELD>`. Uppercase the ID, replace its hyphens with underscores, and keep the field's declared spelling. Each config and secret field needs a distinct environment key across installed plugins, including disabled ones. Key collisions are checked case-insensitively. Host controls and protected host credentials are reserved.

Use `upgrade PACKAGE@VERSION` to stage a new release. Upgrade and `rollback ID` preserve the current enabled flag and validate the candidate before switching. Rollback uses the previous installed release. Use `disable ID` to stop invoking a plugin and `remove ID` to unregister it. Retired releases stay available to running children. After a crash, verify the PID in the registry's `.operation` file has stopped before clearing a stale lock.

In strict mode, an invalid enabled plugin temporarily stops affected processing. Inbound scanner and middleware execution follows the manifest's `fail-open` or `fail-closed` policy. Providers report temporary or permanent delivery failures. Successful responses need a boolean `ok` and an object `result` with the fields for the operation.

| Execution setting | Strict default | Legacy default |
| --- | --- | --- |
| `MAILBRIDGE_PLUGIN_MAX_CONCURRENT` | 4 active | 0 (unlimited) |
| `MAILBRIDGE_PLUGIN_MAX_PENDING` | 100 waiting | 100 when concurrency is limited |
| `MAILBRIDGE_PLUGIN_WAIT_TIMEOUT_MS` | 15000 | 15000 when queued |
| `MAILBRIDGE_PLUGIN_TIMEOUT_MS` | 15000 per request | 15000 per request |
| `MAILBRIDGE_PLUGIN_MEMORY_MB` | 128 MiB V8 old space | 0 (Node default) |

In strict mode, `GET /health` uses a readiness snapshot refreshed at startup and every 30 seconds. It returns HTTP 503 when a required plugin is unavailable. The authenticated `GET /health?scope=inbound` used by the Worker's recovery sweep checks inbound readiness independently of outbound providers. Authenticated `GET /api/plugins/status` refreshes readiness and reports versions, state, execution counts and recent failure codes. Both authenticated routes use the inbound `X-Webhook-Secret`.

### Optional process isolation

Default `MAILBRIDGE_PLUGIN_SANDBOX=process` runs each plugin with the service account's filesystem and network permissions. The V8 old-space setting limits one portion of memory. On Windows, descendants can outlive their parent. Mailbridge cancels pending work and waits for active plugin cleanup on shutdown.

Set `MAILBRIDGE_PLUGIN_SANDBOX=docker` on a host with a Docker CLI and an accessible local engine to run every invocation in a disposable container. The runner mounts the release read-only, runs as UID and GID 65534, drops capabilities and limits CPU, memory and process count. Pre-pull the digest-pinned Node image from the Mailbridge Dockerfile, or set `MAILBRIDGE_PLUGIN_DOCKER_IMAGE` to another pre-pulled, digest-pinned image. A Docker failure ends the invocation.

Networking defaults to `MAILBRIDGE_PLUGIN_DOCKER_NETWORK=none`. Providers that call an external API need an explicitly selected network with suitable egress. The network setting applies to every plugin. Host and container network sharing are rejected. For fixtures, upgrade and recovery steps, see the [plugin development guide](docs/PLUGIN_DEVELOPMENT.md).

## Debian, Ubuntu, and Proxmox Mail Gateway

The amd64 package and APT repository support Debian 13 (Trixie) only. Install Mailbridge in a dedicated Debian 13 LXC or VM instead of directly on the Proxmox VE virtualization host.

Install the repository signing key and select the current distribution codename:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.alghul.com/gpg.key \
  | sudo gpg --dearmor --yes -o /etc/apt/keyrings/mailbridge-archive-keyring.gpg

. /etc/os-release
case "$VERSION_CODENAME" in
  trixie) ;;
  *) echo "Unsupported distribution: $VERSION_CODENAME" >&2; exit 1 ;;
esac

echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/mailbridge-archive-keyring.gpg] https://deb.alghul.com $VERSION_CODENAME main" \
  | sudo tee /etc/apt/sources.list.d/mailbridge.list
sudo apt-get update
sudo apt-get install mailbridge
```

Run the interactive configuration assistant, review the generated settings, and start the service:

```bash
sudo mailbridge-setup
sudoedit /etc/mailbridge/mailbridge.env
sudo systemctl enable --now mailbridge
sudo systemctl status mailbridge
```

The assistant creates the long runtime configuration, local encryption keys, queue secret, and Cloudflare Worker configuration. Follow its printed Wrangler commands to upload Worker secrets and deploy the Worker; never upload the generated private key.

## Security Defaults

- Inbound R2 objects contain ciphertext, never plaintext mail.
- The R2 decryption private key remains on the Mailbridge host.
- Local retry files are encrypted at rest.
- The SMTP relay is disabled and loopback-restricted by default.
- Relay STARTTLS and private SMTP certificate verification are preferred.
- Spam filtering fails closed unless explicitly configured otherwise.
- Spamhaus and AI screening are disabled by default.
- Generated secret-bearing configuration files use mode `0600`.

Never commit `.env`, live `wrangler.toml`, private keys, provider credentials, tunnel tokens, `data/`, or `secrets/`.

Read the complete [Security Model](https://github.com/imrasalghul/mailbridge/wiki/Security-Model) and repository [Security Policy](SECURITY.md).

## Delivery retries and recovery

The Worker supplies a stable delivery identity for each R2 object. With MAILBRIDGE_DELIVERY_RECEIPTS=true (the modern default), Mailbridge stores completed outcomes in `DATA_DIR/delivery-receipts.db`; repeated or concurrent handoffs reuse those outcomes. This prevents another SMTP delivery when the original HTTP response or R2 cleanup fails. Back up this database along with the queue and its keys, and retain it while an R2 object or queue reference might still be replayed. Receipts contain identifiers, hashes, and generic outcomes, not raw mail. SMTP itself cannot guarantee exactly-once delivery if the process crashes after the remote server accepts mail but before the receipt is saved, or if the SMTP acknowledgement is lost.

SMTP 4xx failures enter the encrypted local retry queue; SMTP 5xx rejections return HTTP 422. Only explicit HTTP 400, 406, 413, or 422 responses count as rejections. Authentication, configuration, timeout, throttling, and server failures retry without touching R2 ciphertext.

Cloudflare has already accepted every message, so a sender never gets a bounce for mail Mailbridge can't deliver. With `MAILBRIDGE_KEEP_FAILED=true` (the modern default), nothing undeliverable is deleted automatically:

- **Worker:** a rejected message moves from `inbound/` to `failed/` in R2, still encrypted, with `failedStatus` and `failedAt` metadata. Replay it with the recovery endpoint below once the cause is fixed, or delete it yourself. A replayed message that is rejected again stays in `failed/`. Without the setting, rejected mail is deleted as before.
- **Local queue:** an item that reaches `QUEUE_MAX_ATTEMPTS` is parked instead of dropped and retried every `QUEUE_PARKED_RETRY_MINUTES` (default 60), after newer mail. An item that gets a permanent SMTP failure is parked without automatic retries. Parked items stay encrypted on disk; `npm run queue -- list` shows them (metadata only), `npm run queue -- retry ID` (or `--all`) puts them back in the queue with a fresh attempt count, and `npm run queue -- delete ID --yes` removes one. In the container: `docker exec mail-bridge npm run queue -- list`. The Debian package has no `npm`; run the bundled Node as the service's user, so the queue files keep their owner: `sudo -u mailbridge /opt/mailbridge/node/bin/node /opt/mailbridge/app/scripts/queue.js --system list` (or `retry ID`, `delete ID --yes`).

### Re-sending after a long outage

Cloudflare Queues retries a failed handoff three times (about 8 minutes) before moving it to the dead-letter queue. The encrypted object stays in R2. With `MAILBRIDGE_SWEEP = "true"` and a cron trigger, the Worker scans up to `MAILBRIDGE_SWEEP_MAX_MESSAGES` objects (default 1000) per run and re-queues `inbound/` objects older than `MAILBRIDGE_SWEEP_MIN_AGE_MINUTES` (default 60). Each run resumes where the previous one stopped and wraps after reaching the end. Objects under `failed/` are never re-sent automatically.

```toml
[vars]
MAILBRIDGE_SWEEP = "true"

[triggers]
crons = ["*/30 * * * *"]
```

The sweep requires delivery receipts (`MAILBRIDGE_DELIVERY_RECEIPTS=true` on the backend). The Worker checks for receipt support with an authenticated `GET /health` and uses `POST /api/webhook/email/recovery` for swept deliveries. Make both routes reachable on the `NODE_APP_URL` host. If you proxy a custom webhook path, also forward that path with `/recovery` appended. Fresh modern setup enables the sweep and adds the cron trigger when receipts are on. If enabling receipts on an existing installation, reconcile any R2 objects left by deliveries made while receipts were disabled before enabling the sweep. Those earlier deliveries have no receipt to match.

Fresh modern setup creates `mailbridge-inbound-dead-letter` before deployment. Existing installations can opt in with `MAILBRIDGE_DEAD_LETTER_QUEUE=true` when rerunning setup, or create the queue manually and add `dead_letter_queue = "mailbridge-inbound-dead-letter"` to their queue consumer, using the actual queue name if customized. Monitor this queue: [Cloudflare moves exhausted messages to the dead-letter queue](https://developers.cloudflare.com/queues/configuration/dead-letter-queues/), whose retention is finite. The encrypted R2 object remains available for recovery even after its queue reference expires, unless a bucket lifecycle rule removes it.

After correcting the underlying delivery failure, take the `objectKey` from a dead-letter message or the R2 listing and call the authenticated recovery endpoint. This example uses the inbound `WEBHOOK_SECRET` from the local environment file and prints only the response status:

```bash
node --env-file=.env --input-type=module <<'NODE'
const response = await fetch('https://mailbridge-worker.example.workers.dev/api/replay/email', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': process.env.WEBHOOK_SECRET },
  body: JSON.stringify({ objectKey: 'inbound/2026-10-21/replace-with-object-uuid.bin' })   // or failed/...
});
console.log(response.status);
if (response.status !== 202) process.exitCode = 1;
NODE
```

Replace the Worker hostname and object key. HTTP 202 means the encrypted reference was queued again; acknowledge the old dead-letter entry after this succeeds. The outbound-only secret cannot authorize recovery. Enable backend receipt support before replaying mail that might already have been accepted. Deploy the backend before the Worker when adopting modern behavior, then verify with synthetic staging mail. Legacy mode deliberately retains repeated-delivery semantics.

## Documentation

- [Wiki Home](https://github.com/imrasalghul/mailbridge/wiki)
- [Quick Start](https://github.com/imrasalghul/mailbridge/wiki/Quick-Start)
- [Architecture](https://github.com/imrasalghul/mailbridge/wiki/Architecture)
- [Inbound Delivery](https://github.com/imrasalghul/mailbridge/wiki/Inbound-Delivery)
- [Outbound Relay and Providers](https://github.com/imrasalghul/mailbridge/wiki/Outbound-Relay-and-Providers)
- [Spam and Reputation Filtering](https://github.com/imrasalghul/mailbridge/wiki/Spam-and-Reputation-Filtering)
- [Encrypted Queue and Audit](https://github.com/imrasalghul/mailbridge/wiki/Encrypted-Queue-and-Audit)
- [Configuration Reference](https://github.com/imrasalghul/mailbridge/wiki/Configuration-Reference)
- [Cloudflare Setup](https://github.com/imrasalghul/mailbridge/wiki/Cloudflare-Setup)
- [Deployment](https://github.com/imrasalghul/mailbridge/wiki/Deployment)
- [Testing and Operations](https://github.com/imrasalghul/mailbridge/wiki/Testing-and-Operations)
- [Troubleshooting](https://github.com/imrasalghul/mailbridge/wiki/Troubleshooting)

## Repository Layout

```text
server.js          Main Node.js backend
worker.js          Cloudflare Worker entrypoint
lib/               Crypto, queue, filtering, transport, and provider modules
test/              Node test suite
scripts/setup.js   Interactive configuration generator
Dockerfile         Production image
docker-compose.yml Local/runtime deployment
entrypoint.sh       Container startup and process supervision
```

This repository contains backend and Cloudflare edge code only; there is no browser frontend.

## Development

```bash
npm install
npm test
npm audit --omit=dev
npx --no-install wrangler deploy --dry-run --config wrangler.example.toml
```

For container changes:

```bash
docker compose up -d --build
docker logs -f mail-bridge
```

Preserve webhook authentication, ciphertext-only R2 storage, local private-key ownership, queue encryption, CIDR relay protections, and fail-closed filtering behavior. Add tests for changes to parsing, crypto, queues, spam logic, webhook handling, or providers.

See [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md) for repository-specific development guidance.

## License

See [LICENSE](LICENSE).
