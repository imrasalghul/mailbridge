# Mailbridge

Mailbridge connects Cloudflare Email Routing to a private SMTP server. An Email Worker encrypts inbound mail, and the Rust backend decrypts and screens it before local delivery. The optional outbound relay sends trusted SMTP traffic through Cloudflare Email Service or a provider plugin.

Use Docker Compose for a checkout or install the APT package on Debian or Ubuntu for a systemd service. The wiki covers deployment, configuration and troubleshooting. [Mailbridge Wiki](https://github.com/imrasalghul/mailbridge/wiki)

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
-> Cloudflare Email Service or configured provider plugin
```

## Highlights

- Public-key encryption before R2 storage and authenticated delivery to Mailbridge
- SpamAssassin scoring via local `spamd` or Postmark SpamCheck, with optional reputation and classification plugins
- Exchange-compatible spam headers, optional subject tagging and verified TLS for private SMTP delivery
- CIDR-restricted outbound relay with optional STARTTLS and configurable message size
- Encrypted local retries, SQLite audit events and optional delivery receipts
- Interactive setup and optional in-container Cloudflare Tunnel

## Quick Start

For the Compose installation, the host-side setup command requires Node.js 22.23.5 or newer, Rust 1.100 or newer with Cargo, CMake and a C/C++ toolchain. The deployment requires Docker with Compose, a private SMTP server and access to Cloudflare Email Routing, Workers, R2 and Queues. For a systemd installation, follow the [APT installation instructions](#debian-ubuntu-and-proxmox-mail-gateway).

```bash
git clone https://github.com/imrasalghul/mailbridge.git
cd mailbridge
npm ci
npm run setup
```

Setup creates `.env`, `wrangler.toml`, runtime directories, webhook secrets, a queue master key and the RSA keypair for the encrypted R2 handoff. It asks before overwriting configuration and preserves existing keys and settings on reruns. If the queue master key is missing and queued mail exists, restore the original key from backup before running setup.

Follow the printed Cloudflare commands to create resources, upload Worker secrets and deploy the Worker. Then start the service and check that the health endpoint returns `OK`.

```bash
docker compose up -d --build
docker compose ps
curl --fail http://127.0.0.1:3090/health
```

Use `docker logs -f mail-bridge` to follow startup and delivery. [Cloudflare setup and validation](https://github.com/imrasalghul/mailbridge/wiki/Quick-Start)

## Upgrades and compatibility

Fresh setup and `.env.example` select `MAILBRIDGE_BEHAVIOR_PROFILE=modern`. An existing installation without a profile setting stays on `legacy` after an upgrade or a setup rerun. Both profiles authenticate webhook deliveries and use the same queue, audit, and receipt formats as the 1.4.5 Node backend. When switching binaries, stop the old service and keep the data and secrets directories, queue master key, private key, environment, and plugin releases together. The legacy profile remains supported for at least the next three releases. Any later removal will be announced in advance.

| Setting | Existing environment / `legacy` | Fresh setup / `modern` |
| --- | --- | --- |
| `MAILBRIDGE_PLUGIN_STRICT` | `false` (existing discovery and response formats, eligible unscoped secrets) | `true` (enabled registry entries, verified files, typed settings and responses, namespaced secrets) |
| `MAILBRIDGE_DELIVERY_RECEIPTS` | `false` (each handoff is a separate delivery) | `true` (durable deduplication and delivery-ID checks) |
| `MAILBRIDGE_HTTP_ALLOW_REDIRECTS` | `true` (allow redirect-based routes) | `false` (require the final backend or Worker URL) |
| `MAILBRIDGE_HTTP_TIMEOUT_MS` | No additional Worker handoff timeout | `120000` ms (use `0` to disable) |
| `MAILBRIDGE_LOG_FORMAT` | `text`, preserving prefixes with escaped control characters | `json` |
| `MAILBRIDGE_STRICT_FILE_READS` | `false` (follow operator-configured file links during setup) | `true` (reject links to setup configuration or keys) |
| `MAILBRIDGE_DEAD_LETTER_QUEUE` | Setup retains an existing binding without requiring a new queue | Setup creates/configures a dead-letter queue |
| `MAILBRIDGE_KEEP_FAILED` (backend and Worker) | `false` (delete rejected R2 mail and drop exhausted or permanently failed local queue items) | `true` (retain rejected mail under `failed/` in R2 and park failed local queue items) |
| `MAILBRIDGE_RAW_ENCODING` (Worker) | `text` (decode the message as UTF-8 for older backends) | `base64` (preserve the original bytes across the Worker-to-backend handoff) |
| `MAILBRIDGE_SWEEP` (Worker) | Unset (no scheduled re-send) | Setup sets it with a 30-minute cron trigger when delivery receipts are on |

Override backend settings in `.env` or, on Debian, in `/etc/mailbridge/mailbridge.env`. Before enabling strict plugins, reinstall or upgrade each plugin to produce the full dependency lock and integrity inventory, configure namespaced secrets, and run its health check. Disable unused plugins explicitly. Legacy rollback snapshots without a full dependency lock remain usable in legacy mode.

Restart Mailbridge after changing its environment. Setup also writes the Worker settings to `wrangler.toml` and preserves its compatibility date. Manual deployments can set the same values in the Worker's `[vars]` block or dashboard. Redeploy the Worker to apply its changes.

Base64 handoff preserves 8-bit mail across transport. Later changes to signed headers or message bodies, including subject tagging and plugin transformations, can invalidate a DKIM signature.

## Managing plugins

The Rust plugin host speaks the existing API v1 JSON-lines protocol. Existing JavaScript plugins run under Node in a child process or in the configured Docker sandbox. The compatibility hook uses the existing npm registry, package integrity checks, and scoped settings. Packaged installations include Node and npm.

### Bundled outbound providers

The Rust backend ships four provider plugins in its executable. Run `mailbridge plugins bundled` to list them. Select one in guided setup or set `RELAY_UPSTREAM_PROVIDER` to its full ID and configure the listed environment variables. Enable the trusted SMTP relay with `SMTP_RELAY_ENABLED=true` and restart the service.

| Target | Service | Required environment settings |
| --- | --- | --- |
| `bundled:resend` | Resend | `MAILBRIDGE_PLUGIN_RESEND_API_KEY` |
| `bundled:sendgrid` | Twilio SendGrid | `MAILBRIDGE_PLUGIN_SENDGRID_API_KEY` |
| `bundled:aws` | Amazon SES v2 | `MAILBRIDGE_PLUGIN_AWS_REGION`, `MAILBRIDGE_PLUGIN_AWS_ACCESS_KEY_ID`, `MAILBRIDGE_PLUGIN_AWS_SECRET_ACCESS_KEY` |
| `bundled:azure` | Azure Communication Services Email | `MAILBRIDGE_PLUGIN_AZURE_ENDPOINT`, `MAILBRIDGE_PLUGIN_AZURE_ACCESS_KEY` |

For temporary AWS credentials, also set `MAILBRIDGE_PLUGIN_AWS_SESSION_TOKEN`. Azure takes the resource origin (for example `https://your-resource.communication.azure.com`) and the base64 access key. Use a sender authorized in the selected provider account. Run `mailbridge plugins test bundled:resend` as the service user to check local configuration and child execution. A successful mail submission records provider acceptance. Azure returns the operation ID for tracking the send.

Each submission uses the current SMTP envelope. For Resend, a message with multiple blind recipients and no visible recipient enters the encrypted per-recipient queue before submission. This keeps the other blind addresses private. SendGrid can handle that case in one API request using separate personalizations. AWS sends raw MIME and strips blind-recipient headers. The other adapters translate MIME bodies, reply addresses and attachments into their provider’s JSON format.

Bundled plugins use the existing API v1 process limits and Docker isolation settings. In Docker sandbox mode on Linux, the runner can mount the installed executable read-only in the pinned runner image. For a remote Docker daemon or a non-Linux host, set `MAILBRIDGE_NATIVE_PLUGIN_DOCKER_IMAGE` to a pre-pulled, digest-pinned Linux Mailbridge image containing this version of `/app/mailbridge`. Configure `MAILBRIDGE_PLUGIN_DOCKER_NETWORK` with provider egress for delivery.

### Installed JavaScript plugins

Bare plugin IDs such as `resend` and `sendgrid` select installed npm provider plugins. Existing packages, registry entries and queue rows keep their meaning. Cloudflare Email Service remains available as `cloudflare`. Setup also supports Mailgun and other community packages. Inbound scanners handle reputation or classification, and middleware can change or reject a message before local delivery.


From a checkout, run these commands on the host that owns the plugin files. The standard Compose service mounts the plugin tree read-only. The CLI maps its `/app/data` paths back to the checkout's `data` directory. Substitute the published package name and manifest ID.

```bash
npm run plugins -- install your-plugin-package@1.2.3
npm run plugins -- list
# Set the plugin's configuration and namespaced secrets, then probe it as an unprivileged user.
npm run plugins -- test your-plugin-id
npm run plugins -- enable your-plugin-id
```

On Debian and Ubuntu, the `mailbridge plugins` command reads the system configuration. The installer and registry changes require administrator permissions. Run a process-mode probe as the `mailbridge` service user. This also works while the plugin is disabled.

```bash
sudo mailbridge plugins install your-plugin-package@1.2.3
sudo -u mailbridge -- mailbridge plugins test your-plugin-id
sudo mailbridge plugins enable your-plugin-id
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

The APT repository provides native amd64 packages for Debian 13 (Trixie), Ubuntu 24.04 LTS (Noble) and Ubuntu 26.04 LTS (Resolute). For a Proxmox deployment, use a dedicated Debian 13 LXC or VM.

The archive signing key changed on November 29, 2026. Its primary fingerprint is
`E2CCE9ECEB4941A948EE73A63E8DF873D015C42B`. A copy of the [public key](packaging/apt-repo/archive-key.asc) is also kept in this repository.

On a fresh Debian or Ubuntu system, install the tools needed to configure APT.

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg
```

For both new and existing installations, run the following block to install the current key. It exports only the key matching the published fingerprint. Existing installations can then run `sudo apt-get update` with their current source entry.

```bash
(
  set -eu
  keydir=$(mktemp -d)
  trap 'rm -rf -- "$keydir"' EXIT
  curl -fsSL https://deb.alghul.com/gpg.key -o "$keydir/archive.asc"
  gpg --batch --homedir "$keydir" --import "$keydir/archive.asc"
  gpg --batch --homedir "$keydir" --export E2CCE9ECEB4941A948EE73A63E8DF873D015C42B > "$keydir/archive.gpg"
  test -s "$keydir/archive.gpg"
  sudo install -d -m 0755 /etc/apt/keyrings
  sudo install -m 0644 "$keydir/archive.gpg" /etc/apt/keyrings/mailbridge-archive-keyring.gpg
)
```

On a new installation, add the package source and install Mailbridge.

```bash
. /etc/os-release
case "$ID/$VERSION_CODENAME/$(dpkg --print-architecture)" in
  debian/trixie/amd64|ubuntu/noble/amd64|ubuntu/resolute/amd64) ;;
  *) echo "Unsupported APT target: $ID $VERSION_CODENAME $(dpkg --print-architecture)" >&2; exit 1 ;;
esac

echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/mailbridge-archive-keyring.gpg] https://deb.alghul.com $VERSION_CODENAME main" \
  | sudo tee /etc/apt/sources.list.d/mailbridge.list
sudo apt-get update
sudo apt-get install mailbridge
```

Run setup, review the generated settings and start the service.

```bash
sudo mailbridge setup
sudoedit /etc/mailbridge/mailbridge.env
sudo systemctl enable --now mailbridge
sudo systemctl status mailbridge
```

Run `mailbridge --help` to see all packaged commands. The executable accepts `start`, `setup`, `queue`, and `plugins`, with or without `run` before the command. Running `mailbridge` by itself starts the service. The existing `mailbridge-setup` command also opens guided setup.

Setup writes system configuration under `/etc/mailbridge` and stores queue data in `/var/lib/mailbridge`. Follow its printed Wrangler commands to upload the Worker secrets and deploy the Worker. Keep the R2 decryption private key on the Mailbridge host.

## Security Defaults

- Inbound R2 objects contain ciphertext, never plaintext mail.
- The R2 decryption private key remains on the Mailbridge host.
- Local retry files are encrypted at rest.
- The SMTP relay is disabled and loopback-restricted by default.
- Relay STARTTLS and private SMTP certificate verification are preferred.
- Spam filtering fails closed unless explicitly configured otherwise.
- Spamhaus and AI screening are disabled by default.
- Setup writes the checkout's `.env` with mode `0600`. On Debian, the system environment file is readable by root and the `mailbridge` service group (mode `0640`).

Never commit `.env`, live `wrangler.toml`, private keys, provider credentials, tunnel tokens, `data/`, or `secrets/`.

Read the complete [Security Model](https://github.com/imrasalghul/mailbridge/wiki/Security-Model) and repository [Security Policy](SECURITY.md).

## Delivery retries and recovery

The Worker uses each R2 object's stable delivery ID for every attempt. With `MAILBRIDGE_DELIVERY_RECEIPTS=true` (the modern default), Mailbridge records completed outcomes in `DATA_DIR/delivery-receipts.db`. If the HTTP response or R2 cleanup fails after a receipt is saved, a repeated handoff reuses the outcome. Back up the receipt database with the queue and its keys, and retain the database while any references might be replayed. It holds identifiers, hashes and generic outcomes. A crash between SMTP acceptance and saving the receipt, or a lost SMTP acknowledgement, can still lead to duplicate delivery.

For inbound mail, temporary SMTP failures enter the encrypted local queue. Permanent SMTP rejections return HTTP 422. The Worker treats HTTP 400, 406, 413 and 422 as rejections and retries authentication, timeout, throttling and server failures. Because Cloudflare has already accepted the message, monitor failed deliveries on the bridge.

When delivery receipts are enabled, the Rust backend records a tracked inbound handoff in the same transaction that queues the message. If a restart interrupts the HTTP receipt write, a replay can recover the original HTTP 202 even after the queue entry has been processed. Before rolling back to Node after such a failure, let Rust process the pending replay. Node 1.4.5 recognizes the completed receipt and cannot recover the intermediate queue record itself.

When an outbound provider fails temporarily, the Rust relay queues every recipient from that SMTP submission in one transaction. If the queue write fails, the client gets SMTP 450 and can retry the whole submission. Rust daemons sharing the local queue take turns draining it. On a graceful shutdown, the active daemon finishes its current delivery and saves the outcome before handing over. Stop the 1.4.5 Node service before starting Rust on the same queue, because Node does not acquire the drain lock. A provider that accepts mail before its connection breaks can still receive a repeated submission.

With `MAILBRIDGE_KEEP_FAILED=true`, the modern default, two places can hold mail for recovery.

- **R2** holds rejected inbound mail under `failed/`, still encrypted. Inspect the `failedStatus` and `failedAt` metadata, then replay the message after correcting the cause. A second rejection leaves the object under `failed/`. With this setting disabled, the Worker deletes rejected mail.
- **The local queue** parks items that reach `QUEUE_MAX_ATTEMPTS` and retries them after newer mail at `QUEUE_PARKED_RETRY_MINUTES` intervals (default 60). Items parked after a permanent failure wait for manual action. `list` shows queue metadata. Use `retry ID` or `retry --all` to requeue parked mail with a fresh attempt count, or `delete ID --yes` to remove an item.

Use the command for your installation. On Debian and Ubuntu, `mailbridge run queue` and `mailbridge queue` both list the local queue. Queue commands invoked as root run as the `mailbridge` service account to preserve file ownership.

```bash
# From a checkout
npm run queue -- list

# In the running Compose container
docker exec mail-bridge npm run queue -- list

# On Debian or Ubuntu
sudo -u mailbridge -- mailbridge queue list
```

### Re-sending after a long outage

The generated queue consumer allows three retries. With a dead-letter queue configured, exhausted references move there for inspection. The encrypted object stays in R2. With `MAILBRIDGE_SWEEP = "true"` and a cron trigger, the Worker scans up to `MAILBRIDGE_SWEEP_MAX_MESSAGES` objects (default 1000) per run and re-queues `inbound/` objects older than `MAILBRIDGE_SWEEP_MIN_AGE_MINUTES` (default 60). Each run resumes where the previous one stopped and wraps after reaching the end. Objects under `failed/` are never re-sent automatically.

```toml
[vars]
MAILBRIDGE_SWEEP = "true"

[triggers]
crons = ["*/30 * * * *"]
```

The sweep requires delivery receipts (`MAILBRIDGE_DELIVERY_RECEIPTS=true` on the backend). The Worker checks inbound readiness and the active receipt marker with an authenticated `GET /health?scope=inbound` and uses `POST /api/webhook/email/recovery` for swept deliveries. Make both routes reachable on the `NODE_APP_URL` host. If you proxy a custom webhook path, also forward that path with `/recovery` appended. Fresh modern setup enables the sweep and adds the cron trigger when receipts are on. If enabling receipts on an existing installation, reconcile any R2 objects left by deliveries made while receipts were disabled before enabling the sweep. Those earlier deliveries have no receipt to match.

Fresh modern setup creates `mailbridge-inbound-dead-letter` before deployment. Existing installations can opt in with `MAILBRIDGE_DEAD_LETTER_QUEUE=true` when rerunning setup, or create the queue manually and add `dead_letter_queue = "mailbridge-inbound-dead-letter"` to their queue consumer, using the actual queue name if customized. Monitor the dead-letter queue before its references expire. Encrypted objects remain in R2 subject to the bucket's lifecycle rules. [Cloudflare dead-letter queues](https://developers.cloudflare.com/queues/configuration/dead-letter-queues/)

After correcting the underlying delivery failure, take the `objectKey` from a dead-letter message or the R2 listing and call the authenticated recovery endpoint. Run this example from a checkout after substituting your Worker hostname and object key. It reads the inbound `WEBHOOK_SECRET` from `.env` and prints the HTTP status.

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

Acknowledge the old dead-letter entry after the Worker returns HTTP 202, which confirms that it queued the reference again. When adopting modern recovery, deploy the backend and enable receipts before deploying the Worker. Verify the recovery path with synthetic staging mail.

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
src/               Rust HTTP service, inbound pipeline and delivery orchestration
crates/            Transport, store, plugin host, setup and shared components
server.js          Node-compatible launcher for the Rust binary
worker.js          Cloudflare Worker entrypoint
lib/               JavaScript plugin compatibility code and 1.4.5 reference modules
test/              Node and native process-level compatibility tests
test-support/      Frozen 1.4.5 server entrypoint for differential tests
scripts/native.cjs Source and packaged npm command launcher
Dockerfile         Production image
docker-compose.yml Local/runtime deployment
entrypoint.sh       Container startup and process supervision
```

## Development

From a checkout, install Rust 1.100 or newer, a C/C++ compiler, CMake, and Node.js 22.23.5 or newer. The npm commands build the native binary with the committed Cargo lockfile. The Docker and Debian packages carry a prebuilt binary.

`npm test` runs the Rust workspace tests, compares the native server against the 1.4.5 fixtures, and runs the Node test suite. Set `MAILBRIDGE_TEST_DOCKER=true` with the runner image already pulled to exercise real plugin isolation.

```bash
npm ci
npm test
npm audit --omit=dev
npx --no-install wrangler deploy --dry-run --config wrangler.example.toml
```

For container changes, rebuild and inspect the startup logs.

```bash
docker compose up -d --build
docker logs -f mail-bridge
```

Preserve webhook authentication, ciphertext-only R2 storage, local private-key ownership, queue encryption, CIDR relay protections, and fail-closed filtering behavior. Add tests for changes to parsing, crypto, queues, spam logic, webhook handling, or providers.

See [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md) for repository-specific development guidance.

## License

See [LICENSE](LICENSE).
