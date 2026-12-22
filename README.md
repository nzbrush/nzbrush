# NZBrush

**NZBrush** is a clean-room, self-contained Rust NZB downloader licensed under the MIT License.

## Key Properties

- **Optional playback during download**: Enable `hard_linking` with Direct Write to preview incomplete files under `complete_dir/.nzbrush-preview-<id>/`. Both directories must share a filesystem. Use a read-only player because editing the preview also edits the download. Links are removed when the download writer exits. The default `hard_linking_ignore_ext` excludes `.zip`, `.7z`, `.rar`, `*.7z.###` and `*.r##` (each `#` matches a digit).
- **Single self-contained binary**: Zero external runtime binaries required (`par2`, `unrar`, `7z`, `tar`, `unzip`, OpenSSL, SQLite, and libbz2 are all built statically into the Rust binary).
- **Pure-Rust PAR2 Engine**: Spec-compliant PAR 2.0 packet parser, streaming MD5/CRC32 download verification (0-byte disk re-read when metadata arrives first), cross-file renamed/obfuscated file matching, O(1) rolling CRC32 sliding-window scan for byte-shifted files, multi-set on-demand recovery volume fetch, nested archive inner PAR2 repair, and $GF(2^{16})$ Reed-Solomon in-place repair.
- **Pure-Rust Archive, RAR Recovery & Direct Unpack**: Self-contained ZIP, TAR/TAR.GZ/TAR.BZ2, 7z, and clean-room RAR4/RAR5 multi-volume extraction, standard RAR4 `RecVol3` / RAR5 `RecVol5` `.rev` recovery volume reconstruction, Direct Unpack streaming during download (with in-process pause/resume retention and automatic fallback on PAR2 repair/encryption), recursive nested extraction, atomic collision-safe extraction, configurable `keep_broken_archives` partial output retention (covers post-processing PAR2/archive corruption; does not cover missing articles when no PAR2 set exists), and path-traversal boundary protection.
- **Async NNTP Pipeline & Multi-Provider Pool**: Chunk-resilient RFC 3977 multiline & dot-unstuffing reader, configurable per-connection pipelining (`articles_per_request`), priority groups (`0..99`), retention optimization, `Required`/`Optional` failover, TLS with configurable certificate verification levels, SOCKS5 (anonymous/auth + remote DNS), and HTTP CONNECT proxy support with strict no-direct-fallback.
- **HTTP API, Web UI & Automation**: JSON/XML API, `apikey`/`nzbkey`/`config_lock`/`inet_exposure`, non-root `url_base` & `xff_trusted_hosts`, `scriptlog` API, `NZBRUSH_*` script environment variables, watch folder, multi-feed RSS with ordered rules, built-in Newznab indexer search, multi-channel SMTP/Webhook/Script notifications, schedules, and legacy INI migration.
- **MIT Licensed**: Clean-room implementation with permissive MIT/Apache-2.0/BSD/ISC/Zlib dependencies.

## Quick start

NZBrush 0.1 ships a container image for `linux/amd64` and `linux/arm64`, plus
static Linux binaries for x86-64 and ARM64 on the
[Releases](https://github.com/nzbrush/nzbrush/releases) page. On macOS and
Windows, [build from source](#build--usage).

### Docker

```bash
docker run -d --name nzbrush \
  -p 8080:8080 \
  -e PUID=1000 -e PGID=1000 \
  -v /srv/nzbrush:/data \
  --restart unless-stopped \
  ghcr.io/nzbrush/nzbrush:latest
docker logs nzbrush
```

Everything lives under `/data`: `nzbrush.toml`, the `admin/` state and logs,
and by default the `incomplete/` and `complete/` download folders. Set `PUID`
and `PGID` to the owner of the host folder. Without them NZBrush runs as root.

### Linux binary

```bash
tar -xzf nzbrush-v0.1.0-x86_64-unknown-linux-musl.tar.gz
./nzbrush --data-dir ~/nzbrush serve
```

The binary listens on `127.0.0.1:8080` until you change the address under
**Config → General** or pass `--host 0.0.0.0`.

### First sign-in

On its first start NZBrush writes `nzbrush.toml` with a new random Admin API
key and NZB key, and prints the Admin API key once to the console. For the
container, that is `docker logs nzbrush`. The key is also saved as `api_key`
in `nzbrush.toml`.

Open `http://<host>:8080`, enter the key, and follow the setup wizard to add
your news server. To sign in with a user name and password instead, set up a web
login under **Config → General**. Rotate either key there at any time.

If you upgrade from a build that used the old shared default keys, NZBrush keeps
them working but shows a warning on every start until you rotate both.

### Connecting Sonarr, Radarr and Prowlarr

Add NZBrush as a **SABnzbd** download client with your host, port 8080 and the
Admin API key. The **NZBGet** client type also works. See
[NZBGet client compatibility](#nzbget-client-compatibility). When the apps run
in other containers, mount the download folders at the same path in each
container so imports can find finished files.

### Disk space

Leave free space of at least twice the size of the largest release you download.
While archives are extracted, the downloaded parts and the extracted files both
exist until cleanup. In one test, a 121 GiB release needed 242 GiB at its peak.

### Moving from SABnzbd or NZBGet

The setup wizard imports settings from `sabnzbd.ini` or `nzbget.conf`. To bring
over the queue or history too, use the CLI with JSON from the SABnzbd API
(`mode=queue&output=json` and `mode=history&output=json`), while NZBrush is
stopped:

```bash
nzbrush migrate --ini sabnzbd.ini --output nzbrush.toml \
  --queue queue.json --history history.json
```

See [Migration, routing and automation](#migration-routing-and-automation).

### Privacy

NZBrush collects no telemetry. It contacts your news servers, indexers and
feeds, and any notification services you configure. Two features that reach
the internet are off until you turn them on: the daily new release check, which
asks `api.github.com` for the latest NZBrush release, and automatic Let's Encrypt
certificates.

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/nzbrush-core` | Config, NZB strict/tolerant parser, yEnc codec, Direct Write storage & article cache, SQLite WAL state/backup/repair, pure-Rust PAR2, pure-Rust archives & Direct Unpack, categories, sorting/cleanup, dedup, schedules, legacy INI migration |
| `crates/nzbrush-nntp` | Async NNTP RFC 3977 protocol parser, SOCKS5 & HTTP CONNECT proxies, TLS client, pipelining, provider priority pool, bandwidth throttle |
| `crates/nzbrush-engine` | Download & post-processing orchestrator, fault injection, `NZBRUSH_*` script runner, watch scanner, RSS engine, Newznab indexer search, SMTP/Webhook/Script notifier |
| `crates/nzbrush-api` | Axum HTTP API, auth & reverse-proxy trust checks, JSON/XML serializer, embedded Web UI |
| `crates/nzbrush-host` | Shared serve lifecycle (config load, engine, optional HTTP server, restart/stop) used by the CLI and embedding hosts |
| `crates/nzbrush-ffi` | C ABI and safe Rust API that run the engine inside native macOS/Windows clients |
| `crates/nzbrush-cli` | Self-contained `nzbrush` CLI binary (`serve`, `init`, `migrate`, `diagnose`, `version`) |
| `crates/nzbrush-testkit` | Offline deterministic fixtures, local NNTP/TLS, SOCKS5/HTTP proxy, HTTP, and SMTP simulators, black-box integration tests, and `proptest` fuzz suites |

## Build & Usage

```bash
# Build self-contained release binary
cargo build --release --bin nzbrush

# Run all unit, black-box integration, and property/fuzz tests
cargo test --workspace

# CLI usage (without --config or --data-dir, data goes to ./nzbrush_data)
./target/release/nzbrush init --output ./nzbrush.toml
./target/release/nzbrush serve --config ./nzbrush.toml
./target/release/nzbrush migrate --ini /path/to/legacy.ini --output ./nzbrush.toml
./target/release/nzbrush diagnose --config ./nzbrush.toml
```

## Built-in HTTPS

Open **Config → General → HTTPS**. Leave HTTPS off when a reverse proxy terminates TLS. Otherwise choose a single hostname and an unused TLS port on the same listen address. Save and restart NZBrush. Configure your clients with the HTTPS URL directly. Browser sessions and API keys do not transfer across origins.

- **Manual certificate** reads a PEM certificate chain (leaf first) and a matching unencrypted PEM private key from local files. NZBrush checks for changes each minute. **Reload certificate** applies them immediately. A failed reload keeps the current certificate in service.
- **Automatic** uses Let's Encrypt. Review the [subscriber agreement](https://letsencrypt.org/repository/) before opting in. The staging CA issues untrusted test certificates. Production and staging have separate account and certificate caches.
- **HTTP-01** requires public TCP port 80 to reach the configured HTTP port. In Docker, an example mapping is `80:8080` and `443:443`. Ensure that both IPv4 and IPv6 DNS records point to working listeners.
- **DNS-01** requires access to the authoritative DNS zone. Enter credentials over HTTPS or localhost. NZBrush stores them in the local SecretStore and verifies TXT propagation through Cloudflare DNS over HTTPS. Changing the provider or zone requires new credentials. Use a dedicated validation zone with minimal write permissions, especially when other tools also manage DNS.

### DNS providers

Use the zone name (for example `example.org`) for the final challenge owner, except for Cloudflare, which uses the zone ID. Supply the entire credential set together when rotating keys.

| Provider | Credentials and scope |
|---|---|
| Cloudflare | Zone ID and scoped DNS edit token |
| AWS Route 53 | Public hosted zone ID without prefix, access key ID, secret access key and optional session token. Uses the commercial AWS endpoint and simple TXT records. Temporary credentials must be refreshed before expiry. |
| AliDNS | AccessKey ID and AccessKey secret for the public DNS API |
| Tencent Cloud DNSPod | Tencent Cloud SecretId and SecretKey for the default record line |
| Porkbun | API key and secret API key with API access enabled on the domain |
| Namecheap | API user, API key and allowlisted public IPv4 address. Use an existing basic zone with A, AAAA, CNAME, TXT, NS or ordinary MX records. Unsupported zones are rejected. |
| OVHcloud | Region (`eu`, `ca` or `us`), application key, application secret and consumer key with record and zone refresh access |
| Hetzner | Cloud API token with zone write access |
| DigitalOcean | API token with domain record access |
| GoDaddy | Production API key and secret with DNS API access |
| Google Cloud DNS | Managed zone name and service account JSON with a PKCS#8 RSA key in the zone project |
| Azure DNS | Public Azure subscription ID, resource group, tenant ID, application client ID and client secret |
| DuckDNS | Dedicated subdomain such as `home.duckdns.org` and its token. All labels share one TXT slot. |

Namecheap replaces all hosts in the zone. GoDaddy replaces the TXT set at one name. NZBrush reads twice before writing, but neither operation locks out concurrent changes. Avoid simultaneous edits. DuckDNS has no conditional write and recursive DNS answers can be stale. Reserve that subdomain exclusively for validation. Test with the staging CA before issuing a production certificate.

### Delegating DNS-01 via CNAME

The certificate hostname can use any authoritative DNS host. For example, to issue a certificate for `nzb.example.org`, add this permanent public DNS record at the original host:

```dns
_acme-challenge.nzb.example.org. IN CNAME nzb-proof.example.net.
```

Keep `nzb.example.org` as the HTTPS domain. Select DNS-01 and select the provider for `example.net` and enter its zone and credentials. Use a dedicated target you control and keep the CNAME visible in public DNS. Do not put TXT records alongside the CNAME. NZBrush follows up to eight aliases on each challenge, writes the temporary TXT at the final target and checks the proof through the original hostname. Without a CNAME, it writes the TXT directly. Remove the delegation when you stop using the target.

When enabled, HTTP serves only `/healthz`, challenge responses and optional redirects. Keep the HTTP and HTTPS ports distinct. For a nonprivileged process use a high port such as 8443. A first issuance failure leaves the management UI unavailable. For recovery set `mode = "off"` under `[https]` in the TOML and restart on a trusted network. Save the private `admin/https/secrets` directory separately when moving servers.

```toml
[https]
mode = "automatic"
domain = "nzb.example.com"
port = 8443
redirect_http = true
challenge = "http-01"
email = "admin@example.com"
staging = true
accept_terms = false # Set true only after accepting the subscriber agreement
```

Renewal starts after two thirds of the certificate lifetime. Failures trigger a warning and exponential retries up to six hours apart. Successful rotation applies to new connections without restarting downloads.

## SABconnect++

In the extension settings, set **SABnzbd URL** to `http://127.0.0.1:8080/sabconnect` and enter the full NZBrush API key. Substitute your host and port. With a reverse proxy prefix such as `/nzb`, use `https://your-host/nzb/sabconnect`.

Timed pause uses the full API key and requires `config_lock = false`. Through a trusted reverse proxy, external clients can set the timer at exposure levels 2–5. A zero or non-integer duration clears the user pause. Quota holds and provider retry limits remain in effect.

The popup’s **Recent downloads** shows recent and archived jobs together. The ordinary `/api` endpoint retains its archive-only filter for other clients.

For notifications on the machine hosting NZBrush, the Web UI also offers **Config → Notifications → OS Desktop Notification**.

## Reference

### Scoped API clients

Keep administrator credentials configured. Generate a separate high-entropy token per client
(e.g. `openssl rand -hex 32`). Store only the lowercase SHA-256 digest of its exact text
without a trailing newline as a key under `[scoped_api_keys]` in the TOML config.
Set its value to `"read"` for limited queue and history listings, `"submit"` for addfile/addurl,
or `"operator"` for both plus queue pause, resume, category, priority and move actions.
Send the original token in X-Api-Key over HTTPS. Remove the entry and restart to revoke.
Client grants are excluded from redacted backups.

Under **Config → General → Client API keys**, create a key and copy it immediately.
The 16-character ID identifies the grant for editing or revocation. Admin clients
can POST form fields to `/api?mode=create_client` with `permissions` containing a
JSON object such as `{"queue":true,"addfile":true}`. The response contains
`client_key` once. Use `get_config` → `misc.clients` to list grants, POST
`update_client` with `id` and the complete permissions object to replace a grant,
or POST `revoke_client` with `id`. Other boolean permissions are `history`,
`addurl`, `pause` (including global resume), `priority`, `category` and `reorder`.
Scoped JSON-RPC uses the same permissions for filtered listings, status/version
(queue permission), submission and corresponding group edits. Logs, configuration,
deletion, post-processing and daemon administration require the full key.

### Migration, routing and automation

In the setup wizard, preview a local `nzbget.conf` or `sabnzbd.ini` before selecting
settings to import. Review warnings and check the target directories separately.
Imported NZBGet feeds and schedules in the wizard start disabled. Install trusted
scripts separately. For a standalone conversion, write to a new private file
with `nzbrush migrate --conf ./nzbget.conf --output ./converted.toml`.
Review the result before using it as a live configuration.

- A news server inherits the global proxy by default. Turn off its proxy switch
  (`use_proxy = false`) for a direct NNTP connection. Indexer routing is separate.
- Category aliases accept case-insensitive patterns with `*` and `?`. An exact
  category name takes precedence.
- Open **Details** on a search result to request release details or MediaInfo.
  The **NFO** button opens plain text from `t=info` (up to 256 KiB).
  Each lookup makes its own quota-counted request on demand. The indexer may
  lack a release ID or a media report. These requests do not consume the download token.
- RSS rules can use `nzbget:series ( 1080p | 2160p ) -sample age:<7d`.
  Keep whitespace around the parentheses and the OR operator. A feed's optional
  script runs before filtering, including during preview. It edits the private
  XML file named by `NZBFP_FILENAME` and returns 0 or 93 on success. Disabling
  feed certificate verification leaves NZB downloads and cross-origin redirects protected.
- A scheduled program must be an installed executable in `script_dir`. Use a
  wrapper there for arguments. The scheduler passes `NZBRUSH_SCHEDULE_ID`,
  applies `script_timeout_secs` and skips overlapping runs of the same schedule.

### Embedding the WebUI

Local administrators can configure embedding under **Config → General**.
Leave `x_frame_options = true` and list any trusted HTTPS dashboard origins
in `frame_ancestors`. With an empty list only same-origin framing is allowed.
Setting `x_frame_options = false` disables both framing restrictions and allows
any site to embed the UI, even if a list was saved. Reload the page after
changing the policy. A legacy import warns before any manual relaxation.

### Provider proxy selection

In **Proxy → Named NNTP proxies**, save a name and a `socks5://`, `socks5h://`
or `http://` CONNECT endpoint. Select that name in the server editor, inherit
global routing, or choose direct access. A named route ignores global bypass
rules and fails if its endpoint is missing. Reusing a name replaces the endpoint
for all bound servers. Unbind servers before deleting a proxy.

POST `mode=set_proxy` with `proxy_name` and `proxy_url` or `delete_named=1`.
Use `proxy_name=global`, `direct` or a saved name in `set_server` and
`test_server`. Configuration responses list names only. Store the configuration
file securely because proxy URLs may contain credentials.

### Queue concurrency

In **Special → Network and connections**, set `max_concurrent_downloads` to
1–4 (default 1). Each job runs its own download pipeline and shares the provider
pool. Higher limits can increase memory and disk use. Lowering the limit lets
current jobs finish before admitting more. SCORE alternatives remain exclusive.

In **Special → Extraction and post-processing**, `postproc_strategy` selects
`serial` (one job), `balanced` (default, one standard worker plus a fast lane
for lightweight jobs), or `parallel` (two standard workers plus the fast lane).
The legacy `sequential_postproc=true` setting forces serial operation. The
per-path extraction limit still applies.

### Progress and file controls

Open **Queue → Files** for verified, missing and failed part counts. Pause or
resume selected files, change their order, or skip unneeded files. A live edit
briefly drains that job to a checkpoint. **Download again** discards the selected
file's local progress and keeps the other files. A separately paused job stays
paused. If only held data files remain, resuming one also restarts the job.
PAR2 recovery volumes are managed separately.

In **Config → Switches**, the two progress-based automatic sort modes reorder
waiting jobs every 30 seconds within each priority. This can override manual
moves. Active transfers keep their positions.

Queue and History show the current processing step. The percentage and ETA
refer to that step and can reset for a new pass or nested archive. Scripts show
elapsed time. A stalled step has no ETA until measurable progress resumes.

### Measure NNTP throughput

Open **Status → NNTP speed test** or the menu of a completed History item
with a saved NZB. Choose all enabled servers or a single server and connection
limit. Tests fetch real BODY articles and **consume quota**. They do not publish
files or enqueue a download. Choose a recent, large release for a full sample.
A small release or missing articles can yield a partial result. The rate is
decoded payload divided by elapsed time, including connection setup.

The test requires configuration write access and an idle download and
post-processing queue. Closing the dialog requests cancellation. A run also
stops when work starts or after 90 seconds. For API use, POST
`mode=nntp_benchmark&name=start&value=<job-id>&size_mib=100`. Valid sizes are
100, 1024 and 10240 MiB. Set `server` to the provider ID to specify a
`connections` limit. Use the returned `benchmark.id` as `value` with
`name=status` or `name=cancel` on the same mode.

### Alternative releases and queue operations

To keep different releases of the same episode in reserve, submit each NZB separately
with the same optional `dupekey` and a signed integer `dupescore` (default 0).
Use a stable identifier such as `series-42-s01e08`. Never put credentials in a group name.
This uses candidate ranking instead of name-based duplicate checks. Duplicate content
is ignored. In SCORE mode a strictly higher score upgrades a successful download
automatically and retains the earlier output. A GOOD mark blocks upgrades. The highest
score wins among unstarted alternatives. A started transfer takes precedence.
Other releases stay on standby until the winner fails or an administrator chooses
**Reject version** in History (`POST /api?mode=mark_bad&value=<job-id>`).
Existing output files are retained. If no alternatives remain, the group can now accept a new release. Remove unwanted alternatives from the queue.
RSS can derive the key from media titles. Check naming consistency before enabling it.
Within one feed poll the strongest match is submitted first. Separate feeds run independently.

Use `dupemode=SCORE` for ranked alternatives. `ALL` allows different releases
regardless of score and still respects a good mark and exact-copy checks.
`FORCE` bypasses duplicate detection even for the same NZB. For compatibility
with Arr clients, an RPC append with ALL and an empty key keeps the local
duplicate policy. Use a nonempty group key to explicitly group releases.

Queue split and merge are for paused, unstarted jobs with independent media or documents.
Archives, PAR2, passwords, ranked alternatives and partially downloaded jobs are excluded.
Merge accepts up to 32 matching jobs with 16 MiB of NZB data in total.

### Desktop tray

Enable the tray icon under General and restart NZBrush in an interactive
desktop session with HTTP enabled. Use the macOS menu bar icon or right-click
the Windows or Linux tray icon to pause or resume downloads and post-processing
independently, or pause downloads for 15 minutes. Hover for live throughput,
active downloads and post-processing status. The helper uses private process
pipes and receives no API key. Linux requires YAD and xdg-open.

### NZBGet extension scripts

Install trusted executables in `script_dir`. Use a single file with a legacy
`### NZBGET POST-PROCESSING SCRIPT ###` header or a direct child directory with
a [manifest.json](https://nzbget.com/documentation/extension-scripts/) and a
regular executable named by `main`. Keep interpreters and dependencies installed
locally. Discovery reads metadata without executing scripts. Select the file or
directory name in the relevant hook settings. The Switches page generates
fields from declared options, including choices and numeric ranges.

`get_config` includes `misc.extensions`. POST `set_config` with section `misc`,
keyword `extension_options` and JSON value `["Example",{"Port":"25"}]`.
Omit keys to keep them or use null to restore defaults. Options are stored
in local configuration, omitted from configuration backups and passed to
that extension as both original and normalized `NZBPO_` names. Protect the
configuration file. Post-processing scripts can access the admin API key.

The pre-queue hook gets a temporary NZB copy and `NZBNP_` metadata. It accepts
`[NZB]` overrides for NZBNAME, CATEGORY, PRIORITY and PAUSED=1. Changes to the
copy are discarded. Post-processing provides `NZBPP_`, job parameters
(`NZBPR_`) and RPC credentials. Legacy PAR/unpack flags reflect requested
processing and overall outcome. Notifications map added, post-processing start
and completion events to `NZBNA_`. Scheduled programs receive `NZBSP_TASKID`
and RSS transformations receive `NZBFP_`. Declared post-process extensions
can return 93 for success or 95 to skip. Script commands, repeatable sections
and post-process relocation requests are outside this compatibility subset.

### NZBGet client compatibility

Use POST at `/jsonrpc` under the configured URL base with the full API key as
the Basic password or in `X-Api-Key` over HTTPS. Browser requests with an Origin,
Referer or Sec-Fetch-Site header are refused. The request body limit is 32 MiB.
The `version` method reports the compatible protocol dialect (21.1).
The read-only `config` method exposes output directories, categories, unpack
policy and day-based retention. Other supported methods are `status`, `pausedownload`, `resumedownload`,
`listgroups`, `history`, `append`, `listfiles`, `postqueue`, `log` and `editqueue`.
Management methods include `pausepost`, `resumepost`, `pausescan`, `resumescan`,
`scan` (optional wait flag), `fetchfeed` (1-based feed number, 0 for all),
`rate` (KiB/s), `scheduleresume` (seconds, 0 cancels the in-memory timer),
`loadlog` (retained job messages), `writelog`, `shutdown` and `reload` (restart request).
`loadconfig` reads the public subset from disk. `saveconfig` accepts only a single
`DownloadRate` string option in KiB/s and updates the persistent bandwidth ceiling.
Use `configtemplates` for the built-in compatibility template. `editserver` accepts
an array of ID and Active pairs. `testserver` uses explicit credentials only.
`servervolumes` reports aggregate (ID 0) and per-server totals, persistent custom
counters, 60 second slots, 60 minute slots, 24 hour slots and daily byte and
article counts. Read each ring from its current slot backwards. Daily entries
start at `FirstDay` and include idle dates. Slots use the server clock.
Use **Status → Provider traffic** or `mode=server_stats&series=1` for chronological
data. After upgrading, existing lifetime totals remain available. New time
series begin when tracking starts, with no reconstruction of earlier traffic.
`resetservervolume` accepts a server ID
(0 for the summary or -1 for all) and `CUSTOM`, leaving quota usage intact.
`viewfeed` lists retained feed entries. `previewfeed` evaluates the supplied
HTTP(S) feed and filters without adding jobs. It skips caching and rejects
script requests. Both methods omit download URLs to protect credentials.
Read-only diagnostics include `sysinfo` (OS and CPU architecture) and
`systemhealth` (storage, servers and feeds). `loadextensions(false)` lists the
startup script inventory and `loadextensions(true)` inventories local files
again without executing them. The result omits paths and script contents.
`logscript` returns up to 1,000 script exit summaries without output or arguments.
`logupdate` is empty because NZBrush has no integrated updater.
Use file IDs from `listfiles` for file commands and NZBIDs for group commands.
GroupDelete retains the private work for HistoryReturn. GroupFinalDelete skips
retention. HistoryDelete hides a record and HistoryFinalDelete removes it.
Published files remain untouched. Post moves apply to waiting jobs within
a priority tier. HistoryProcess requires a failed job with retained input.
Stage progress without a measured value is reported as zero.
Use a separate subdirectory per job for automated imports. Shared outputs
(including category paths ending in `*`) return empty history directories to
prevent a client from importing or cleaning up other jobs.
Use positional parameters. For append, pass a base64 NZB or an HTTP(S) URL.
The drone correlation tag and public post-processing parameters appear in
queue and history Parameters. Use SetParameter commands for nonsecret script
arguments. Scripts receive them with the `NZBPR_` prefix. AddTop and XML-RPC
are outside this subset. Test a client's required methods
before changing its download endpoint.

### Import, reconnects and notifications

- Automatic watch imports require two matching scans. Set `watch_stable_secs`
  to require additional quiet time (0–86400 seconds, default 0). A manual scan
  bypasses the wait.
- `article_retry_ms` sets the delay before reconnecting after a transient
  NNTP failure (0–5000 ms, default 50). Provider cooldowns still apply.
  `article_read_kib` limits individual reads to 1–1024 KiB. The default 0
  leaves the reader in control.
- For destinations managed on an Apprise API server, use
  `apprises://notify.example.org/config-id?tag=media`. Treat the configuration
  ID as a secret. The default v2 request sends it in the
  `X-Apprise-Config-ID` header. Append `&v=1` for older servers that require
  it in the path. Use TLS and the final endpoint since redirects are disabled.

### Local compatibility checks

Use Python 3.14+, a local Docker runtime and cached test images. The checks
use disposable data and run outside CI. Pass `--filters FILE` to the
differential tool to include your own NZBGet rules, one per line. The media
matrix checks type, title, year/date, season and episode numbers across 544
synthetic releases. It reports bilingual title and year-policy differences
separately. Use `--strict` to print and fail on every difference.

```sh
cargo build --locked -p nzbrush-testkit --examples
python3 tools/compatibility/differential.py --archives --seven /path/to/7zz
cargo build --locked -p nzbrush-cli
python3 tools/compatibility/arr_e2e.py --nzbrush target/debug/nzbrush
```
