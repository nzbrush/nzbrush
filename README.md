# NZBrush

**NZBrush** is a clean-room, self-contained Rust NZB downloader licensed under the MIT License.

## Key Properties

- **Single self-contained binary**: Zero external runtime binaries required (`par2`, `unrar`, `7z`, `tar`, `unzip`, OpenSSL, SQLite, and libbz2 are all built statically into the Rust binary).
- **Pure-Rust PAR2 Engine**: Spec-compliant PAR 2.0 packet parser, streaming MD5/CRC32 download verification (0-byte disk re-read when metadata arrives first), cross-file renamed/obfuscated file matching, O(1) rolling CRC32 sliding-window scan for byte-shifted files, multi-set on-demand recovery volume fetch, nested archive inner PAR2 repair, and $GF(2^{16})$ Reed-Solomon in-place repair.
- **Pure-Rust Archive, RAR Recovery & Direct Unpack**: Self-contained ZIP, TAR/TAR.GZ/TAR.BZ2, 7z, and clean-room RAR4/RAR5 multi-volume extraction, standard RAR4 `RecVol3` / RAR5 `RecVol5` `.rev` recovery volume reconstruction, Direct Unpack streaming during download (with in-process pause/resume retention and automatic fallback on PAR2 repair/encryption), recursive nested extraction, atomic collision-safe extraction, configurable `keep_broken_archives` partial output retention (covers post-processing PAR2/archive corruption; does not cover missing articles when no PAR2 set exists), and path-traversal boundary protection.
- **Async NNTP Pipeline & Multi-Provider Pool**: Chunk-resilient RFC 3977 multiline & dot-unstuffing reader, configurable per-connection pipelining (`articles_per_request`), priority groups (`0..99`), retention optimization, `Required`/`Optional` failover, TLS with configurable certificate verification levels, SOCKS5 (anonymous/auth + remote DNS), and HTTP CONNECT proxy support with strict no-direct-fallback.
- **HTTP API, Web UI & Automation**: JSON/XML API, `apikey`/`nzbkey`/`config_lock`/`inet_exposure`, non-root `url_base` & `xff_trusted_hosts`, `scriptlog` API, `NZBRUSH_*` script environment variables, watch folder, multi-feed RSS with ordered rules, built-in Newznab indexer search, multi-channel SMTP/Webhook/Script notifications, schedules, and legacy INI migration.
- **MIT Licensed**: Clean-room implementation with permissive MIT/Apache-2.0/BSD/ISC/Zlib dependencies.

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

# CLI usage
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
- **DNS-01** uses Cloudflare. Enter the zone ID and a DNS edit token scoped to that zone over HTTPS or localhost. The token stays in the local SecretStore. NZBrush checks TXT propagation using Cloudflare DNS over HTTPS and deletes only the record it created.

### Delegating DNS-01 via CNAME

The certificate hostname can use any authoritative DNS host. For example, to issue a certificate for `nzb.example.org`, add this permanent public DNS record at the original host:

```dns
_acme-challenge.nzb.example.org. IN CNAME nzb-proof.example.net.
```

Keep `nzb.example.org` as the HTTPS domain. Select DNS-01 and supply the Cloudflare zone ID and DNS edit token for `example.net`. Use a dedicated target you control and keep the CNAME visible in public DNS. Do not put TXT records alongside the CNAME. NZBrush follows up to eight aliases on each challenge, writes the temporary TXT at the final target and checks the proof through the original hostname. Without a CNAME, it writes the TXT directly. Remove the delegation when you stop using the target.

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

## Documentation

- [Specification & Test Coverage Matrix](docs/SPEC_COVERAGE.md)
- [Benchmarks & Resource Measurements](docs/BENCHMARKS.md)
- [Dependency & License Inventory](docs/DEPENDENCIES.md)
