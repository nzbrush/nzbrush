# Changelog

All notable changes to NZBrush are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Until 1.0, a minor version may
change configuration or API behaviour; such changes are listed under
**Changed**.

## [Unreleased]

### Added

- Search links: opening `/search?q=…` runs that search once, and the address
  follows each search so it can be reloaded, bookmarked or shared. Links take
  the Newznab parameters `t`, `cat`, `season`, `ep` and the ID fields.
- Browsers can add NZBrush as a search engine through `/opensearch.xml`.

## [0.1.0]

First public release.

### Added

- A single self-contained binary with built-in PAR2 repair and ZIP, TAR, 7z
  and RAR4/RAR5 extraction, including Direct Unpack during download.
- Async NNTP with pipelining, multiple providers with priority and failover,
  TLS, and SOCKS5 or HTTP CONNECT proxies.
- A Web UI in 13 languages and an HTTP API compatible with SABnzbd and NZBGet
  clients such as Sonarr, Radarr and Prowlarr.
- Watch folders, RSS with rules, Newznab search, schedules, notifications and
  NZBGet extension scripts.
- Built-in HTTPS with manual certificates or Let's Encrypt.
- A setup wizard that imports `sabnzbd.ini` or `nzbget.conf`, shows the
  download folders and their free space, offers the release check and daily
  backups, and gives the address for Sonarr, Radarr or Prowlarr.
  `nzbrush migrate` moves a SABnzbd queue and history.
- Prometheus metrics at `/metrics`, including build version and commit and
  completed and failed job counts.
- Static Linux binaries for x86-64 and ARM64, and a multi-arch container image.

### Security

- Each new installation gets its own random Admin API key and NZB key, printed
  once at first start.
- A second NZBrush process cannot open a data directory that is already in use.

### Known limitations

- Release binaries are Linux only. Build from source for macOS or Windows.
- Queue and history import from SABnzbd uses the CLI and API JSON exports.
- NZBrush has no built-in updater. The optional release check only notifies.

[Unreleased]: https://github.com/nzbrush/nzbrush/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/nzbrush/nzbrush/releases/tag/v0.1.0
