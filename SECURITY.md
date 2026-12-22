# Security policy

## Supported versions

Security fixes go into the latest release. Before 1.0, older minor versions
are not patched, so please upgrade to the newest release first.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
open the repository's **Security** tab and choose **Report a vulnerability**.
Do not open a public issue, pull request or discussion for a suspected
vulnerability.

Include the NZBrush version (`nzbrush version`), how NZBrush is exposed (local
network, reverse proxy, internet), and the steps to reproduce. Remove API keys,
passwords, server names and other private details from logs before you attach
them.

You will get an acknowledgement when the report has been read. Fixes are
released as soon as they are ready, and the advisory credits you unless you
prefer otherwise.

## Scope

In scope: the `nzbrush` binary, its HTTP API and Web UI, the container image,
and the release workflow.

Out of scope: problems that need an attacker who already has the Admin API
key, write access to the data directory, or control of a script you installed;
and vulnerabilities in news servers, indexers or other services NZBrush
connects to.

## Hardening tips

- Keep the Admin API key private, and give other apps the NZB key or a client
  key with only the permissions they need.
- Do not expose NZBrush to the internet without HTTPS. Prefer a VPN or a
  reverse proxy with its own authentication.
- Under **Config → General → External Access** (`inet_exposure`), choose the
  lowest level that works. It limits what clients outside your local network
  can reach. The default allows the full Web UI.
