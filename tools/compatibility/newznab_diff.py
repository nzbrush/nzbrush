"""Loopback-only Newznab client comparison. Use --sab-port only with a disposable
SABnzbd instance configured with the synthetic API key below. No real site needed.
Run: python3 tools/compatibility/newznab_diff.py --nzbrush target/debug/nzbrush [--sab-port 38291]
"""
import argparse
import gzip
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

HOST = "127.0.0.1"
FIXTURE_KEY = "fake-local-key"
SAB_KEY = "0123456789abcdef" * 2
CAPS = b'<caps><limits max="100" default="25"/><searching><search available="yes" supportedParams="q"/></searching></caps>'
CASES = {
    "base": CAPS,
    "explicit-api": CAPS,
    "root-api": CAPS,
    "subpath": CAPS,
    "caps": CAPS,
    "namespace": CAPS.replace(b"<caps>", b'<caps xmlns="urn:example">'),
    "bom": b"\xef\xbb\xbf" + CAPS,
    "gzip": gzip.compress(CAPS),
    "redirect": CAPS,
    "rss": b'<rss version="2.0"><channel><title>Fixture</title></channel></rss>',
    "challenge": b"<html>fake-local-key</html>",
    "login": b'<html><form><input type="password"></form></html>',
    "captcha": b'<html><div class="g-recaptcha"></div></html>',
    "blocked": b"<html>Access denied</html>",
    "html": b"<html><body>Login</body></html>",
    "empty": b"",
    "truncated": b"<caps><limits",
    "api-error": b'<error code="100" description="fake-local-key"/>',
    "401": b"",
    "403": b"",
    "429": b"",
}


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        case = self.server.case
        self.server.seen.append((url.path, query.get("t", ["-"])[0],
                                 query.get("apikey") == [FIXTURE_KEY]))
        code = int(case) if case.isdigit() else 200
        endpoint = {"root-api": "/", "subpath": "/site/api"}.get(case, "/api")
        if url.path not in (endpoint, "/caps"):
            code = 404
        elif case == "redirect" and url.path == "/api":
            code = 302
        if case in ("challenge", "blocked"):
            code = 403
        self.send_response_only(code)
        self.send_header("Server", "nginx/fake-local-key")
        self.send_header("Set-Cookie", "mock=fake-local-key")
        if case == "challenge":
            self.send_header("cf-mitigated", "challenge")
            self.send_header("cf-ray", "fake-local-key")
        if code == 302:
            self.send_header("Location", "/caps")
        if case == "gzip":
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Type", "text/html" if case == "html" else "application/xml")
        self.end_headers()
        if code in (200, 403):
            self.wfile.write(CASES[case])


def test(port, url, sab):
    client = http.client.HTTPConnection(HOST, port, timeout=25)
    fields = dict(api_key=FIXTURE_KEY)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if sab:
        action = "mode=config&name=test_indexer&apikey=" + SAB_KEY
        fields.update(host=url, enable=1)
    else:
        action = "mode=test_indexer"
        fields.update(name="fixture", url=url, use_proxy=0)
        headers["X-API-Key"] = ADMIN
    try:
        client.request("POST", "/api?output=json&" + action, urlencode(fields), headers)
        response = client.getresponse()
        raw = response.read()
        if response.status != 200:
            raise RuntimeError(f"Test endpoint HTTP {response.status}")
        if not sab and FIXTURE_KEY.encode() in raw:
            raise RuntimeError("Fixture secret echoed")
        result = json.loads(raw)
        if sab:
            return result["value"]["result"], "-", {}
        diag = result["diagnostics"]
        return result["status"], diag["stage"], diag["connection"]
    finally:
        client.close()


def compare(port, sab_port):
    expected = {
        "challenge": "http", "blocked": "http", "login": "html", "captcha": "html",
        "base": "http", "rss": "feed", "html": "html", "empty": "parse",
        "truncated": "parse", "api-error": "newznab", "401": "http", "403": "http", "429": "http",
    }
    failures = []
    for case in CASES:
        with ThreadingHTTPServer((HOST, 0), Fixture) as server:
            server.case = case
            threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
            try:
                base = f"http://{HOST}:{server.server_port}"
                for sab, target in [(False, port), (True, sab_port)]:
                    if not target:
                        continue
                    server.seen = []
                    if case == "subpath":
                        base += "/site"
                    root = case in ("base", "root-api") or (sab and case != "explicit-api")
                    ok, stage, info = test(target, base if root else base + "/api", sab)
                    paths = ",".join(f"{path}:{mode}" for path, mode, _ in server.seen)
                    print(case, "SAB" if sab else "NZBrush", paths, ok, stage, flush=True)
                    if not server.seen or server.seen[0][1:] != ("caps", True):
                        raise RuntimeError("Expected t=caps with synthetic key")
                    if not sab:
                        hints = {"challenge": "challenge", "blocked": "denied", "login": "login",
                                 "captcha": "captcha", "html": "html"}
                        if (info["page_hint"] != hints.get(case)
                                or info["server_hint"] != ("Cloudflare" if case == "challenge" else "nginx")
                                or info["redirects"] != int(case == "redirect")
                                or info["path_changed"] != (case == "redirect")
                                or info["path"] != ("custom" if case == "subpath" else server.seen[0][0])
                                or info["route"] != "direct" or not info["has_api_key"]
                                or not info["user_agent"].startswith("NZBrush/")):
                            failures.append(case + " diagnostics")
                        wanted = expected.get(case, "caps")
                        if (stage != wanted or ok != (wanted in ("caps", "feed"))
                                or len(server.seen) != (2 if case == "redirect" else 1)):
                            failures.append(case)
            finally:
                server.shutdown()
    if failures:
        raise SystemExit("Unexpected NZBrush results: " + ", ".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nzbrush", type=Path, required=True)
    parser.add_argument("--sab-port", type=int)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            port = sock.getsockname()[1]
        config = Path(tmp) / "test.toml"
        config.write_text(f'api_key="{ADMIN}"\nnzb_key="{secrets.token_hex(16)}"\n'
                          'admin_dir="admin"\ndownload_dir="incomplete"\ncomplete_dir="complete"\n'
                          'search_enabled=true\n')
        log = Path(tmp) / "console.log"
        with log.open("wb") as output, subprocess.Popen([args.nzbrush.resolve(), "-c", config, "serve", "--host", HOST,
                               "--port", str(port)], cwd=tmp, env={"HOME": tmp, "PATH": os.defpath},
                              stdout=output, stderr=subprocess.STDOUT) as child:
            try:
                for _ in range(100):
                    if child.poll() is not None:
                        raise RuntimeError("Temporary NZBrush exited")
                    try:
                        with socket.create_connection((HOST, port), timeout=1):
                            break
                    except OSError:
                        time.sleep(0.05)
                compare(port, args.sab_port)
            finally:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
        events = [line for line in log.read_text().splitlines() if "test_indexer " in line]
        if len(events) != len(CASES):
            raise RuntimeError(f"Expected one server log per test, got {len(events)}")
        if any(value in line for line in events
               for value in (ADMIN, FIXTURE_KEY, HOST, "fixture", "Set-Cookie", "<html>")):
            raise RuntimeError("Sensitive fixture data in test logs")
        for marker in ("test_indexer success", "test_indexer failed", "challenge", "Cloudflare",
                       "login", "captcha", "403", "elapsed_ms="):
            if not any(marker in line for line in events):
                raise RuntimeError(f"Missing diagnostic marker: {marker}")


if __name__ == "__main__":
    ADMIN = secrets.token_hex(16)
    main()
