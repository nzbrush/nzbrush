"""Run real Arr download-client checks with cached images (OrbStack/Docker Desktop).
python3 tools/compatibility/arr_e2e.py --nzbrush target/debug/nzbrush
No existing Arr instance, config, provider, library or indexer is used.
"""
import argparse
import base64
import concurrent.futures
import copy
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager

HOST = "127.0.0.1"
IMAGES = {
    "sonarr": ("lscr.io/linuxserver/sonarr:latest", 8989, 3),
    "radarr": ("lscr.io/linuxserver/radarr:latest", 7878, 3),
    "lidarr": ("linuxserver/lidarr:latest", 8686, 1),
    "prowlarr": ("linuxserver/prowlarr:latest", 9696, 1),
    "readarr": ("linuxserver/readarr:0.4.18-develop", 8787, 1),
}


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True,
                          timeout=90, text=True).stdout.strip()


def request(port, path, key=None, method="GET", body=None):
    conn = http.client.HTTPConnection(HOST, port, timeout=30)
    try:
        headers = {"Content-Type": "application/json"}
        if key:
            headers["X-Api-Key"] = key
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = conn.getresponse()
        data = response.read()
        return response.status, json.loads(data) if data else None
    finally:
        conn.close()


@contextmanager
def server(binary):
    with tempfile.TemporaryDirectory(prefix="nzbrush-arr-") as tmp:
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            port = sock.getsockname()[1]
        key = secrets.token_hex(16)
        config = Path(tmp) / "test.toml"
        config.write_text(f'api_key="{key}"\nnzb_key="{secrets.token_hex(16)}"\n'
                          f'admin_dir="{tmp}/admin"\ndownload_dir="{tmp}/incomplete"\n'
                          f'complete_dir="{tmp}/complete"\n'
                          + ''.join(f'[[categories]]\nname="{name}"\ndir="{name}"\n'
                                    for name in ["*", *IMAGES]))
        with subprocess.Popen([binary, "-c", config, "serve", "--host", HOST, "--port", str(port)],
                              cwd=tmp, env={"HOME": tmp, "PATH": os.defpath},
                              stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT) as child:
            try:
                for _ in range(100):
                    if child.poll() is not None:
                        raise RuntimeError("Temporary NZBrush exited")
                    try:
                        with socket.create_connection((HOST, port), timeout=1):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("NZBrush did not start")
                yield port, key
            finally:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()


@contextmanager
def app(name):
    image, internal, version = IMAGES[name]
    ident = "nzbrush-e2e-" + name + "-" + secrets.token_hex(6)
    cid = docker("run", "-d", "--pull=never", "--rm", "--name", ident,
                 "--tmpfs", "/config", "-p", f"{HOST}::{internal}", image)
    try:
        port = int(docker("port", cid, f"{internal}/tcp").rsplit(":", 1)[1])
        for _ in range(90):
            try:
                cfg = ET.fromstring(docker("exec", cid, "cat", "/config/config.xml"))
                auth = cfg.findtext("ApiKey")
                def api(path, *args):
                    return request(port, f"/api/v{version}/{path}", auth, *args)
                status, info = api("system/status")
                if status == 200 and info["appName"].lower() == name:
                    break
            except (OSError, subprocess.CalledProcessError, ET.ParseError, ValueError, http.client.HTTPException):
                pass
            time.sleep(1)
        else:
            raise RuntimeError(f"{name} not ready")
        yield api, info["version"]
    finally:
        docker("rm", "-f", cid)


def fixture(name, impl, port, key):
    title = f"Nzbrush.{name}.{impl}.S01E01.1080p"
    data = (f'<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb"><file poster="Test" date="1700000000" '
            f'subject="&quot;{name}.{impl}.mkv&quot; yEnc (1/1)"><groups><group>alt.test</group></groups>'
            f'<segments><segment bytes="65536" number="1">{name}.{impl}@invalid.test</segment></segments>'
            '</file></nzb>').encode()
    status, result = request(port, "/jsonrpc", key, "POST", {
        "id": 1, "method": "append",
        "params": [title+".nzb", base64.b64encode(data).decode(), name, 0, False, True,
                   "", 0, "SCORE", False, []]})
    if status != 200 or not result.get("result", 0) > 0:
        raise RuntimeError(f"{name} fixture failed: HTTP {status}")
    return title, result["result"]


def expect(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def queue(api, name, impl, port, key):
    title, job = fixture(name, impl, port, key)
    code, result = api("command", "POST", {"name": "RefreshMonitoredDownloads"})
    expect(code in (200, 201), f"refresh HTTP {code}")
    for _ in range(60):
        _, cmd = api(f'command/{result["id"]}')
        if cmd["status"] in ("completed", "failed", "aborted"):
            break
        time.sleep(0.25)
    expect(cmd["status"] == "completed", f'refresh {cmd["status"]}')
    code, result = api("queue?includeUnknownSeriesItems=true&includeUnknownMovieItems=true"
                       "&includeUnknownArtistItems=true&includeUnknownAuthorItems=true")
    expect(code == 200, f"queue HTTP {code}")
    hits = [r for r in result["records"] if r["title"] == title]
    expect(len(hits) == 1, f"queue contained {len(hits)} matching jobs")
    row = hits[0]
    expect(row["status"] == "paused" and row["size"] == 65536, "unexpected status/size")
    code, _ = api(f'queue/{row["id"]}?removeFromClient=true&blocklist=false', "DELETE")
    expect(code in (200, 204), f"remove job HTTP {code}")
    for _ in range(20):
        code, groups = request(port, "/jsonrpc", key, "POST",
                               {"id": 1, "method": "listgroups", "params": [0]})
        if code == 200 and not any(g["NZBID"] == job for g in groups["result"]):
            return
        time.sleep(0.25)
    raise RuntimeError("job still present in NZBrush after removal")


def check(api, schema, name, impl, port, key):
    schema.update(name=f"NZBrush-{impl}", enable=True, priority=1)
    values = dict(host="host.docker.internal", port=port, useSsl=False,
                  username="test", password=key, apiKey=key, category=name,
                  tvCategory=name, movieCategory=name, musicCategory=name, bookCategory=name)
    for field in schema["fields"]:
        if field["name"] in values:
            field["value"] = values[field["name"]]
    invalid = copy.deepcopy(schema)
    for field in invalid["fields"]:
        if field["name"] in ("apiKey", "password"):
            field["value"] = secrets.token_hex(16)
    code, _ = api("downloadclient/test", "POST", invalid)
    expect(code == 400, f"invalid credential HTTP {code}")
    code, _ = api("downloadclient/test", "POST", schema)
    expect(code in (200, 204), f"connection test HTTP {code}")
    code, saved = api("downloadclient", "POST", schema)
    expect(code in (200, 201), f"create HTTP {code}")
    item = f'downloadclient/{saved["id"]}'
    try:
        code, client = api(item)
        expect(code == 200 and client["name"] == schema["name"], f"read HTTP {code}")
        if name != "prowlarr":
            queue(api, name, impl, port, key)
    finally:
        code, _ = api(item, "DELETE")
        expect(code in (200, 204), f"delete HTTP {code}")


def run(name, port, key):
    failures = []
    with app(name) as (api, version):
        status, schemas = api("downloadclient/schema")
        expect(status == 200, f"{name} schema HTTP {status}")
        for impl in ("Sabnzbd", "Nzbget"):
            schema = next(s for s in schemas if s["implementation"].lower() == impl.lower())
            label = f"{name} {version} {impl}"
            try:
                check(api, schema, name, impl, port, key)
            except RuntimeError as error:
                failures.append(label)
                print(f"FAIL {label}: {error}", flush=True)
            else:
                extra = "" if name == "prowlarr" else ", refresh, paused queue, remove job"
                print(f"PASS {label}: auth, test, create, read, delete{extra}", flush=True)
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nzbrush", type=Path, required=True)
    parser.add_argument("--apps", nargs="+", choices=IMAGES, default=list(IMAGES))
    args = parser.parse_args()
    with server(args.nzbrush.resolve()) as (port, key), concurrent.futures.ThreadPoolExecutor(5) as pool:
        tasks = [pool.submit(run, name, port, key) for name in args.apps]
        failures = [failure for task in tasks for failure in task.result()]
    if failures:
        raise SystemExit(f"Failed: {failures}")


if __name__ == "__main__":
    main()
