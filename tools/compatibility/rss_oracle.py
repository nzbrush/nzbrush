"""Run inside a network-isolated NZBGet distribution with a loopback-only feed."""
import http.server
import json
import subprocess
import sys
import threading
import time
import urllib.request

cases = json.load(sys.stdin)


class Feed(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = cases[int(self.path[1:])]["xml"].encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/rss+xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def rpc(name, params):
    data = json.dumps(dict(method=name, params=params, id=1)).encode()
    with urllib.request.urlopen("http://127.0.0.1:6789/jsonrpc", data, timeout=10) as res:
        return json.load(res)["result"]


server = http.server.HTTPServer(("127.0.0.1", 0), Feed)
threading.Thread(target=server.serve_forever, daemon=True).start()
args = ["/app/nzbget/nzbget", "-n"]
for opt in ["MainDir=/tmp/get", "ControlIP=127.0.0.1", "ControlPassword=",
            "ControlUsername=", "SecureControl=no", "UpdateCheck=none"]:
    args.extend(["-o", opt])
proc = subprocess.Popen([*args, "-s"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            print(rpc("version", []), file=sys.stderr)
            break
        except OSError:
            if proc.poll() is not None:
                raise
            time.sleep(0.1)
    result = []
    for i, case in enumerate(cases):
        link = f"http://127.0.0.1:{server.server_port}/{i}"
        rows = rpc("previewfeed", [0, "probe", link, case["filter"], False, False,
                                   "", 0, 0, "", True, 0, str(i), "Feed"])
        assert rows, "NZBGet received no RSS entries"
        assert all(r.get("Match") in ("ACCEPTED","REJECTED","IGNORED") for r in rows), rows[0].get("Match")
        result.append([[r["Title"], r["AddCategory"]] for r in rows if r["Match"] == "ACCEPTED"])
    print(json.dumps(result))
finally:
    proc.terminate()
    proc.wait(timeout=5)
