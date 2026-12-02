#!/usr/bin/env python3
"""Public demo: paste two addresses, get the path and the blocking rule.

Standard library only, so the container has no dependencies and the free-tier
host has nothing to install. The remote MCP endpoint and a proper frontend come
later; this is the surface strangers actually touch.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import sys
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vpcpath.engine import explain  # noqa: E402
from vpcpath.fixtures import load  # noqa: E402

TOPOLOGY_PATH = os.environ.get("VPC_PATH_TOPOLOGY", str(ROOT / "evals" / "scenarios" / "demo-network.json"))
STORE = Path(os.environ.get("VPC_PATH_STORE", "/tmp/vpc-path-results.jsonl"))
RATE_LIMIT = int(os.environ.get("VPC_PATH_RATE_LIMIT", "20"))
TOPOLOGY = load(TOPOLOGY_PATH)
RESULTS: dict[str, dict] = {}
HITS: dict[str, list[float]] = defaultdict(list)

if STORE.exists():
    for line in STORE.read_text().splitlines():
        try:
            row = json.loads(line)
            RESULTS[row["id"]] = row
        except json.JSONDecodeError:
            continue

CSS = """
body{font:16px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.5rem;margin-bottom:.25rem}
p.sub{color:#555;margin-top:0}
form{display:flex;gap:.5rem;flex-wrap:wrap;margin:1.5rem 0}
input{font:inherit;padding:.5rem;border:1px solid #bbb;border-radius:6px;width:11rem}
button{font:inherit;padding:.5rem 1rem;border:0;border-radius:6px;background:#1a1a1a;color:#fff;cursor:pointer}
table{border-collapse:collapse;width:100%;margin-top:1rem;font-size:.92rem}
td,th{border-bottom:1px solid #e5e5e5;padding:.45rem .4rem;text-align:left;vertical-align:top}
.allow{color:#0a7d32;font-weight:600}.deny{color:#b3261e;font-weight:600}.info{color:#555}
.verdict{font-size:1.15rem;margin:1rem 0 .5rem}
.banner{background:#fff8e1;border:1px solid #f0d58c;padding:.7rem .9rem;border-radius:6px;font-size:.88rem;color:#5a4a12}
footer{margin-top:2.5rem;color:#666;font-size:.85rem;border-top:1px solid #e5e5e5;padding-top:1rem}
code{background:#f4f4f4;padding:.1rem .3rem;border-radius:4px}
"""


def page(title: str, body: str) -> bytes:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>{CSS}</style></head><body>
{body}
<footer>vpc-path, built by Ben Piper. Read-only configuration analysis on a synthetic
demo account: it cannot see drops inside an instance or anything in flight.
<a href="/">try another path</a>.</footer></body></html>""".encode()


def form_body() -> str:
    return """<h1>Why can't this address reach that one?</h1>
<p class="sub">Paste a source and destination inside the demo network. You get the hop
chain and the first element that drops the packet.</p>
<div class="banner">Demo account only, four synthetic VPCs with planted faults.
Try <code>10.0.4.12</code> to <code>10.5.1.20</code> on 443 (allowed), on 5432 (blocked by a
security group), or to <code>10.7.1.10</code> (routed to the internet gateway).</div>
<form method="post" action="/explain">
<input name="source" value="10.0.4.12" aria-label="source">
<input name="destination" value="10.5.1.20" aria-label="destination">
<input name="port" value="443" aria-label="port" style="width:5rem">
<button type="submit">Explain</button></form>"""


def result_body(result: dict, src: str, dst: str, port: int) -> str:
    verdict = result["verdict"]
    blocked = result["blocked_by"]
    head = (f'<p class="verdict {"allow" if verdict == "allow" else "deny"}">'
            f'{html.escape(src)} &rarr; {html.escape(dst)}:{port} is {verdict.upper()}</p>')
    if blocked:
        head += (f'<p>Blocked at the <strong>{html.escape(blocked["layer"])}</strong> layer, '
                 f'<code>{html.escape(blocked["id"])}</code>: {html.escape(blocked["detail"])}</p>')
    rows = "".join(
        f'<tr><td class="{h["result"]}">{html.escape(h["result"])}</td>'
        f'<td>{html.escape(h["layer"])}</td><td><code>{html.escape(h["subject"])}</code></td>'
        f'<td>{html.escape(h["detail"])}</td></tr>' for h in result["hops"])
    return (head + '<table><tr><th>result</th><th>layer</th><th>element</th><th>detail</th></tr>'
            + rows + "</table>")


def blocked_by_client(ip: str) -> bool:
    now = time.time()
    window = [t for t in HITS[ip] if now - t < 3600]
    HITS[ip] = window
    if len(window) >= RATE_LIMIT:
        return True
    HITS[ip].append(now)
    return False


class Handler(BaseHTTPRequestHandler):
    server_version = "vpc-path/0.1.0"

    def _send(self, code: int, payload: bytes, ctype: str = "text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/":
            return self._send(200, page("vpc-path", form_body()))
        if path == "/healthz":
            return self._send(200, b"ok", "text/plain; charset=utf-8")
        if path.startswith("/r/"):
            row = RESULTS.get(path[3:])
            if not row:
                return self._send(404, page("not found", "<h1>No such result</h1>"))
            body = (result_body(row["result"], row["source"], row["destination"], row["port"])
                    + f'<p class="sub">Permanent link for this verdict. '
                      f'<a href="/">Try another</a>.</p>')
            return self._send(200, page("vpc-path result", body))
        if path == "/mcp":
            return self._send(501, page("remote MCP not live",
                                        "<h1>Remote MCP endpoint is not enabled yet</h1>"
                                        "<p>Run the stdio server from the repository, or use the "
                                        "web form above. The hosted endpoint is a later slice.</p>"))
        return self._send(404, page("not found", "<h1>Not found</h1>"))

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        client = self.client_address[0]

        if path == "/api/explain":
            try:
                payload = json.loads(raw or "{}")
            except json.JSONDecodeError:
                return self._send(400, b'{"error":"invalid json"}', "application/json")
            source = payload.get("source", "")
            destination = payload.get("destination", "")
            port = int(payload.get("port", 443))
        elif path == "/explain":
            if blocked_by_client(client):
                return self._send(429, page("rate limited",
                                            "<h1>Slow down</h1><p>Twenty requests an hour per "
                                            "address.</p>"))
            form = parse_qs(raw)
            source = (form.get("source") or [""])[0].strip()
            destination = (form.get("destination") or [""])[0].strip()
            try:
                port = int((form.get("port") or ["443"])[0])
            except ValueError:
                port = 443
        else:
            return self._send(404, page("not found", "<h1>Not found</h1>"))

        try:
            result = explain(TOPOLOGY, source, destination, port)
        except ValueError as exc:
            return self._send(400, page("bad input", f"<h1>Bad input</h1><p>{html.escape(str(exc))}</p>"))

        key = hashlib.sha1(f"{source}|{destination}|{port}".encode()).hexdigest()[:8]
        row = {"id": key, "source": source, "destination": destination,
               "port": port, "result": result, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if key not in RESULTS:
            RESULTS[key] = row
            with STORE.open("a") as handle:
                handle.write(json.dumps(row) + "\n")

        if path == "/api/explain":
            return self._send(200, json.dumps({"permalink": f"/r/{key}", **row}).encode(),
                              "application/json")
        body = (result_body(result, source, destination, port)
                + f'<p class="sub">Shareable link: <code>/r/{key}</code> '
                  f'(<a href="/r/{key}">open</a>)</p>')
        return self._send(200, page("vpc-path result", body))

    def log_message(self, fmt, *args):  # keep container logs quiet but useful
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


def main() -> int:
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"vpc-path demo on http://0.0.0.0:{port} using {TOPOLOGY_PATH}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
