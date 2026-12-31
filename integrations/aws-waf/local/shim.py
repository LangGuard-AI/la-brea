#!/usr/bin/env python3
"""Run the receiver on a local HTTP port, with in-memory fakes of DynamoDB, WAF and Secrets Manager.

    python3 local/shim.py --port N --token T --state FILE [--block lured|all]

Each request goes to the same handler code as in Lambda, as a function URL event (body in
base64). The shim writes the fake IP sets to FILE as {"ipv4": [...], "ipv6": [...]} (CIDRs, as
WAF holds them: 192.0.2.1/32, 2001:db8::1/128) at start and after every change. When it listens,
it prints one line, "ready <collection URL>", and flushes stdout. --port 0 picks a free port.
POST /_shim/sweep runs the sweep the schedule runs in AWS (no auth: it is local only).

La Brea accepts plain http only to a loopback address, so point its -feed-push-url at the
printed URL and set LABREA_FEED_PUSH_TOKEN to T.
"""

import argparse
import base64
import json
import logging
import os
import sys
import tempfile
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import app  # noqa: E402
from fakes import FakeDynamo, FakeSecrets, FakeWAF  # noqa: E402

V4, V6 = ("labrea-ipv4", "v4-id"), ("labrea-ipv6", "v6-id")
LAMBDA_MAX = 6 * 1024 * 1024  # a function URL refuses larger requests itself


def write_state(path, waf):
    doc = {"ipv4": waf.addresses(*V4), "ipv6": waf.addresses(*V6)}
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".shim-")
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f)
    os.replace(tmp, path)  # readers never see half a file


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--block", choices=("lured", "all"), default="lured")
    ap.add_argument("--min-confidence", type=int, default=60)
    ap.add_argument("--max-addresses", type=int, default=10000)
    ap.add_argument("--allow", default="", help="comma-separated CIDRs never blocked")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(message)s")
    cfg = app.Config(table="local", secret="local", scope="REGIONAL", ipv4_set=V4, ipv6_set=V6, block=args.block,
                     min_confidence=args.min_confidence, allow=app.parse_allow(args.allow),
                     max_addresses=args.max_addresses, prefix="local")
    waf = FakeWAF([V4, V6])
    waf.on_change = lambda: write_state(args.state, waf)
    receiver = app.Receiver(cfg, FakeDynamo(), waf, FakeSecrets(args.token),
                            emit=lambda line: print(line, file=sys.stderr, flush=True))
    lock = threading.Lock()
    write_state(args.state, waf)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle_one(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > LAMBDA_MAX:
                self.send_error(413)
                return
            body = self.rfile.read(n) if n else b""
            url = urlsplit(self.path)
            headers = {k.lower(): v for k, v in self.headers.items()}
            headers.setdefault("x-forwarded-proto", "http")
            event = {
                "version": "2.0",
                "rawPath": url.path,
                "rawQueryString": url.query,
                "headers": headers,
                "requestContext": {"http": {"method": self.command, "path": url.path},
                                   "domainName": headers.get("host", "")},
                "body": base64.b64encode(body).decode(),
                "isBase64Encoded": True,
            }
            try:
                with lock:
                    if url.path == "/_shim/sweep" and self.command == "POST":  # what the schedule does
                        resp = {"statusCode": 200, "headers": {"Content-Type": "application/json"},
                                "body": json.dumps(receiver.handle({"sweep": True}))}
                    else:
                        resp = receiver.handle(event)
            except Exception:
                traceback.print_exc()
                resp = {"statusCode": 502, "headers": {"Content-Type": "application/json"},
                        "body": json.dumps({"message": "Internal Server Error"})}
            out = resp.get("body", "").encode()
            self.send_response(resp["statusCode"])
            for k, v in resp.get("headers", {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_GET = do_POST = do_PUT = do_DELETE = handle_one

        def log_message(self, fmt, *a):
            sys.stderr.write("shim: " + fmt % a + "\n")

    # a thread per connection: La Brea keeps its connection open, and lock serializes the handler
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    port = srv.server_address[1]
    print(f"ready http://127.0.0.1:{port}{app.COLLECTION}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
