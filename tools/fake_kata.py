#!/usr/bin/env python3
"""
Tiny stand-in for the KATA external-system scanner API (POST/GET/DELETE) with mTLS.
For dry runs of kata-probe only. Behaviour of the real KATA is NOT guaranteed to match.

  python3 fake_kata.py --port 8443 --cert certs/server.pem --key certs/server.key --ca certs/ca.pem \
                       --delay 5 --max-rps 5

Verdicts: content containing the EICAR marker -> "detect"; file name containing "error" -> "error";
otherwise "not detected". Until --delay seconds pass the state is "processing".
"""
import argparse, json, ssl, threading, time
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

EICAR = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
SCANS, POSTS, LOCK = {}, [], threading.Lock()
OPTS = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print("[fake-kata]", self.command, self.path, "->", args[1] if len(args) > 1 else "")

    # -- helpers
    def send(self, code, body=b"", ctype="text/plain", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while True:
                size = int(self.rfile.readline().strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return data
                data += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def route(self):
        u = urlparse(self.path)
        parts = [p for p in u.path.split("/") if p]
        # kata/scanner/v1/sensors/<id>/scans[/<x>]
        if len(parts) < 6 or parts[:4] != ["kata", "scanner", "v1", "sensors"] or parts[5] != "scans":
            return None
        return parts[4], parts[6] if len(parts) > 6 else None, parse_qs(u.query)

    def state_of(self, s):
        if time.time() - s["created"] < OPTS.delay:
            return "processing"
        if EICAR in s["content"]:
            return "detect"
        if "error" in s["name"].lower():
            return "error"
        return "not detected"

    # -- verbs
    def do_POST(self):
        r = self.route()
        body = self.read_body()
        if r is None:
            return self.send(404, "unknown route")
        now = time.time()
        with LOCK:
            POSTS[:] = [t for t in POSTS if now - t < 1]
            if OPTS.max_rps and len(POSTS) >= OPTS.max_rps:
                return self.send(429, "Too many requests", headers={"Retry-After": "1"})
            POSTS.append(now)

        msg = BytesParser(policy=HTTP).parsebytes(
            b"Content-Type: " + self.headers["Content-Type"].encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
        fields = {}
        for part in msg.iter_parts():
            fields[part.get_param("name", header="content-disposition")] = (part.get_filename(), part.get_payload(decode=True))
        if "content" not in fields or "scanId" not in fields:
            return self.send(400, "content and scanId are required")
        scan_id = fields["scanId"][1].decode()
        with LOCK:
            SCANS[scan_id] = {"created": now, "name": fields["content"][0] or "", "content": fields["content"][1]}
        self.send(200, "OK")

    def do_GET(self):
        r = self.route()
        if r is None:
            return self.send(404, "unknown route")
        _, tail, query = r
        if tail not in (None, "state"):
            return self.send(404, "no such scan")
        wanted = [unquote(x).strip() for x in ",".join(query.get("state", [])).split(",") if x.strip()]
        with LOCK:
            items = [{"scanId": sid, "state": [self.state_of(s)]} for sid, s in SCANS.items()]
        if wanted:
            items = [i for i in items if i["state"][0] in wanted]
        if not items:
            return self.send(204)
        self.send(200, json.dumps(items), "application/json")

    def do_DELETE(self):
        r = self.route()
        if r is None:
            return self.send(404, "unknown route")
        _, tail, _ = r
        with LOCK:
            if tail is None:
                SCANS.clear()
                return self.send(200, "OK")
            if tail not in SCANS:
                return self.send(404, "No scan results found for the specified ID.")
            del SCANS[tail]
        self.send(200, "OK")


def main():
    global OPTS
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--ca", required=True, help="CA that signed client certificates")
    p.add_argument("--delay", type=float, default=5.0, help="seconds in 'processing'")
    p.add_argument("--max-rps", type=int, default=0, help="POSTs per second before 429 (0 = unlimited)")
    OPTS = p.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(OPTS.cert, OPTS.key)
    ctx.load_verify_locations(OPTS.ca)
    ctx.verify_mode = ssl.CERT_REQUIRED  # mTLS

    srv = ThreadingHTTPServer(("127.0.0.1", OPTS.port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"fake KATA listening on https://127.0.0.1:{OPTS.port} (mTLS required)")
    srv.serve_forever()


if __name__ == "__main__":
    main()
