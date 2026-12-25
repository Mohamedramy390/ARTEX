"""A fixed-destination HTTP gateway from ARTEX to the vulnerable store only."""

import http.client
import json
import re
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

# These are deployment constants, independent of requests, model choices,
# database scope changes, query parameters, and Host headers from clients.
TARGET_HOST = "store-vulnerable"
TARGET_PORT = 8000
PUBLIC_HOST = "purpleledger-target.test:8000"
MAX_BODY = 64 * 1024
MAX_RESPONSE = 512 * 1024
CONCURRENT = threading.BoundedSemaphore(4)
REQUEST_HEADERS = (
    "Accept", "Accept-Language", "Content-Type", "Cookie", "Origin",
    "Sec-Fetch-Site", "X-Exercise-Run-ID",
)
RESPONSE_HEADERS = (
    "Content-Type", "Cache-Control", "Content-Security-Policy", "Referrer-Policy",
    "X-Content-Type-Options", "Set-Cookie", "Location", "X-Exercise-Run-ID",
)
# Catalog, authentication, order workflow, preview, static stylesheet and API schema.
# This gateway is not a general HTTP proxy. No CONNECT/absolute URL, arbitrary
# upstream, URL redirection, external route or Docker daemon access exists.
ROUTES = {
    "GET": re.compile(r"(?:/|/catalog|/login|/preview|/orders(?:/[0-9]+)?|/checkout|/health|/static/store\.css|/api/(?:catalog|me|orders(?:/[0-9]+)?|openapi\.json))"),
    "POST": re.compile(r"(?:/login|/logout|/checkout|/preview/import|/orders/[0-9]+/transition|/api/(?:login|preview|orders|orders/[0-9]+/transition))"),
}


class Gateway(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(6)

    def log_message(self, _format, *_args):
        # The dedicated audit record below omits queries, bodies and credentials.
        pass

    def audit(self, status, route, started, upstream=False):
        exercise = self.headers.get("X-Exercise-Run-ID", "")[:80]
        if exercise and not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", exercise):
            exercise = ""
        print(json.dumps({
            "event": "target_gateway", "timestamp": datetime.now(timezone.utc).isoformat(),
            "exercise_run_id": exercise or None, "asset_id": "pl-store-vulnerable",
            "method": self.command, "path": route[:200], "status": status,
            "forwarded": upstream, "duration_ms": round((time.monotonic()-started)*1000, 2),
        }), flush=True)

    def refuse(self, status, reason, route, started):
        body = json.dumps({"error": reason}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True
        self.audit(status, route, started)

    def do_CONNECT(self):
        self.refuse(403, "Only the fixed lab HTTP target is accessible.", "", time.monotonic())

    def do_PUT(self):
        self.do_CONNECT()

    def do_DELETE(self):
        self.do_CONNECT()

    def do_PATCH(self):
        self.do_CONNECT()

    def do_OPTIONS(self):
        self.do_CONNECT()

    def do_HEAD(self):
        self.do_CONNECT()

    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward()

    def forward(self):
        started = time.monotonic()
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            return self.refuse(400, "Malformed target path.", "", started)
        route = parsed.path
        if (self.headers.get("Host") != PUBLIC_HOST or
            not self.path.startswith("/") or self.path.startswith("//") or
            parsed.scheme or parsed.netloc or parsed.fragment or
            len(self.path) > 8192 or not ROUTES.get(self.command, re.compile(r"(?!)")).fullmatch(route)):
            return self.refuse(403, "Path or destination is outside the fixed lab target.", route, started)
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1:
            return self.refuse(400, "Ambiguous request framing.", route, started)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.refuse(400, "Invalid body length.", route, started)
        if length < 0 or length > MAX_BODY or (self.command == "GET" and length):
            return self.refuse(413, "Body exceeds lab request limits.", route, started)
        if not CONCURRENT.acquire(blocking=False):
            return self.refuse(429, "Lab gateway is busy.", route, started)
        try:
            body = self.rfile.read(length) if length else None
            if length and len(body) != length:
                return self.refuse(400, "Incomplete request body.", route, started)
            headers = {"Host": PUBLIC_HOST}
            for name in REQUEST_HEADERS:
                value = self.headers.get(name)
                if value is not None:
                    headers[name] = value
            upstream = http.client.HTTPConnection(TARGET_HOST, TARGET_PORT, timeout=5)
            try:
                # http.client never follows redirects and the host/port are fixed constants.
                upstream.request(self.command, self.path, body=body, headers=headers)
                response = upstream.getresponse()
                result = response.read(MAX_RESPONSE + 1)
                response_headers = response.getheaders()
                status = response.status
            finally:
                upstream.close()
            if len(result) > MAX_RESPONSE:
                return self.refuse(502, "Lab response exceeded size limit.", route, started)
            for name, value in response_headers:
                if name.lower() == "location":
                    redirect = urlsplit(value)
                    if redirect.scheme or redirect.netloc or not value.startswith("/") or value.startswith("//"):
                        return self.refuse(403, "Redirect leaves the fixed lab origin.", route, started)
            self.send_response(status)
            for name, value in response_headers:
                if name.lower() in {header.lower() for header in RESPONSE_HEADERS}:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(result)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(result)
            self.close_connection = True
            self.audit(status, route, started, upstream=True)
        except (OSError, ValueError, http.client.HTTPException):
            self.refuse(502, "Approved target is unavailable.", route, started)
        finally:
            CONCURRENT.release()


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Gateway).serve_forever()
