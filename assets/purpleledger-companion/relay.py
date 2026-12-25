"""Loopback-only bridge to the networkless Compose service and installed Qwen."""

import http.client
import json
import signal
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from pathlib import Path

from store_proxy import exchange

COMPOSE = ["docker", "--context", "desktop-linux", "compose"]
MODEL = "qwen3:4b-instruct"
BIND = "127.0.0.1"
PORT = 8812
LIMIT = 8192
ORIGIN = f"http://{BIND}:{PORT}"
ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
STORE = ROOT.parent / "purpleledger-store"
STORE_PORT = 8813
STORE_COMPOSE = [*COMPOSE, "--project-name", "purpleledger-store-chat",
                 "-f", str(STORE / "compose.yaml"), "-f", str(STORE / "compose.chat.yaml")]
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/assistant.css": ("assistant.css", "text/css; charset=utf-8"),
    "/assistant.js": ("assistant.js", "application/javascript; charset=utf-8"),
}


def ollama(port, path, data=None, timeout=3):
    connection = http.client.HTTPConnection(BIND, port, timeout=timeout)
    try:
        connection.request("POST" if data is not None else "GET", path,
                           json.dumps(data) if data is not None else None,
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError("Local Ollama request failed")
        raw = response.read(32769)
        if len(raw) > 32768:
            raise RuntimeError("Local Ollama reply too large")
        return json.loads(raw)
    finally:
        connection.close()


def find_model():
    for port in (11434, 21434):
        try:
            tags = ollama(port, "/api/tags")
            if any(entry["name"] == MODEL and not entry.get("remote_model")
                   and not entry.get("remote_host") for entry in tags["models"]):
                return port
        except (OSError, ValueError, RuntimeError, http.client.HTTPException):
            continue
    raise RuntimeError("Start Ollama with the installed qwen3:4b-instruct model and retry.")


def classify(port, question):
    response = ollama(port, "/api/chat", {
        "model": MODEL,
        "stream": False,
        "think": False,
        "options": {"temperature": 0, "num_predict": 48, "num_ctx": 2048},
        "format": {"type": "object", "properties": {
            "topic": {"type": "string", "enum": ["delivery", "returns", "payment", "other"]},
        }, "required": ["topic"], "additionalProperties": False},
        "messages": [
            {"role": "system", "content": "Classify a store support question in Arabic or English. Output a JSON object containing only topic: delivery, returns, payment, or other. Use other for unrelated questions."},
            {"role": "user", "content": question},
        ],
    }, timeout=30)
    message = response.get("message")
    if response.get("model") == MODEL and isinstance(message, dict) and not message.get("tool_calls"):
        return message.get("content")
    return None


class Relay(ThreadingHTTPServer):
    def __init__(self, worker, model_port, storefront=False):
        self.worker = worker
        self.model_port = model_port
        self.storefront = storefront
        self.worker_lock = Lock()
        super().__init__((BIND, STORE_PORT if storefront else PORT), Handler)

    def call_worker(self, request):
        with self.worker_lock:
            return self.exchange_worker(request)

    def exchange_worker(self, request):
        stdin, stdout = self.worker.stdin, self.worker.stdout
        stdin.write(json.dumps(request) + "\n")
        stdin.flush()
        frame = json.loads(stdout.readline(LIMIT))
        if "model_question" in frame:
            try:
                output = classify(self.model_port, frame["model_question"])
            except (OSError, ValueError, RuntimeError, http.client.HTTPException):
                output = None
            stdin.write(json.dumps({"output": output if isinstance(output, str) and len(output) <= 512 else None}) + "\n")
            stdin.flush()
            frame = json.loads(stdout.readline(LIMIT))
        return frame["status"], frame["body"]


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(40)
        super().setup()

    def log_message(self, *_args):
        pass

    def send_content(self, status, content_type, raw):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_json(self, status, body):
        self.send_content(status, "application/json; charset=utf-8", json.dumps(body).encode())

    def serve_store(self, body):
        if not self.path.startswith("/") or self.path.startswith("//"):
            self.send_json(400, {"error": "Invalid Store path"})
            return
        try:
            status, headers, raw = exchange(STORE_COMPOSE, self.command, self.path, self.headers, body)
        except (OSError, ValueError, http.client.HTTPException):
            self.send_json(502, {"error": "Store is unavailable"})
            return
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def serve(self):
        host = f"{BIND}:{self.server.server_port}"
        if self.headers.get("Host") != host or self.headers.get("Origin") not in (None, f"http://{host}"):
            self.send_json(403, {"error": "Open the assistant at its local address"})
            return
        front = self.server.storefront
        asset = self.command == "GET" and self.path in ASSETS and (not front or self.path == "/assistant.js")
        if asset:
            filename, content_type = ASSETS[self.path]
            self.send_content(200, content_type, (WEB / filename).read_bytes())
            return

        help_request = (self.command, self.path) == ("POST", "/v1/help")
        if not front and not help_request and (self.command, self.path) != ("GET", "/health"):
            self.send_json(404, {"error": "Endpoint not found"})
            return
        try:
            lengths = self.headers.get_all("Content-Length", [])
            length = int(lengths[0]) if lengths else 0
            limit = 65536 if front and not help_request else LIMIT
            if len(lengths) > 1 or not 0 <= length <= limit or self.headers.get("Transfer-Encoding"):
                raise ValueError("Invalid length")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete body")
            if front and not help_request:
                self.serve_store(raw)
                return
            if length and self.headers.get_content_type() != "application/json":
                raise ValueError("Invalid body type")
            body = json.loads(raw) if length else {}
            if not isinstance(body, dict):
                raise ValueError("Expected a JSON object")
        except (ValueError, RecursionError):
            self.send_json(400, {"error": "Invalid request"})
            return
        try:
            status, result = self.server.call_worker({
                "method": self.command, "path": self.path, "body": body,
            })
        except (OSError, ValueError):
            self.send_json(503, {"error": "Store assistant is unavailable"})
            return
        self.send_json(status, result)

    do_GET = serve
    do_POST = serve


def main():
    storefront = sys.argv[1:] == ["--store"]
    model_port = find_model()
    compose = STORE_COMPOSE if storefront else COMPOSE
    name = "purpleledger-store-chat-assistant" if storefront else "purpleledger-store-assistant-local"
    with subprocess.Popen([*compose, "run", "--rm", "--no-deps", "-T", "--name", name, "assistant"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as worker:
        try:
            with Relay(worker, model_port, storefront) as relay:
                print(f"PurpleLedger Store assistant: http://{BIND}:{relay.server_port}", flush=True)
                relay.serve_forever()
        finally:
            worker.stdin.close()


if __name__ == "__main__":
    def stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    try:
        main()
    except KeyboardInterrupt:
        pass
