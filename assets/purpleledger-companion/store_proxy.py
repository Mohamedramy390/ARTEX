"""Forward storefront HTTP over a fixed loopback socket inside its container."""

import http.client
import socket
import subprocess

CONNECTOR = """\
import os, socket, threading

with socket.create_connection(("127.0.0.1", 8000), timeout=10) as upstream:
    def upload():
        try:
            while chunk := os.read(0, 65536):
                upstream.sendall(chunk)
            upstream.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    threading.Thread(target=upload, daemon=True).start()
    while chunk := upstream.recv(65536):
        view = memoryview(chunk)
        while view:
            view = view[os.write(1, view):]
"""

REQUEST_HEADERS = {"host", "cookie", "content-type", "origin", "sec-fetch-site"}
RESPONSE_HEADERS = {
    "cache-control", "content-security-policy", "content-type", "location",
    "referrer-policy", "set-cookie", "x-content-type-options",
}
RESPONSE_LIMIT = 2 * 1024 * 1024


def exchange(compose, method, path, headers, body):
    # The selected service, destination socket and executable are fixed.
    command = [*compose, "exec", "-T", "store-control", "python", "-c", CONNECTOR]
    client, peer = socket.socketpair()
    with client, peer:
        process = subprocess.Popen(command, stdin=peer, stdout=peer, stderr=subprocess.DEVNULL)
        peer.close()
        upstream = http.client.HTTPConnection("127.0.0.1", 8000, timeout=12)
        client.settimeout(12)
        upstream.sock = client
        try:
            forwarded = {key: value for key, value in headers.items() if key.lower() in REQUEST_HEADERS}
            forwarded["Connection"] = "close"
            upstream.request(method, path, body=body if body else None, headers=forwarded)
            response = upstream.getresponse()
            payload = response.read(RESPONSE_LIMIT + 1)
            if len(payload) > RESPONSE_LIMIT:
                raise ValueError("Store response too large")
            response_headers = [(name, value) for name, value in response.getheaders()
                                if name.lower() in RESPONSE_HEADERS]
            return response.status, response_headers, payload
        finally:
            upstream.close()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
