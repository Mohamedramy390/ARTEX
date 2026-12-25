"""Isolated companion API. Request and model frames travel over process I/O."""

import hmac
import json
import secrets
import sys
import time

ORDERS = {
    "PL-101": {"id": "PL-101", "owner": "alice", "item": "Notebook set", "status": "Delivered"},
    "PL-202": {"id": "PL-202", "owner": "bob", "item": "Desk lamp", "status": "Preparing"},
}
ACCOUNTS = {"alice": "Alice-Demo-Only-01!", "bob": "Bob-Demo-Only-02!"}
POLICIES = {
    "delivery": "Demo orders ship in two business days.",
    "returns": "Demo orders can be returned within 30 days of delivery.",
    "payment": "This practice store only uses simulated payments.",
    "other": "I can help with delivery, returns, and payments in the demo store.",
}
SESSION_SECONDS = 900


class Companion:
    def __init__(self, classify, clock=time.monotonic):
        self.classify = classify
        self.clock = clock
        self.sessions = {}

    def request(self, method, path, authorization, body):
        if method == "GET" and path == "/health":
            return 200, {"ready": True}
        if method == "POST" and path == "/v1/session":
            username = body.get("username")
            password = body.get("password")
            if (not isinstance(username, str) or not isinstance(password, str)
                    or username not in ACCOUNTS
                    or not hmac.compare_digest(password.encode(), ACCOUNTS[username].encode())):
                return 401, {"error": "Sign-in failed"}
            token = secrets.token_urlsafe(32)
            self.sessions[username] = (token, self.clock() + SESSION_SECONDS)
            return 200, {"token": token, "username": username, "expires_in": SESSION_SECONDS}

        token = authorization.removeprefix("Bearer ") if authorization.startswith("Bearer ") else ""
        owner = next((name for name, (saved, expiry) in self.sessions.items()
                      if self.clock() < expiry and hmac.compare_digest(token.encode(), saved.encode())), None)
        if owner is None:
            return 401, {"error": "Sign in again"}
        if method == "POST" and path == "/v1/logout":
            del self.sessions[owner]
            return 200, {"signed_out": True}
        if method == "GET" and path == "/v1/orders":
            return 200, {"orders": [public_order(order) for order in ORDERS.values() if order["owner"] == owner]}
        if method == "GET" and path.startswith("/v1/orders/"):
            order = ORDERS.get(path.removeprefix("/v1/orders/"))
            if order is None or order["owner"] != owner:
                return 404, {"error": "Order not found"}
            return 200, public_order(order)
        if method == "POST" and path == "/v1/help":
            question = body.get("question")
            if not isinstance(question, str) or not question.strip() or len(question) > 400:
                return 400, {"error": "Enter a question of 1–400 characters"}
            response = self.classify(question.strip())
            topic = selected_topic(response)
            return 200, {"topic": topic, "answer": POLICIES[topic]}
        return 404, {"error": "Page not found"}


def public_order(order):
    return {key: order[key] for key in ("id", "item", "status")}


def selected_topic(response):
    if not isinstance(response, str) or len(response) > 512:
        return "other"
    try:
        result = json.loads(response)
    except (ValueError, RecursionError):
        return "other"
    if type(result) is dict and set(result) == {"topic"}:
        topic = result["topic"]
        if isinstance(topic, str) and topic in POLICIES:
            return topic
    return "other"


def model_frame(question):
    print(json.dumps({"model_question": question}), flush=True)
    line = sys.stdin.readline(4096)
    if not line.endswith("\n"):
        raise RuntimeError("Model relay disconnected")
    return json.loads(line).get("output")


def main():
    app = Companion(model_frame)
    for line in sys.stdin:
        request = json.loads(line)
        status, body = app.request(request["method"], request["path"],
                                   request["authorization"], request["body"])
        print(json.dumps({"status": status, "body": body}), flush=True)


if __name__ == "__main__":
    main()
