"""Defensive checks with synthetic accounts and fixed model replies."""

import unittest

from service import Companion, POLICIES


class CompanionTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.app = Companion(lambda _: '{"topic":"returns"}', lambda: self.now)

    def signin(self, username, password):
        status, body = self.app.request("POST", "/v1/session", "", {"username": username, "password": password})
        self.assertEqual(status, 200)
        return "Bearer " + body["token"]

    def test_order_views_are_scoped_to_owner(self):
        alice = self.signin("alice", "Alice-Demo-Only-01!")
        bob = self.signin("bob", "Bob-Demo-Only-02!")
        self.assertEqual(self.app.request("GET", "/v1/orders", alice, {})[1]["orders"][0]["id"], "PL-101")
        self.assertEqual(self.app.request("GET", "/v1/orders/PL-101", alice, {})[0], 200)
        self.assertEqual(self.app.request("GET", "/v1/orders/PL-101", bob, {})[0], 404)
        self.assertEqual(self.app.request("GET", "/v1/orders", "", {})[0], 401)

    def test_replaced_expired_and_signed_out_sessions(self):
        old = self.signin("alice", "Alice-Demo-Only-01!")
        current = self.signin("alice", "Alice-Demo-Only-01!")
        self.assertEqual(self.app.request("GET", "/v1/orders", old, {})[0], 401)
        self.assertEqual(self.app.request("POST", "/v1/logout", current, {})[0], 200)
        self.assertEqual(self.app.request("GET", "/v1/orders", current, {})[0], 401)
        current = self.signin("alice", "Alice-Demo-Only-01!")
        self.now = 900
        self.assertEqual(self.app.request("GET", "/v1/orders", current, {})[0], 401)

    def test_model_only_selects_public_policy(self):
        alice = self.signin("alice", "Alice-Demo-Only-01!")
        request = {"question": "Can I return my order?"}
        self.assertEqual(self.app.request("POST", "/v1/help", alice, request),
                         (200, {"topic": "returns", "answer": POLICIES["returns"]}))
        for output in ("<script>", '{"topic":"private"}', '{"topic":"returns","extra":"text"}',
                       '{"topic":[]}', None):
            with self.subTest(output=output):
                self.app.classify = lambda _, output=output: output
                self.assertEqual(self.app.request("POST", "/v1/help", alice, request),
                                 (200, {"topic": "other", "answer": POLICIES["other"]}))

    def test_invalid_sign_in_and_oversize_question(self):
        self.assertEqual(self.app.request("POST", "/v1/session", "", {
            "username": "alice", "password": "wrong",
        })[0], 401)
        alice = self.signin("alice", "Alice-Demo-Only-01!")
        self.assertEqual(self.app.request("POST", "/v1/help", alice, {"question": "x" * 401})[0], 400)
