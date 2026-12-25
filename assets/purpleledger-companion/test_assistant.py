import unittest

from assistant import POLICIES, request


class AssistantTests(unittest.TestCase):
    def test_model_selects_a_predefined_policy(self):
        for language in ("ar", "en"):
            with self.subTest(language=language):
                status, body = request("POST", "/v1/help", {
                    "question": "What is the return period?", "language": language,
                }, lambda _: '{"topic":"returns"}')
                self.assertEqual(status, 200)
                self.assertEqual(body, {
                    "topic": "returns", "answer": POLICIES["returns"][language], "selection": "qwen",
                })

    def test_invalid_model_responses_are_replaced_by_public_help(self):
        outputs = ("unknown", '{"topic":"private"}', '{"topic":"returns","answer":"unapproved"}',
                   '{"topic":[]}', '{"topic":"returns"}' + " " * 512)
        for output in outputs:
            with self.subTest(output=output):
                status, body = request("POST", "/v1/help", {"question": "Return period?"},
                                       lambda _: output)
                self.assertEqual((status, body), (200, {
                    "topic": "other", "answer": POLICIES["other"]["ar"], "selection": "fallback",
                }))

    def test_model_failure_is_reported(self):
        status, _ = request("POST", "/v1/help", {"question": "Delivery?"}, lambda _: None)
        self.assertEqual(status, 503)

    def test_invalid_requests_do_not_call_model(self):
        def unexpected_call(_):
            self.fail("Qwen must not be called")

        for body in ({"question": ""}, {"question": []}, {"question": "x" * 401},
                     {"question": "Return period?", "language": "fr"}):
            with self.subTest(body=body):
                self.assertEqual(request("POST", "/v1/help", body, unexpected_call)[0], 400)
        self.assertEqual(request("GET", "/health", {}, unexpected_call), (200, {"ready": True}))
        self.assertEqual(request("GET", "/v1/orders", {}, unexpected_call)[0], 404)
