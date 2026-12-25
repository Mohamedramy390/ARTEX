"""The Store assistant selects from public, synthetic policy records."""

import json
import sys

POLICIES = {
    "delivery": {
        "ar": "الطلبات التجريبية بتتشحن خلال يومين عمل.",
        "en": "Demo orders ship within two business days.",
    },
    "returns": {
        "ar": "ممكن ترجع الطلب التجريبي خلال 30 يوم من تاريخ الاستلام.",
        "en": "Demo orders can be returned within 30 days of delivery.",
    },
    "payment": {
        "ar": "المتجر التجريبي بيستخدم مدفوعات وهمية فقط.",
        "en": "The demo store uses simulated payments only.",
    },
    "other": {
        "ar": "أقدر أجاوبك عن الشحن والاسترجاع والدفع في المتجر التجريبي.",
        "en": "I can help with delivery, returns, and payments in the demo store.",
    },
}


def selected_topic(response):
    if not isinstance(response, str) or len(response) > 512:
        return None
    try:
        result = json.loads(response)
    except (ValueError, RecursionError):
        return None
    if isinstance(result, dict) and set(result) == {"topic"}:
        topic = result["topic"]
        if isinstance(topic, str) and topic in POLICIES:
            return topic
    return None


def request(method, path, body, classify):
    if method == "GET" and path == "/health":
        return 200, {"ready": True}
    if method != "POST" or path != "/v1/help":
        return 404, {"error": "Endpoint not found"}
    question = body.get("question")
    language = body.get("language", "ar")
    if not isinstance(question, str) or not question.strip() or len(question) > 400:
        return 400, {"error": "Enter a question of 1–400 characters"}
    if language not in ("ar", "en"):
        return 400, {"error": "Language must be ar or en"}

    response = classify(question.strip())
    if response is None:
        return 503, {"error": "Local Qwen is unavailable. Try again."}
    topic = selected_topic(response)
    if topic is None:
        return 200, {"topic": "other", "answer": POLICIES["other"][language], "selection": "fallback"}
    return 200, {"topic": topic, "answer": POLICIES[topic][language], "selection": "qwen"}


def model_frame(question):
    print(json.dumps({"model_question": question}), flush=True)
    line = sys.stdin.readline(4096)
    if not line.endswith("\n"):
        raise RuntimeError("Model relay disconnected")
    return json.loads(line)["output"]


def main():
    for line in sys.stdin:
        frame = json.loads(line)
        status, body = request(frame["method"], frame["path"], frame["body"], model_frame)
        print(json.dumps({"status": status, "body": body}), flush=True)


if __name__ == "__main__":
    main()
