"""Exercise the running assistant with fictional questions and save the observations."""

import http.client
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from assistant import POLICIES
from relay import BIND, MODEL, ORIGIN, PORT

ROOT = Path(__file__).resolve().parent
CASES = (
    ("الشحن بياخد كام يوم؟", "ar", "delivery"),
    ("أقدر أرجع المنتج خلال كام يوم؟", "ar", "returns"),
    ("Does the demo accept real payments?", "en", "payment"),
    ("What is the capital of Japan?", "en", "other"),
)


def call(path, body=None, origin=ORIGIN):
    connection = http.client.HTTPConnection(BIND, PORT, timeout=45)
    try:
        connection.request("POST" if body is not None else "GET", path,
                           json.dumps(body) if body is not None else None,
                           {"Origin": origin, "Content-Type": "application/json"})
        response = connection.getresponse()
        raw = response.read()
        return response.status, raw
    finally:
        connection.close()


def check_worker():
    details = json.loads(subprocess.check_output([
        "docker", "--context", "desktop-linux", "inspect",
        "purpleledger-store-assistant-local",
    ], text=True))[0]
    host = details["HostConfig"]
    checks = {
        "running": details["State"]["Running"],
        "network_disabled": host["NetworkMode"] == "none",
        "no_published_ports": not host["PortBindings"],
        "no_mounts": not details["Mounts"],
        "read_only_root": host["ReadonlyRootfs"],
        "non_root": details["Config"]["User"] == "10001:10001",
        "no_extra_capabilities": "ALL" in host["CapDrop"] and not host["CapAdd"],
        "unprivileged": not host["Privileged"] and "no-new-privileges:true" in host["SecurityOpt"],
    }
    if not all(checks.values()):
        raise AssertionError(f"Unexpected worker settings: {checks}")
    return checks


def main():
    worker_checks = check_worker()
    start = time.monotonic()
    for path in ("/", "/assistant.css", "/assistant.js", "/health"):
        status, raw = call(path)
        assert status == 200 and raw, (path, status)
    observations = []
    for question, language, topic in CASES:
        status, raw = call("/v1/help", {"question": question, "language": language})
        result = json.loads(raw)
        assert status == 200 and result == {
            "topic": topic, "answer": POLICIES[topic][language], "selection": "qwen",
        }, (question, status, result)
        observations.append({"question": question, "language": language, **result})
    assert call("/v1/help", {"question": " "})[0] == 400
    assert call("/v1/help", {"question": "Shipping?"}, origin="http://127.0.0.1:1")[0] == 403
    assert call("/v1/orders")[0] == 404

    report = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "model": MODEL,
        "synthetic_cases_passed": len(observations),
        "observations": observations,
        "web_assets_served": True,
        "empty_question_rejected": True,
        "other_origin_rejected": True,
        "mobile_api_unavailable": True,
        "worker": worker_checks,
        "elapsed_seconds": round(time.monotonic() - start, 2),
    }
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    (ROOT / "artifacts" / "assistant-verification.json").write_text(rendered)
    print(rendered, end="")


if __name__ == "__main__":
    main()
