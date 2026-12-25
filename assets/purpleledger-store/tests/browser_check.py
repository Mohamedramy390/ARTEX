"""Local Chrome verification of V02; use the unpublished lab's loopback relay."""
import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parent.parent
CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
MARKER = '<script>document.documentElement.setAttribute("data-lab-marker","purpleledger-v02")</script>'


def run_chrome(url, screenshot=None):
    with tempfile.TemporaryDirectory(prefix="purpleledger-browser-") as profile:
        args = [str(CHROME), "--headless=new", "--disable-background-networking",
                "--disable-component-update", "--disable-sync", "--no-first-run",
                "--disable-breakpad", "--disable-extensions", "--disable-default-apps",
                "--proxy-server=http://127.0.0.1:1",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--user-data-dir=" + profile, "--window-size=1440,960"]
        if screenshot:
            args.append("--screenshot=" + str(screenshot))
        else:
            args.append("--dump-dom")
        args.append(url)
        return subprocess.run(args, check=True, capture_output=True, text=True, timeout=35).stdout


def main():
    results = []
    for port, vulnerable in ((8800, True), (8801, False)):
        url = f"http://127.0.0.1:{port}/preview?" + urlencode({"message": MARKER})
        dom = run_chrome(url)
        assert "PurpleLedger Store" in dom
        assert bool(re.search(r'<html\b[^>]*\bdata-lab-marker="purpleledger-v02"', dom)) == vulnerable, port
        results.append({"site": "vulnerable" if vulnerable else "control", "marker_executed": vulnerable})
    screenshot = ROOT / "artifacts" / "storefront.png"
    run_chrome("http://127.0.0.1:8800/", screenshot)
    assert screenshot.is_file() and screenshot.stat().st_size > 20000
    result = {"test": "V02 browser execution", "passed": True, "sites": results}
    (ROOT / "artifacts" / "browser-check.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
