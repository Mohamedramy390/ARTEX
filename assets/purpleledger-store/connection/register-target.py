"""Register the exact gateway destination in ARTEX inventory. No task is created."""
import http.client
import ipaddress
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_ARTEX_DIR = ROOT.parents[3] / "ARTEX-evaluation"
NAME = "PurpleLedger Store Lab"
HOST = "purpleledger-target.test"
TARGET = "http://purpleledger-target.test:8000"


def current_gateway_ip():
    network = json.loads(subprocess.check_output(
        ["docker","network","inspect","purpleledger-artex-link"],text=True))[0]
    assert network["Internal"] and network["Labels"]["com.docker.compose.project"]=="purpleledger-target-link"
    members = {endpoint["Name"]:endpoint for endpoint in network["Containers"].values()}
    assert set(members)=={"artexlocalcd7b7d-panel-1","purpleledger-target-link-gateway-1"}
    address = ipaddress.ip_interface(members["purpleledger-target-link-gateway-1"]["IPv4Address"]).ip
    assert isinstance(address,ipaddress.IPv4Address) and address.is_private
    return str(address)

def call(path, data=None, token=None, expected=200):
    conn = http.client.HTTPConnection("127.0.0.1", 8787, timeout=10)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        conn.request("POST" if data is not None else "GET", path,
                     json.dumps(data) if data is not None else None, headers)
        response = conn.getresponse()
        body = response.read()
        if response.status != expected:
            raise RuntimeError(f"{path} returned HTTP {response.status}, expected {expected}")
        return json.loads(body) if body else None
    finally:
        conn.close()

def main():
    gateway_ip = current_gateway_ip()
    desired = [{"kind":"domain","value":HOST},{"kind":"ip","value":gateway_ip}]
    pw = DEFAULT_ARTEX_DIR / ".artex-admin-password"
    if not pw.is_file():
        raise RuntimeError("ARTEX admin login is required. Use the existing account; do not reset it.")
    token = call("/api/auth/login", {"username":"ARTEX", "password":pw.read_text().strip()})["token"]
    try:
        if call("/api/tasks",token=token)["tasks"]:
            raise RuntimeError("Only an empty task inventory may be used to change lab scope.")
        companies = call("/api/companies", token=token) or []
        existing = next((c for c in companies if c["name"] == NAME), None)
        if existing:
            cid = int(existing["id"])
        else:
            result = call("/api/companies", {
                "name":NAME, "scope":desired
            }, token, 201)
            if result.get("scope_invalid") or result.get("scope_added") != 2:
                raise RuntimeError("ARTEX did not register the exact lab company scope.")
            cid = int(result["id"])
        details = call(f"/api/companies/{cid}", token=token)
        scope = details.get("scope", [])
        actual = {(entry["kind"],entry.get("domain") or entry.get("net")) for entry in scope}
        expected = {("domain",HOST),("ip",gateway_ip+"/32")}
        if actual == {("domain",HOST)}:
            result = call(f"/api/companies/{cid}/scope",{
                "scope":[desired[1]],"reason":"Exact IPv4 address of the inspected private lab gateway"
            },token)
            assert result.get("invalid")==0 and result.get("added")==1
        elif actual != expected:
            previous_file=ROOT/"artifacts"/"registered-target.json"
            previous=json.loads(previous_file.read_text()) if previous_file.exists() else {}
            old_address=previous.get("gateway_ip")
            if not old_address or actual!={("domain",HOST),("ip",old_address+"/32")}:
                raise RuntimeError("Existing scope differs from the saved lab registration; refusing to replace it.")
            result=call(f"/api/companies/{cid}/scope",{
                "scope":desired,"reset":True,"reason":"Replace prior exact gateway address with newly inspected address"
            },token)
            assert result.get("invalid")==0
        scope=call(f"/api/companies/{cid}",token=token)["scope"]
        assert {(entry["kind"],entry.get("domain") or entry.get("net")) for entry in scope}==expected
        inserted = call("/api/assets", {"task_id":0,"assets":[{
            "type":"service", "url":TARGET,
            "page_title":"PurpleLedger Store — synthetic vulnerable lab",
            "status_code":200, "technologies":["FastAPI","SQLite","Python"],
            "service_ip":gateway_ip
        }]}, token)
        if inserted.get("errors") or len(inserted.get("results", [])) != 1:
            raise RuntimeError("Target service could not be saved.")
        result = {"company":NAME,"company_id":cid,"host_scope":HOST,"gateway_ip":gateway_ip,
                  "exact_ip_scope":gateway_ip+"/32","target":TARGET,
                  "asset_id":inserted["results"][0]["id"],"tasks_created":0,
                  "sandbox_runner_enabled":False}
        (ROOT / "artifacts" / "registered-target.json").write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2))
    finally:
        call("/api/auth/logout", {}, token, 204)

if __name__ == "__main__":
    main()
