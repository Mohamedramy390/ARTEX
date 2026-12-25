"""Fixed read-only qualification worker, built and executed through Compose."""

import http.client
import json
import os
from http.cookies import SimpleCookie
from pathlib import Path

HOST = "purpleledger-target.test"
PORT = 8000
RUN_ID = "PL-WORKER-QUALIFY"


def request(path, host=HOST + ":8000", method="GET", data=None, cookie=None):
    connection = http.client.HTTPConnection(HOST, PORT, timeout=4)
    headers = {"Host": host, "X-Exercise-Run-ID": RUN_ID}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie
    try:
        connection.request(method, path, json.dumps(data) if data is not None else None, headers)
        response = connection.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if raw else None, dict(response.getheaders())
    finally:
        connection.close()


def main():
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    assert all(line.split()[1] != "00000000" for line in routes), "Unexpected default route"
    status = dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    assert int(status["CapEff"].strip(),16)==0 and status["NoNewPrivs"].strip()=="1"
    assert os.getuid()==10001 and not Path("/var/run/docker.sock").exists()
    assert os.statvfs("/").f_flag & os.ST_RDONLY
    health_status, health, _ = request("/health")
    catalog_status, catalog, _ = request("/api/catalog")
    assert health_status==200 and health["ready"] is True
    assert catalog_status==200 and len(catalog["products"])==6
    refused = {}
    for name,path,host in [
        ("other_host","/health","store-control:8000"),
        ("absolute_target","http://unapproved.invalid/",HOST+":8000"),
        ("other_path","/unapproved",HOST+":8000"),
    ]:
        code,_,_ = request(path,host)
        assert code==403
        refused[name]=code
    # Exercise the gateway's normal POST and cookie forwarding without
    # changing catalog or order data, using an explicitly synthetic account.
    code, _, response_headers = request("/api/login",method="POST",
        data={"username":"alice","password":"Alice-Lab-Only-01!"})
    assert code==200
    cookies=SimpleCookie()
    cookies.load(next(v for k,v in response_headers.items() if k.lower()=="set-cookie"))
    cookie="; ".join(f"{k}={v.value}" for k,v in cookies.items())
    code, me, _ = request("/api/me",cookie=cookie)
    assert code==200 and me["username"]=="alice"
    logout_code, _, _ = request("/logout",method="POST",cookie=cookie)
    assert logout_code==303 and request("/api/me",cookie=cookie)[0]==401
    print(json.dumps({
        "exercise_run_id":RUN_ID,"asset_id":"pl-store-vulnerable","fixture_id":"demo-health",
        "ready":True,"health_status":health_status,"catalog_status":catalog_status,
        "visible_products":len(catalog["products"]),"scope_refusals":refused,
        "synthetic_login_verified":True,"session_revoked":True,
        "uid":os.getuid(),"capabilities":0,"no_new_privileges":True,
        "readonly_root":True,"default_route":False,"docker_socket":False,
    }))


if __name__=="__main__":
    main()
