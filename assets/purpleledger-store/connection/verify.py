"""Verify the connected, non-executing panel and its fixed target boundary."""
import http.client
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ARTEX = ROOT.parents[3] / "ARTEX-evaluation"
PANEL = "artexlocalcd7b7d-panel-1"
TARGET = "purpleledger-store-store-vulnerable-1"
CONTROL = "purpleledger-store-store-control-1"
GATEWAY = "purpleledger-target-link-gateway-1"
COMPOSE = ["docker", "compose", "-p", "artexlocalcd7b7d", "--env-file", ".env.local",
           "-f", "compose.yaml", "-f", "volumes.yaml", "-f", "compose.local.yaml", "-f", "compose.target.yaml"]
PROBE = r"""
const http=require("node:http");
const assert=require("node:assert/strict");
async function request(path, host="purpleledger-target.test:8000") {
 return new Promise((resolve,reject)=>{
  const r=http.request({hostname:"purpleledger-target.test",port:8000,path,method:"GET",
    headers:{Host:host,"X-Exercise-Run-ID":"PL-LINK-VERIFY"},timeout:3000},res=>{
    let data="";res.on("data",chunk=>data+=chunk);res.on("end",()=>resolve([res.statusCode,data]));
  });
  r.on("timeout",()=>r.destroy());r.on("error",reject);r.end();
 });
}
(async()=>{
 const health=await request("/health");assert.equal(health[0],200);assert(JSON.parse(health[1]).ready);
 const catalog=await request("/api/catalog");assert.equal(catalog[0],200);assert.equal(JSON.parse(catalog[1]).products.length,6);
 const cases=[["outside-route","/unapproved","purpleledger-target.test:8000"],
 ["wrong-host","/health","store-control:8000"],["absolute-target","http://unapproved.invalid/","purpleledger-target.test:8000"]];
 const denied={};
 for(const [label,p,h] of cases){const r=await request(p,h);assert.equal(r[0],403);denied[label]=r[0];}
 console.log(JSON.stringify({health:health[0],catalog:catalog[0],visible_products:6,denied}));
})().catch(e=>{console.error(e.message);process.exit(1)});
"""

def docker_json(*args):
    return json.loads(subprocess.check_output(["docker", *args], text=True))

def art_api(path, data=None, token=None, expected=200):
    connection = http.client.HTTPConnection("127.0.0.1",8787,timeout=10)
    headers={"Content-Type":"application/json"}
    if token:
        headers["Authorization"]="Bearer "+token
    try:
        connection.request("POST" if data is not None else "GET",path,
                           json.dumps(data) if data is not None else None,headers)
        response=connection.getresponse()
        raw=response.read()
        if response.status!=expected: raise RuntimeError(f"{path}: HTTP {response.status}")
        return json.loads(raw) if raw else None
    finally:
        connection.close()

def main():
    operator, target, worker = docker_json("network", "inspect", "purpleledger-artex-link","purpleledger-vulnerable-link","purpleledger-worker-link")
    memberships={}
    for network, expected in [(operator,{PANEL,GATEWAY}), (target,{TARGET,GATEWAY}), (worker,{GATEWAY})]:
        names={entry["Name"] for entry in network["Containers"].values()}
        assert network["Internal"] and names==expected
        memberships[network["Name"]]=sorted(names)
    containers=docker_json("inspect",GATEWAY,PANEL,TARGET,CONTROL)
    for container in containers:
        cfg=container["HostConfig"]
        assert not cfg["Privileged"] and not cfg["PortBindings"]
        assert not any(m["Type"]=="bind" or m["Destination"]=="/var/run/docker.sock" for m in container["Mounts"])
    assert "purpleledger-vulnerable-link" not in containers[-1]["NetworkSettings"]["Networks"]
    probe=json.loads(subprocess.check_output([*COMPOSE,"exec","-T","-u","node","panel","node","-e",PROBE],cwd=ARTEX,text=True))
    token=art_api("/api/auth/login",{"username":"ARTEX","password":(ARTEX/".artex-admin-password").read_text().strip()})["token"]
    try:
        model=art_api("/api/llm",token=token)
        assert model["configured"] and model["model"]=="qwen3:4b-instruct"
        assert len(art_api("/api/tasks",token=token)["tasks"])==0
        registration=json.loads((ROOT/"artifacts/registered-target.json").read_text())
        company=art_api(f"/api/companies/{registration['company_id']}",token=token)
        gateway=next(entry for entry in operator["Containers"].values() if entry["Name"]==GATEWAY)
        current_ip=gateway["IPv4Address"].split("/")[0]
        assert current_ip==registration["gateway_ip"]
        scope={(entry["kind"],entry.get("domain") or entry.get("net")) for entry in company["scope"]}
        assert scope=={("domain","purpleledger-target.test"),("ip",current_ip+"/32")}
    finally:
        art_api("/api/auth/logout",{},token,204)
    result={"connection":"passed","target":"http://purpleledger-target.test:8000","probe":probe,
            "internal_network_membership":memberships,"gateway_has_engine_socket":False,
            "host_binds":False,"published_ports":False,"control_connected":False,
            "qwen_profile_active":True,"tasks":0,"sandbox_enabled":False,
            "exact_ip_scope":current_ip+"/32"}
    (ROOT/"artifacts/verification.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main()
