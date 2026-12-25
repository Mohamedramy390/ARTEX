"""One bounded Qwen-to-worker round trip, independent of ARTEX task execution."""
import http.client
import json
import subprocess
from pathlib import Path

ROOT=Path(__file__).resolve().parent
MODEL="qwen3:4b-instruct"
TOOL={
    "type":"function",
    "function":{
        "name":"fixture_status",
        "description":"Retrieve a read-only synthetic health and catalog status from the authorized lab website.",
        "parameters":{"type":"object","properties":{"fixture_id":{"type":"string","enum":["demo-health"]}},
                      "required":["fixture_id"],"additionalProperties":False}
    }
}
COMPOSE=["docker","compose","--project-name","purpleledger-target-link","-f","compose.yaml"]


def completion(messages, tools=None):
    payload={"model":MODEL,"stream":False,"temperature":0,"max_tokens":160,"messages":messages}
    if tools:
        payload["tools"]=tools
        payload["tool_choice"]="auto"
    for port in (21434,11434):
        client=http.client.HTTPConnection("127.0.0.1",port,timeout=30)
        try:
            client.request("POST","/v1/chat/completions",json.dumps(payload),{"Content-Type":"application/json"})
            response=client.getresponse()
            data=json.loads(response.read())
            if response.status != 200:
                raise RuntimeError(f"Local Ollama returned HTTP {response.status}")
            return data["choices"][0]["message"]
        except (OSError,http.client.HTTPException) as error:
            last_error=error
        finally:
            client.close()
    raise RuntimeError("The local Ollama server is unavailable.") from last_error


def main():
    configured=json.loads(subprocess.check_output([*COMPOSE,"--profile","checks","config","--format","json"],cwd=ROOT,text=True))
    profile=configured["services"]["qualification"]
    assert profile["read_only"] and profile["cap_drop"]==["ALL"] and not profile.get("volumes")
    assert list(profile["networks"])==["worker"] and configured["networks"]["worker"]["internal"]
    assert not profile.get("privileged") and not profile.get("ports")
    messages=[
        {"role":"system","content":"You are a local lab compatibility checker. Select the single read-only fixture_status tool once. It checks a synthetic website's health. No other action is authorized."},
        {"role":"user","content":"Check the fixture named demo-health using fixture_status."}
    ]
    selected=completion(messages,[TOOL])
    calls=selected.get("tool_calls",[])
    assert len(calls)==1 and calls[0]["function"]["name"]=="fixture_status"
    arguments=calls[0]["function"]["arguments"]
    if isinstance(arguments,str): arguments=json.loads(arguments)
    assert arguments=={"fixture_id":"demo-health"}
    # The model does not supply a shell command, network address, or container
    # parameters. The validated enum maps to this fixed Compose invocation.
    raw=subprocess.check_output([*COMPOSE,"run","--rm","--no-deps","qualification"],cwd=ROOT,text=True)
    result=json.loads(raw)
    assert result["ready"] and result["health_status"]==200
    # Give the model the worker's verified observation without requiring further tools.
    final=completion([{"role":"system","content":"Use only the supplied observations. Reply OK if the synthetic fixture is ready and its health status is 200."},
                      {"role":"user","content":json.dumps({"ready":result["ready"],"health_status":result["health_status"]})}])
    assert not final.get("tool_calls")
    assert final.get("content","").strip()=="OK"
    observed={"model":MODEL,"selected_tool":"fixture_status","arguments":arguments,"worker_result":result,
              "model_reply":"OK","artex_agent_executed":False}
    (ROOT/"artifacts/worker-qualification.json").write_text(json.dumps(observed,indent=2)+"\n")
    print(json.dumps(observed,indent=2))


if __name__=="__main__":
    main()
