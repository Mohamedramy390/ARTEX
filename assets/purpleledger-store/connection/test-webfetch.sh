#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Compile the actual pinned upstream ARTEX WebFetch path in a disposable
# network-isolated Go test container. No change is made to the original clone.
docker compose --profile checks build webfetch-check
docker compose run --rm --no-deps -T webfetch-check sh -s <<'CONTAINER'
set -eu
unset ARTEX_PG_DSN
mkdir -p "$GOCACHE"
cp -r /root/.cache/go-build/. "$GOCACHE"/
cat >/tmp/purpleledger_link_test.go <<'GO'
package agent

import (
    "context"
    "encoding/json"
    "net"
    "strings"
    "testing"

    "github.com/Autumn-27/artex/sandbox"
    actool "github.com/Autumn-27/norma/tool"
)

func TestPurpleLedgerTargetLink(t *testing.T) {
    SetSandboxExecutor(&SandboxExecutor{Mode:sandbox.ModeRequired})
    t.Cleanup(func(){SetSandboxExecutor(nil)})
    pinNoiseOff(t)
    const host="purpleledger-target.test"
    const url="http://"+host+":8000/health"
    ips,err:=net.LookupIP(host)
    if err!=nil || len(ips)!=1 || ips[0].To4()==nil || !ips[0].IsPrivate(){
        t.Fatalf("Expected sole private IPv4 lab gateway: %v",err)
    }
    addr:=ips[0].To4().String()
    info:=SandboxRunInfo{TaskID:"lab-link-qualification",ScopeDomains:[]string{host}}
    ctx:=WithSandboxRunInfo(context.Background(),info)
    call:=func(ctx context.Context, endpoint string)(string,bool){
        input,_:=json.Marshal(map[string]string{"url":endpoint})
        result,err:=NewWebFetchTool(ctx,"","").Call(ctx,input,&actool.ToolContext{})
        if err!=nil {t.Fatal(err)}
        return result.Flatten(),result.IsError
    }
    body,failed:=call(ctx,url)
    if !failed || !strings.Contains(body,"sandbox WebFetch blocked"){
        t.Fatalf("Expected domain-only private scope to be refused: %q",body)
    }
    info.ScopeCIDRs=[]string{addr+"/32"}
    ctx=WithSandboxRunInfo(context.Background(),info)
    body,failed=call(ctx,url)
    if failed || !strings.Contains(body,"ready"){
        t.Fatalf("Exact scope health read failed: %q",body)
    }
    // The synthetic domain is deliberately outside scope. URL check must
    // reject it before any resolution or connection.
    body,failed=call(ctx,"http://unapproved.invalid/health")
    if !failed || !strings.Contains(body,"sandbox WebFetch blocked"){
        t.Fatalf("Expected out-of-scope hostname denial: %q",body)
    }
    t.Logf("native WebFetch: private host-only scope blocked; exact scope allowed benign health read; disallowed hostname blocked")
}
GO
printf '%s\n' '{"Replace":{"/src/agent/purpleledger_link_test.go":"/tmp/purpleledger_link_test.go"}}' >/tmp/pl-overlay.json
go test -mod=readonly -v -count=1 -overlay=/tmp/pl-overlay.json ./agent -run '^TestPurpleLedgerTargetLink$'
CONTAINER
