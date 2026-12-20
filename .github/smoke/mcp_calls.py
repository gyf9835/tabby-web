#!/usr/bin/env python3
"""Drive the /mcp endpoint of a smoke-test tabby-web exactly as an MCP client does.

Stdlib only. Every check prints PASS/FAIL; the exit code is non-zero if any
check failed.

    mcp_calls.py --url http://127.0.0.1:18080/mcp --ids "$SMOKE_IDENTITIES_JSON" \
                 --bundled 1.0.189-nightly.2
"""

import argparse
import json
import sys
import urllib.error
import urllib.request

FAILURES = []


def check(label, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + ("  | " + detail if detail else ""), flush=True)
    if not ok:
        FAILURES.append(label)


def http(url, data=None, headers=None, timeout=300):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


class Mcp:
    def __init__(self, url, token=None):
        self.url = url
        self.token = token

    def rpc(self, method, params=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        status, payload = http(self.url, json.dumps(body, ensure_ascii=False).encode("utf-8"), headers)
        try:
            return status, json.loads(payload.decode("utf-8"))
        except ValueError:
            return status, {"raw": payload.decode("utf-8", "replace")}

    def tool(self, name, arguments):
        """Returns (is_error, parsed_json_or_message)."""
        _, payload = self.rpc("tools/call", {"name": name, "arguments": arguments})
        result = payload.get("result")
        if not result:
            return True, "no result in response: " + json.dumps(payload)[:300]
        text = (result.get("content") or [{}])[0].get("text", "")
        if result.get("isError"):
            return True, text
        try:
            return False, json.loads(text)
        except ValueError:
            return False, text


def exec_on(client, server, command):
    return client.tool("ssh_exec", {"server": server, "command": command})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--ids", required=True, help="JSON printed by seed.py")
    parser.add_argument("--bundled", default="", help="Tabby web client version expected in the image")
    args = parser.parse_args()
    base = args.url.rstrip("/")
    if base.endswith("/mcp"):
        base = base[: -len("/mcp")]
    ids = json.loads(args.ids)
    all_token, home_token = ids["all"], ids["home"]

    # ---- the web app itself ----
    status, body = http(base + "/")
    check("GET / serves the web app", status == 200 and b"<html" in body.lower(), f"status={status}")
    status, body = http(base + "/admin/login/")
    check("GET /admin/login/ answers", status == 200, f"status={status}")
    status, body = http(base + "/static/admin/css/base.css")
    check("admin static files were collected", status == 200, f"status={status}")
    status, body = http(base + "/api/1/versions")
    versions = []
    try:
        versions = [v["version"] for v in json.loads(body.decode("utf-8"))]
    except ValueError:
        pass
    check("GET /api/1/versions lists a web client", status == 200 and bool(versions), f"{versions}")
    if args.bundled:
        check(f"bundled web client is {args.bundled}", args.bundled in versions, f"{versions}")
        for name in ("tabby-core/package.json", "tabby-core/dist/index.js", "tabby-web-container/package.json"):
            status, _ = http(base + f"/app-dist/{args.bundled}/{name}")
            check(f"bundled web client file is served: {name}", status == 200, f"status={status}")

    # ---- MCP endpoint ----
    anonymous = Mcp(args.url)
    status, _ = anonymous.rpc("tools/list")
    check("/mcp without a token is rejected", status == 401, f"status={status}")

    client = Mcp(args.url, all_token)
    _, payload = client.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}})
    info = (payload.get("result") or {}).get("serverInfo") or {}
    check("initialize", info.get("name") == "tabby-web-mcp", json.dumps(payload)[:200])

    _, listed = client.rpc("tools/list")
    names = sorted(t["name"] for t in (listed.get("result") or {}).get("tools") or [])
    check("tools/list", names == ["list_servers", "sftp_read", "sftp_write", "ssh_exec"], str(names))

    is_error, listed = client.tool("list_servers", {})
    servers = listed.get("servers", []) if not is_error else []
    paths = sorted({s["group_path"] for s in servers})
    check(
        "list_servers resolves Tabby group ids into group paths",
        not is_error and listed.get("total") == 3 and paths == ["云服务器", "云服务器 / 香港", "本地"],
        str(paths) if not is_error else str(listed)[:200],
    )
    check("list_servers reports an encrypted config and the gateway", not is_error and listed.get("encrypted_config") is True and listed.get("gateway_configured") is True and listed.get("mode") == "gateway", str({k: listed.get(k) for k in ("encrypted_config", "mode", "gateway_configured")}) if not is_error else "")
    blob = json.dumps(listed, ensure_ascii=False)
    leaked = [s for s in ("smoke-pw", "smoke-key-pass", "PRIVATE KEY") if s in blob]
    check("list_servers never returns credentials", not is_error and not leaked, f"leaked={leaked}")
    summaries = {s["name"]: s["auth"] for s in servers}
    check(
        "auth methods detected from Tabby secrets",
        [summaries.get(n, {}).get("methods") for n in ("pw-host", "key-host", "auto-host")]
        == [["password"], ["publickey"], ["publickey", "password", "keyboard-interactive", "agent"]],
        json.dumps(summaries, ensure_ascii=False)[:300],
    )
    # every connection below goes through the upstream connection gateway
    is_error, out = exec_on(client, "pw-host", "whoami")
    check(
        "ssh_exec with a password (sshpass) via the gateway",
        not is_error and out.get("stdout", "").strip() == "smoke" and out.get("via") == "gateway",
        str(out)[:300],
    )
    is_error, out = exec_on(client, "云服务器 / 香港 / key-host", "echo key-ok")
    check(
        "ssh_exec with a private key, selected by full group path",
        not is_error and out.get("stdout", "").strip() == "key-ok" and out.get("via") == "gateway",
        str(out)[:300],
    )
    is_error, out = exec_on(client, "auto-host", "whoami")
    # auto-host also has a password: a key that ssh cannot load would go
    # unnoticed unless stderr is empty (run.sh checks the sshd log as well)
    check(
        "ssh_exec with a passphrase-protected key (unlocked in-process) via the gateway",
        not is_error
        and out.get("stdout", "").strip() == "smoke"
        and out.get("via") == "gateway"
        and out.get("stderr", "").strip() == "",
        str(out)[:300],
    )

    is_error, out = client.tool("sftp_write", {"server": "pw-host", "path": "smoke.txt", "content_text": "written by smoke"})
    check("sftp_write via the gateway", not is_error and out.get("written_bytes") == 16, str(out)[:200])
    is_error, out = client.tool("sftp_read", {"server": "pw-host", "path": "smoke.txt"})
    check(
        "sftp_read reads it back",
        not is_error and out.get("content") == "written by smoke" and out.get("encoding") == "text",
        str(out)[:200],
    )

    is_error, out = exec_on(client, "no-such-server", "id")
    check("unknown server is a tool error", is_error and "not found" in out, str(out)[:120])

    # ---- group restriction ----
    restricted = Mcp(args.url, home_token)
    is_error, listed = restricted.tool("list_servers", {})
    servers = listed.get("servers", []) if not is_error else []
    names = sorted(s["name"] for s in servers)
    check(
        "a group-restricted client only sees its group",
        not is_error and listed.get("total") == 1 and names == ["pw-host"] and listed.get("restricted_to_groups") == ["本地"],
        str(names) if not is_error else str(listed)[:200],
    )
    is_error, out = exec_on(restricted, "key-host", "whoami")
    check("a group-restricted client cannot exec outside its group", is_error and "allowed groups" in out, str(out)[:160])
    is_error, out = exec_on(restricted, "pw-host", "id -un")
    check("... and can inside it", not is_error and out.get("stdout", "").strip() == "smoke", str(out)[:200])

    # ---- the config sync token is the admin credential ----
    admin = Mcp(args.url, ids["sync_token"])
    is_error, listed = admin.tool("list_servers", {})
    check("the config sync token has full access", not is_error and listed.get("total") == 3, str(listed)[:120] if is_error else "")

    print("\n{} failed".format(len(FAILURES)) if FAILURES else "\nall checks passed", flush=True)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
