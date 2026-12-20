#!/usr/bin/env python3
"""Drive the /mcp endpoint of a smoke-test tabby-web exactly as an MCP client does.

Stdlib only. Every check prints PASS/FAIL; the exit code is non-zero if any
check failed.

    mcp_calls.py --url http://127.0.0.1:18080/mcp --ids "$SMOKE_IDS_JSON" \
                 --bundled 1.0.189-nightly.2

--ids is built by run.sh: the tokens of the "smoke-all" and "smoke-home"
clients (the latter re-encrypted in the meantime, same token), the user's
config sync token, and the tokens that run.sh rotated away and deleted.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request

FAILURES = []

SERVER_FIELDS = {"id", "name", "group", "group_path", "host", "port", "user", "jump_host", "auth"}
DEFAULT_MAX_BYTES = 30720
MAX_BYTES_LIMIT = 262144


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


def brief(out, *keys):
    """A few keys of a result, for the check output."""
    return json.dumps({k: out.get(k) for k in keys}, ensure_ascii=False)[:300]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--ids", required=True, help="JSON with all, home, sync_token, rotated_away, deleted")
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

    # only MCP tokens open /mcp
    status, payload = Mcp(args.url, ids["sync_token"]).rpc("tools/list")
    check(
        "the config sync token does not open /mcp",
        status == 401 and "invalid MCP client token" in json.dumps(payload),
        f"status={status} {json.dumps(payload)[:120]}",
    )
    for key, why in (("rotated_away", "rotated away"), ("deleted", "of a deleted client")):
        status, _ = Mcp(args.url, ids[key]).rpc("tools/list")
        check(f"a token that was {why} is rejected", status == 401, f"status={status}")

    client = Mcp(args.url, all_token)
    _, payload = client.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}})
    info = (payload.get("result") or {}).get("serverInfo") or {}
    check("initialize", info.get("name") == "tabby-web-mcp", json.dumps(payload)[:200])

    _, listed = client.rpc("tools/list")
    tools = (listed.get("result") or {}).get("tools") or []
    names = sorted(t["name"] for t in tools)
    check("tools/list", names == ["list_servers", "sftp_read", "sftp_write", "ssh_exec"], str(names))
    schemas = {t["name"]: set((t.get("inputSchema") or {}).get("properties") or {}) for t in tools}
    check(
        "ssh_exec and sftp_read take max_bytes",
        {"max_bytes"} <= schemas.get("ssh_exec", set()) and {"max_bytes"} <= schemas.get("sftp_read", set())
        and "max_bytes" not in schemas.get("sftp_write", {"max_bytes"}),
        json.dumps({k: sorted(v) for k, v in schemas.items()}),
    )

    is_error, listed = client.tool("list_servers", {})
    servers = listed.get("servers", []) if not is_error else []
    paths = sorted({s["group_path"] for s in servers})
    check(
        "list_servers resolves Tabby group ids into group paths",
        not is_error and listed.get("total") == 3 and paths == ["云服务器", "云服务器 / 香港", "本地"],
        str(paths) if not is_error else str(listed)[:200],
    )
    check("list_servers reports an encrypted config and the gateway", not is_error and listed.get("encrypted_config") is True and listed.get("gateway_configured") is True and listed.get("mode") == "gateway", str({k: listed.get(k) for k in ("encrypted_config", "mode", "gateway_configured")}) if not is_error else "")
    check(
        "list_servers returns exactly the documented fields",
        not is_error and bool(servers) and all(set(s) == SERVER_FIELDS for s in servers),
        str(sorted(set().union(*[set(s) for s in servers]))) if servers else "",
    )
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
        and out.get("stderr", "").strip() == ""
        and out.get("truncated") is False,
        str(out)[:300],
    )

    is_error, out = client.tool("sftp_write", {"server": "pw-host", "path": "smoke.txt", "content_text": "written by smoke"})
    check("sftp_write via the gateway", not is_error and out.get("written_bytes") == 16, str(out)[:200])
    is_error, out = client.tool("sftp_read", {"server": "pw-host", "path": "smoke.txt"})
    check(
        "sftp_read reads it back",
        not is_error and out.get("content") == "written by smoke" and out.get("encoding") == "text" and out.get("truncated") is False,
        str(out)[:200],
    )

    is_error, out = exec_on(client, "no-such-server", "id")
    check("unknown server is a tool error", is_error and "not found" in out, str(out)[:120])

    # ---- output limits ----
    hundred_k = "head -c 100000 /dev/zero | tr '\\0' x"
    is_error, out = exec_on(client, "pw-host", hundred_k)
    check(
        "ssh_exec cuts its output at max_bytes and says so",
        not is_error and out.get("truncated") is True and len(out.get("stdout", "")) == DEFAULT_MAX_BYTES
        and out.get("stdout_bytes") == 100000 and f"max_bytes={DEFAULT_MAX_BYTES}" in out.get("note", ""),
        brief(out, "truncated", "stdout_bytes", "note") if not is_error else str(out)[:200],
    )
    is_error, out = client.tool("ssh_exec", {"server": "pw-host", "command": hundred_k, "max_bytes": MAX_BYTES_LIMIT})
    check(
        "a larger max_bytes is honoured",
        not is_error and out.get("stdout") == "x" * 100000 and out.get("truncated") is False,
        brief(out, "truncated", "stdout_bytes") if not is_error else str(out)[:200],
    )
    is_error, out = client.tool("ssh_exec", {"server": "pw-host", "command": "head -c 300000 /dev/zero | tr '\\0' x", "max_bytes": 10**9})
    check(
        "max_bytes above the cap counts as the cap",
        not is_error and out.get("truncated") is True and len(out.get("stdout", "")) == MAX_BYTES_LIMIT
        and out.get("stdout_bytes") == 300000,
        brief(out, "truncated", "stdout_bytes") if not is_error else str(out)[:200],
    )
    # a 3 MB output costs the worker nothing but the counting
    is_error, out = exec_on(client, "pw-host", "head -c 3000000 /dev/zero | tr '\\0' y")
    check(
        "a huge output is drained, not buffered",
        not is_error and out.get("exit_code") == 0 and len(out.get("stdout", "")) == DEFAULT_MAX_BYTES
        and out.get("stdout_bytes") == 3000000 and out.get("duration_ms", 0) < 60000,
        brief(out, "exit_code", "stdout_bytes", "duration_ms") if not is_error else str(out)[:200],
    )

    is_error, out = client.tool("sftp_write", {"server": "pw-host", "path": "big.txt", "content_text": "a" * 100000})
    check("sftp_write takes a 100 KB file", not is_error and out.get("written_bytes") == 100000, str(out)[:200])
    is_error, out = client.tool("sftp_read", {"server": "pw-host", "path": "big.txt"})
    check(
        "sftp_read returns the first max_bytes of a large file and says so",
        not is_error and out.get("truncated") is True and out.get("size") == 100000
        and len(out.get("content", "")) == DEFAULT_MAX_BYTES and f"max_bytes={DEFAULT_MAX_BYTES}" in out.get("note", ""),
        brief(out, "size", "truncated", "note") if not is_error else str(out)[:200],
    )
    is_error, out = client.tool("sftp_read", {"server": "pw-host", "path": "big.txt", "max_bytes": 100000})
    check(
        "... and all of it when asked",
        not is_error and out.get("truncated") is False and out.get("content") == "a" * 100000,
        brief(out, "size", "truncated") if not is_error else str(out)[:200],
    )

    # ---- group restriction (this token was re-encrypted in run.sh: same token) ----
    restricted = Mcp(args.url, home_token)
    is_error, listed = restricted.tool("list_servers", {})
    servers = listed.get("servers", []) if not is_error else []
    names = sorted(s["name"] for s in servers)
    check(
        "a re-encrypted client keeps working, and only sees its group",
        not is_error and listed.get("total") == 1 and names == ["pw-host"] and listed.get("restricted_to_groups") == ["本地"],
        str(names) if not is_error else str(listed)[:200],
    )
    is_error, out = exec_on(restricted, "key-host", "whoami")
    check("a group-restricted client cannot exec outside its group", is_error and "allowed groups" in out, str(out)[:160])
    is_error, out = exec_on(restricted, "pw-host", "id -un")
    check("... and can inside it", not is_error and out.get("stdout", "").strip() == "smoke", str(out)[:200])

    print("\n{} failed".format(len(FAILURES)) if FAILURES else "\nall checks passed", flush=True)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
