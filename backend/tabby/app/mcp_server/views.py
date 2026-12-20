"""MCP (Model Context Protocol) endpoint for tabby-web.

Stateless streamable-HTTP implementation (JSON responses only, no SSE):
exposes the user's synced Tabby SSH profiles as MCP tools.

Auth:
  Authorization: Bearer <McpClient token>

A token is looked up by its hash. It belongs to one user and carries that
user's Tabby vault password, sealed for the token itself (secrets_store.py).
Clients see different server sets via McpClient.allowed_groups (Tabby profile
groups); this pairs with mcpjungle registering the same URL once per token.
"""

import base64
import json
import logging

from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt

from . import profiles as profiles_mod
from . import sshops
from . import secrets_store
from .models import McpClient

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "tabby-web-mcp", "version": "1.0.0"}

MAX_TIMEOUT_S = 240


class RpcError(Exception):
    def __init__(self, message, code=-32000):
        super().__init__(message)
        self.code = code


def _reencrypt_hint(client) -> str:
    return f"Ask the tabby-web administrator to run `create_mcp_client '{client.name}' --reencrypt`."


def _authenticate(request):
    """Returns (user, client, vault_password), or raises RpcError: -32001 for a
    bad or disabled token, -32002 when the vault password sealed for the token
    cannot be opened (the message never carries a secret)."""
    header = request.META.get("HTTP_AUTHORIZATION", "")
    parts = header.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise RpcError("Authorization: Bearer <token> required", code=-32001)
    token = parts[1]

    client = (
        McpClient.objects.select_related("user")
        .filter(token_hash=secrets_store.hash_token(token), enabled=True)
        .first()
    )
    if client is None:
        raise RpcError("invalid MCP client token", code=-32001)
    if not client.user.is_active:
        raise RpcError("the user behind this MCP token is disabled", code=-32001)
    try:
        return client.user, client, secrets_store.unlock(client, token)
    except secrets_store.SecretError as e:
        raise RpcError(f"{e}. {_reencrypt_hint(client)}", code=-32002)


def _ensure_allowed(client, server: dict):
    """A group-restricted client may only act on servers in those groups
    (a server in a subgroup counts as being in the parent group too)."""
    if client.allowed_groups is None:
        return
    if not profiles_mod.group_allowed(server, profiles_mod.normalize_allowed(client.allowed_groups)):
        where = server["group_path"] or "no group"
        raise RpcError(
            f"server '{server['name']}' ({where}) is not in this client's allowed groups"
        )


_SERVER_HINT = "server name, id, or 'group/name' from list_servers"


def _max_bytes_property(what: str) -> dict:
    return {
        "type": "integer",
        "description": (
            f"at most this many bytes {what} to return (default {sshops.DEFAULT_MAX_BYTES}; "
            f"anything larger counts as {sshops.MAX_BYTES_LIMIT}). Output beyond it is dropped, "
            "and the result then says so with `truncated` and the original size"
        ),
    }


_TOOLS = [
    {
        "name": "list_servers",
        "description": (
            "List the SSH servers this client may use, as synced from the Tabby "
            "config server, with their Tabby group path. "
            "Auth info is summarized (never the credentials themselves)."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "ssh_exec",
        "description": (
            "Run a shell command on one of the Tabby-managed SSH servers and "
            "return stdout/stderr/exit code. Connections are made from the "
            "tabby-connection-gateway host."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "server": {"type": "string", "description": _SERVER_HINT},
                "command": {"type": "string", "description": "shell command to run"},
                "timeout_s": {"type": "integer", "description": "timeout in seconds (default 30, max 240)"},
                "max_bytes": _max_bytes_property("each of stdout and of stderr"),
            },
            "required": ["server", "command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sftp_read",
        "description": (
            "Read a file from a Tabby-managed SSH server over SSH (text, or base64 if binary). "
            "Large files come back as their first part, flagged `truncated`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "server": {"type": "string", "description": _SERVER_HINT},
                "path": {"type": "string"},
                "max_bytes": _max_bytes_property("of the file"),
            },
            "required": ["server", "path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sftp_write",
        "description": (
            "Write a file on a Tabby-managed SSH server over SSH (max 4 MB). Send "
            "text as content_text or binary as content_base64."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "server": {"type": "string", "description": _SERVER_HINT},
                "path": {"type": "string"},
                "content_text": {"type": "string"},
                "content_base64": {"type": "string"},
            },
            "required": ["server", "path"],
            "additionalProperties": False,
        },
    },
]


def _tools_definition():
    return _TOOLS


def _tool_result(text: str, is_error: bool = False) -> dict:
    out = {"content": [{"type": "text", "text": text}]}
    if is_error:
        out["isError"] = True
    return out


def _call_tool(user, client, vault_password, name: str, args: dict) -> dict:
    try:
        ws = profiles_mod.load_workspace(user, vault_password)
    except profiles_mod.VaultPasswordError as e:
        return _tool_result(
            f"{e}: the Tabby vault password was changed after this token was issued. "
            f"{_reencrypt_hint(client)}",
            is_error=True,
        )
    except profiles_mod.WorkspaceError as e:
        return _tool_result(str(e), is_error=True)

    if name == "list_servers":
        return _tool_result(json.dumps(sshops.list_servers(ws, client.allowed_groups), ensure_ascii=False))

    if name not in ("ssh_exec", "sftp_read", "sftp_write"):
        return _tool_result(f"unknown tool: {name}", is_error=True)

    try:
        server = profiles_mod.resolve_server(ws, str(args.get("server", "")))
    except profiles_mod.WorkspaceError as e:
        return _tool_result(str(e), is_error=True)

    try:
        _ensure_allowed(client, server)
    except RpcError as e:
        return _tool_result(str(e), is_error=True)

    if name == "ssh_exec":
        command = str(args.get("command", ""))
        if not command:
            return _tool_result("command is required", is_error=True)
        timeout_s = int(args.get("timeout_s") or 30)
        timeout_s = max(1, min(timeout_s, MAX_TIMEOUT_S))
        try:
            result = sshops.ssh_exec(server, command, timeout_s, args.get("max_bytes"))
        except sshops.SshError as e:
            return _tool_result(f"ssh_exec failed: {e}", is_error=True)
        return _tool_result(json.dumps(result, ensure_ascii=False))

    if name == "sftp_read":
        try:
            result = sshops.ssh_read_file(server, str(args.get("path", "")), args.get("max_bytes"))
        except sshops.SshError as e:
            return _tool_result(f"sftp_read failed: {e}", is_error=True)
        return _tool_result(json.dumps(result, ensure_ascii=False))

    # sftp_write
    path = str(args.get("path", ""))
    if args.get("content_base64"):
        try:
            data = base64.b64decode(str(args.get("content_base64")), validate=True)
        except Exception as e:  # noqa: BLE001
            return _tool_result(f"invalid base64: {e}", is_error=True)
    else:
        data = str(args.get("content_text", "")).encode("utf-8")
    try:
        result = sshops.ssh_write_file(server, path, data)
    except sshops.SshError as e:
        return _tool_result(f"sftp_write failed: {e}", is_error=True)
    return _tool_result(json.dumps(result, ensure_ascii=False))


def _dispatch(user, client, vault_password, method: str, params: dict):
    if method == "initialize":
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": _tools_definition()}
    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        return _call_tool(user, client, vault_password, name, args)
    raise RpcError(f"method not found: {method}", code=-32601)


@csrf_exempt
def mcp_endpoint(request):
    if request.method != "POST":
        return HttpResponse(status=405)

    try:
        user, client, vault_password = _authenticate(request)
    except RpcError as e:
        return JsonResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": e.code, "message": str(e)}},
            status=401 if e.code == -32001 else 403,
        )

    try:
        payload = json.loads(request.body.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return JsonResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        )

    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return JsonResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        )

    req_id = payload.get("id")
    method = payload.get("method", "")
    params = payload.get("params") or {}

    if req_id is None:  # notification
        return HttpResponse(status=202)

    try:
        result = _dispatch(user, client, vault_password, method, params)
    except RpcError as e:
        return JsonResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": e.code, "message": str(e)}})
    except Exception as e:  # noqa: BLE001
        logger.exception("mcp tools/call crashed")
        return JsonResponse(
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"internal error: {e}"}}
        )

    return JsonResponse({"jsonrpc": "2.0", "id": req_id, "result": result})
