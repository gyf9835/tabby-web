"""Turn the user's synced Tabby config into SSH server entries.

The field layout follows Tabby's own sources:

  tabby-ssh/src/profiles.ts                          SSHProfilesService.configDefaults.options
  tabby-ssh/src/services/passwordStorage.service.ts   password / key-passphrase secrets
  tabby-core/src/services/profiles.service.ts         groups (newer Tabby)
  tabby-core/src/services/vault.service.ts            'file' secrets (private keys)

A synced config, after vault decryption if any, looks like:

  profiles:        [{id, type: 'ssh', name, group, icon, color, isTemplate,
                     options: {host, port, user, auth, privateKeys, jumpHost, ...}}]
  groups:          [{id, name, parentGroupId?, defaults?}]   newer Tabby only
  profileDefaults: {ssh: {...}}                              global SSH defaults
  profileBlacklist: [profileId, ...]
  secrets:         [{type, key, value}]
      ssh:password        key {user, host, port}        -> password
      ssh:key-passphrase  key {hash: <key secret id>}   -> private key passphrase
      file                key {id, description}         -> private key body,
                                                           referenced as 'vault://<id>'

`profile.group` is a group *id* on newer Tabby (resolved through `groups`) and
a plain group *name* on older configs.

With encryption disabled Tabby keeps SSH passwords and private keys in the
desktop OS keychain instead, so a plaintext synced config carries no usable
credentials.
"""

import base64
import binascii
import hashlib
import logging
import threading
import time
from collections import OrderedDict

import yaml
from django.conf import settings

from . import vault as vault_crypto

logger = logging.getLogger(__name__)

SECRET_PASSWORD = "ssh:password"
SECRET_KEY_PASSPHRASE = "ssh:key-passphrase"
SECRET_FILE = "file"
VAULT_FILE_PREFIX = "vault://"

# allowed_groups entry that matches servers without a group
UNGROUPED = "ungrouped"

# The subset of SSHProfilesService.configDefaults.options this app relies on.
BASE_OPTIONS = {
    "host": None,
    "port": 22,
    "user": "root",
    "auth": None,
    "privateKeys": [],
    "jumpHost": None,
}
MAX_GROUP_DEPTH = 30

# Decrypted workspaces (credentials included), at most one per (user, config
# content, vault password), the most recently used CACHE_MAX_ENTRIES of them.
CACHE_MAX_ENTRIES = 32
_cache = OrderedDict()  # cache key -> {"at": timestamp, "value": workspace}
_cache_lock = threading.Lock()


class WorkspaceError(Exception):
    pass


class VaultPasswordError(WorkspaceError):
    """The synced config is encrypted and the vault password does not open it."""


def clear_cache():
    with _cache_lock:
        _cache.clear()


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _config_for_user(user):
    """Latest config of the user (prefers the active one)."""
    from tabby.app.models import Config

    qs = Config.objects.filter(user=user)
    if user.active_config_id:
        cfg = qs.filter(pk=user.active_config_id).first()
        if cfg:
            return cfg
    return qs.order_by("-modified_at").first()


# ------------------------------------------------------------------ groups


def build_groups(conf: dict) -> dict:
    groups = {}
    for g in conf.get("groups") or []:
        if isinstance(g, dict) and g.get("id"):
            groups[str(g["id"])] = g
    return groups


def group_chain(groups: dict, group_id) -> list:
    """Group dicts from the profile's own group up to the root, the same walk
    Tabby's isInGroup() does. Unknown ids (legacy plain-name groups) give []."""
    chain, seen = [], set()
    current = group_id
    while current and current in groups and current not in seen and len(chain) <= MAX_GROUP_DEPTH:
        chain.append(groups[current])
        seen.add(current)
        current = groups[current].get("parentGroupId")
    return chain


def _group_names(chain: list, group_id) -> list:
    """Group names from the root down to the profile's own group. A legacy
    plain-name group (no definition) is its own single name."""
    names = [str(g["name"]) for g in reversed(chain) if g.get("name")]
    if not names and group_id:
        names = [str(group_id)]
    return names


# ------------------------------------------------------------------ secrets


def find_secret(secrets: list, type_: str, key: dict):
    """Tabby's VaultService.keyMatches(): every field of the lookup key must
    be present with the same value in the stored key."""
    for s in secrets:
        if not isinstance(s, dict) or s.get("type") != type_:
            continue
        stored = s.get("key")
        if isinstance(stored, dict) and all(stored.get(k) == v for k, v in key.items()):
            return s
    return None


def lookup_password(secrets: list, user, host, port):
    """ssh:password keyed by {user, host, port}; Tabby falls back to a shared
    entry stored with an empty host."""
    if not user or not host:
        return None
    for key in ({"user": user, "host": host, "port": port}, {"user": user, "host": "", "port": port}):
        s = find_secret(secrets, SECRET_PASSWORD, key)
        if s is not None and s.get("value") is not None:
            return str(s["value"])
    return None


def _decode_file_secret(value: str) -> str:
    """A vault 'file' secret holds the file's bytes as base64 (Tabby's
    VaultFileProvider: addNewFile stores Buffer.toString('base64'),
    retrieveFile reads Buffer.from(value, 'base64')). Older configs and
    hand-written fixtures carry the PEM text as it is, so accept both."""
    if "-----BEGIN" in value:
        return value
    try:
        return base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return value


def resolve_keys(secrets: list, refs) -> tuple:
    """Returns ([{key, passphrase, id}], [unresolved refs])."""
    keys, unresolved = [], []
    for ref in refs or []:
        secret_id = None
        if isinstance(ref, str) and ref.strip():
            secret_id = ref.strip()
            if secret_id.startswith(VAULT_FILE_PREFIX):
                secret_id = secret_id[len(VAULT_FILE_PREFIX):]
        s = find_secret(secrets, SECRET_FILE, {"id": secret_id}) if secret_id else None
        if s is None or s.get("value") is None:
            unresolved.append(str(ref))
            continue
        passphrase = None
        ps = find_secret(secrets, SECRET_KEY_PASSPHRASE, {"hash": secret_id})
        if ps is not None and ps.get("value"):
            passphrase = str(ps["value"])
        keys.append({"key": _decode_file_secret(str(s["value"])), "passphrase": passphrase, "id": secret_id})
    return keys, unresolved


# ------------------------------------------------------------------ options / auth


def _merge_options(opts: dict, layer) -> None:
    layer = _as_dict(layer)
    for k in BASE_OPTIONS:
        if layer.get(k) is not None:
            opts[k] = layer[k]


def effective_options(profile: dict, groups: dict, global_defaults: dict) -> dict:
    """provider defaults <- global SSH defaults <- the profile's own group
    defaults <- the profile's options (Tabby's getProfileDefaults() order)."""
    opts = dict(BASE_OPTIONS)
    _merge_options(opts, global_defaults)
    own_group = groups.get(profile.get("group"))
    if own_group:
        _merge_options(opts, _as_dict(own_group.get("defaults")).get("ssh"))
    _merge_options(opts, profile.get("options"))
    try:
        opts["port"] = int(opts.get("port") or 22)
    except (TypeError, ValueError):
        opts["port"] = 22
    return opts


def auth_spec(opts: dict, secrets: list) -> dict:
    """Credentials and the auth methods to offer, following tabby-ssh's
    handleAuth(): an explicit options.auth restricts, null tries everything."""
    mode = opts.get("auth")
    password = lookup_password(secrets, opts.get("user"), opts.get("host"), opts.get("port"))
    keys, unresolved = resolve_keys(secrets, opts.get("privateKeys"))

    if mode == "agent":
        methods, password, keys = ["agent"], None, []
    elif mode == "publicKey":
        methods, password = ["publickey"], None
    elif mode == "password":
        methods, keys = ["password"], []
    elif mode == "keyboardInteractive":
        methods, keys = ["keyboard-interactive"], []
    else:
        methods = []
        if keys:
            methods.append("publickey")
        if password is not None:
            methods += ["password", "keyboard-interactive"]
        methods.append("agent")

    return {
        "mode": mode or "auto",
        "methods": methods,
        "password": password,
        "keys": keys,
        "unresolved_keys": len(unresolved),
    }


def auth_summary(spec: dict) -> dict:
    """Credential-free view of an auth spec, for tool output."""
    return {
        "mode": spec["mode"],
        "methods": spec["methods"],
        "has_password": spec["password"] is not None,
        "key_count": len(spec["keys"]),
        "unresolved_keys": spec["unresolved_keys"],
    }


# ------------------------------------------------------------------ server entries


def _server_entry(profile: dict, groups: dict, global_defaults: dict, secrets: list):
    opts = effective_options(profile, groups, global_defaults)
    if not opts.get("host"):
        return None  # nothing to connect to (empty profiles, quick-connect leftovers)
    group_id = profile.get("group") or None
    chain = group_chain(groups, group_id)
    names = _group_names(chain, group_id)
    spec = auth_spec(opts, secrets)
    return {
        "id": profile.get("id"),
        "name": str(profile.get("name") or profile.get("id") or opts["host"]),
        "group": names[-1] if names else "",
        "group_path": " / ".join(names),
        # group names from the root down to the profile's own group
        "group_path_parts": names,
        # every group this server belongs to, own group first
        "group_ids": [str(g["id"]) for g in chain] or ([str(group_id)] if group_id else []),
        "icon": profile.get("icon"),
        "color": profile.get("color"),
        "builtin": bool(profile.get("isBuiltin")),
        "host": str(opts["host"]),
        "port": opts["port"],
        "user": opts.get("user") or "root",
        "jump_host": bool(opts.get("jumpHost")),
        "auth": spec,
    }


def _build_servers(conf: dict, secrets: list) -> list:
    groups = build_groups(conf)
    global_defaults = _as_dict(_as_dict(conf.get("profileDefaults")).get("ssh"))
    blacklist = conf.get("profileBlacklist") or []
    servers = []
    for p in conf.get("profiles") or []:
        if not isinstance(p, dict) or p.get("type") != "ssh":
            continue
        if p.get("isTemplate") or p.get("id") in blacklist:
            continue
        entry = _server_entry(p, groups, global_defaults, secrets)
        if entry:
            servers.append(entry)
    servers.sort(key=lambda s: (s["group_path"].lower(), s["name"].lower()))
    return servers


# What list_servers shows of a server: an allowlist, so that whatever the
# internal entry gains later is not returned by accident.
PUBLIC_FIELDS = ("id", "name", "group", "group_path", "host", "port", "user", "jump_host")


def public_server(entry: dict) -> dict:
    out = {k: entry[k] for k in PUBLIC_FIELDS}
    out["auth"] = auth_summary(entry["auth"])
    return out


# ------------------------------------------------------------------ workspace


def _cache_key(user, content: str, password: str) -> str:
    return hashlib.sha256(
        b"|".join(
            [
                b"v3",
                str(user.pk).encode("ascii"),
                hashlib.sha256(content.encode("utf-8", "replace")).digest(),
                hashlib.sha256(password.encode("utf-8")).digest(),
            ]
        )
    ).hexdigest()


def _cache_get(key: str):
    with _cache_lock:
        entry = _cache.get(key)
        if entry is None:
            return None
        if time.time() - entry["at"] >= settings.MCP_CACHE_TTL:
            del _cache[key]
            return None
        _cache.move_to_end(key)
        return entry["value"]


def _cache_put(key: str, ws: dict) -> None:
    with _cache_lock:
        _cache[key] = {"at": time.time(), "value": ws}
        _cache.move_to_end(key)
        while len(_cache) > CACHE_MAX_ENTRIES:
            _cache.popitem(last=False)


def load_workspace(user, password: str) -> dict:
    """The user's current synced config, opened with their Tabby vault
    `password`.

    Returns {"servers": [...], "encrypted": bool, "config_name": str}.
    Server entries carry credentials: never return them to a client as-is,
    use public_server(). Raises WorkspaceError, VaultPasswordError among them."""
    cfg = _config_for_user(user)
    if not cfg:
        raise WorkspaceError("no synced config found for this user (sync Tabby first)")

    content = cfg.content or ""
    # keyed on the content itself, so a newly synced config is used immediately
    key = _cache_key(user, content, password)
    ws = _cache_get(key)
    if ws is None:
        ws = _parse_workspace(content, password)
        _cache_put(key, ws)

    out = dict(ws)
    out["config_name"] = cfg.name
    return out


def check_vault_password(user, password: str) -> None:
    """Raises WorkspaceError unless `password` opens the user's current synced
    config and that config is encrypted: Tabby only syncs SSH passwords and
    private keys in that mode, so nothing else is worth sealing for a client."""
    ws = load_workspace(user, password)
    if not ws["encrypted"]:
        raise WorkspaceError(
            f"the synced config of user '{user.username}' is not encrypted: "
            "turn on config encryption in Tabby and sync first"
        )


def _parse_workspace(content: str, pwd: str) -> dict:
    try:
        data = yaml.safe_load(content)
    except Exception as e:  # noqa: BLE001
        raise WorkspaceError(f"synced config is not valid YAML: {e}")
    if not isinstance(data, dict):
        raise WorkspaceError("unexpected synced config format (not a mapping)")

    notes = []
    if vault_crypto.is_encrypted_config(data):
        if not pwd:
            raise WorkspaceError(
                "synced config is encrypted: it can only be read with the user's "
                "Tabby vault password"
            )
        try:
            inner = vault_crypto.decrypt_stored_vault(data["vault"], pwd)
        except Exception as e:  # noqa: BLE001
            logger.warning("vault decryption failed: %s", e)
            raise VaultPasswordError("vault decryption failed: wrong Tabby vault password")
        conf = _as_dict(inner.get("config"))
        secrets = inner.get("secrets") or conf.get("secrets") or []
        encrypted = True
    else:
        conf = data
        secrets = data.get("secrets") or []
        encrypted = False
        notes.append(
            "synced config is not encrypted: Tabby stores SSH passwords and private "
            "keys in the desktop OS keychain in that mode, so they are not available here"
        )
    if not isinstance(secrets, list):
        secrets = []

    return {
        "servers": _build_servers(conf, secrets),
        "encrypted": encrypted,
        "notes": notes,
    }


# ------------------------------------------------------------------ selection / ACL


def normalize_allowed(allowed_groups) -> set:
    out = set()
    for g in allowed_groups or []:
        if isinstance(g, str) and g.strip():
            out.add(g.strip().lower())
    return out


def group_allowed(entry: dict, allowed: set) -> bool:
    if not entry["group_ids"] and not entry["group_path_parts"]:
        return UNGROUPED in allowed
    candidates = entry["group_ids"] + entry["group_path_parts"]
    return any(c.lower() in allowed for c in candidates)


def filter_servers(ws: dict, allowed_groups=None) -> list:
    if allowed_groups is None:
        return list(ws["servers"])
    allowed = normalize_allowed(allowed_groups)
    return [s for s in ws["servers"] if group_allowed(s, allowed)]


def _label(entry: dict) -> str:
    return f"{entry['group_path']} / {entry['name']} (id {entry['id']})" if entry["group_path"] else f"{entry['name']} (id {entry['id']})"


def _in_group(entry: dict, group_selector: str) -> bool:
    """The selector must be the end of the server's group path ('香港',
    '云服务器 / 香港') or its beginning ('云服务器', which like in Tabby
    covers the subgroups too). Group ids work in place of names."""
    wanted = [p.strip().lower() for p in group_selector.split("/") if p.strip()]
    depth = len(entry["group_path_parts"])
    if not wanted or len(wanted) > depth:
        return False
    for parts in (entry["group_path_parts"], entry["group_ids"][::-1]):
        parts = [p.lower() for p in parts]
        if wanted == parts[depth - len(wanted):] or wanted == parts[: len(wanted)]:
            return True
    return False


def resolve_server(ws: dict, selector: str) -> dict:
    """Find a server by id, by unique name, or by 'group/name'."""
    selector = (selector or "").strip()
    servers = ws["servers"]
    if not selector:
        raise WorkspaceError("server is required")

    for s in servers:
        if s["id"] == selector:
            return s

    candidates = []
    if "/" in selector:
        # a server whose name really contains a slash wins over reading it as group/name
        candidates = [s for s in servers if s["name"] == selector]
    if not candidates:
        candidates = [s for s in servers if s["name"].lower() == selector.lower()]
    if not candidates and "/" in selector:
        group_selector, _, name = selector.rpartition("/")
        lower = name.strip().lower()
        candidates = [s for s in servers if s["name"].lower() == lower and _in_group(s, group_selector)]

    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        listed = "; ".join(_label(s) for s in candidates[:20])
        raise WorkspaceError(f"'{selector}' matches several servers, use 'group/name' or the id: {listed}")

    names = ", ".join(sorted({s["name"] for s in servers})[:50]) or "(none)"
    raise WorkspaceError(f"server '{selector}' not found. Servers: {names}")
