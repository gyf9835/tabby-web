"""Local tests for the tabby MCP server app.

All logic runs against synthetic configs — no network, no real servers.

The fixtures use Tabby's *real* on-disk layout (see profiles.py for the
sources): connection settings under profile.options, credentials as typed
vault secrets, and groups as id-referenced entries with nesting.
"""

import base64
import hashlib
import json
import os
import shutil
import subprocess
from unittest import mock

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from django.test import Client, override_settings

from tabby.app.mcp_server import profiles as profiles_mod
from tabby.app.mcp_server import sshops
from tabby.app.mcp_server import vault as vault_mod
from tabby.app.mcp_server.models import McpClient

# ---------------------------------------------------------------- fixtures

G_ROOT = "06e8d6a4-a7f1-4d53-a4ad-baed5cb74bdf"  # 云服务器
G_SUB = "11111111-1111-1111-1111-111111111111"  # 香港, nested in 云服务器
G_HOME = "7e5a6761-d54f-4517-a708-e0dbb6b53157"  # 本地
K1 = "aaaaaaaa-1111-1111-1111-111111111111"
K2 = "bbbbbbbb-2222-2222-2222-222222222222"

ID_PW = "ssh:custom:pw-host:" + "1" * 8
ID_KEY = "ssh:custom:key-host:" + "2" * 8
ID_AUTO = "ssh:custom:auto-host:" + "3" * 8
ID_LEGACY = "ssh:custom:legacy-host:" + "4" * 8
ID_DEFAULTS = "ssh:custom:defaults-host:" + "5" * 8
ID_UNGROUPED = "ssh:custom:loose-host:" + "6" * 8
ID_DUP_HOME = "ssh:custom:dup1:" + "7" * 8
ID_DUP_SUB = "ssh:custom:dup2:" + "8" * 8

PASSWORD_1 = "p@ss-1"
SHARED_PASSWORD = "shared-pw"
KEY2_PASSPHRASE = "key-pass-2"
VAULT_PASSWORD = "hunter2"


def _ed25519_pem(passphrase=None) -> str:
    key = ed25519.Ed25519PrivateKey.generate()
    encryption = (
        serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, encryption
    ).decode()


KEY1_PEM = _ed25519_pem()
KEY2_PEM = _ed25519_pem(KEY2_PASSPHRASE)

GROUPS = [
    {"id": G_ROOT, "name": "云服务器"},
    {"id": G_SUB, "name": "香港", "parentGroupId": G_ROOT},
    {"id": G_HOME, "name": "本地", "defaults": {"ssh": {"user": "svc", "auth": "password"}}},
]

PROFILES = [
    {  # password auth, new-style group
        "id": ID_PW,
        "type": "ssh",
        "name": "pw-host",
        "group": G_HOME,
        "icon": "fas fa-server",
        "color": "#0275d8",
        "options": {"host": "192.0.2.10", "port": 22, "user": "gyf", "auth": "password"},
    },
    {  # public key in a nested group, non-default port, jump host configured
        "id": ID_KEY,
        "type": "ssh",
        "name": "key-host",
        "group": G_SUB,
        "options": {
            "host": "192.0.2.20",
            "port": 2222,
            "user": "root",
            "auth": "publicKey",
            "privateKeys": ["vault://" + K1],
            "jumpHost": ID_PW,
        },
    },
    {  # auth unset: everything available is tried; locked key + shared (host-less) password
        "id": ID_AUTO,
        "type": "ssh",
        "name": "auto-host",
        "group": G_ROOT,
        "options": {"host": "192.0.2.30", "user": "ops", "privateKeys": [K2]},
    },
    {  # older Tabby: profile.group is the plain group name
        "id": ID_LEGACY,
        "type": "ssh",
        "name": "legacy-host",
        "group": "旧分组",
        "options": {"host": "192.0.2.40", "user": "root", "auth": "agent"},
    },
    {  # user and auth inherited from the group defaults
        "id": ID_DEFAULTS,
        "type": "ssh",
        "name": "defaults-host",
        "group": G_HOME,
        "options": {"host": "192.0.2.50"},
    },
    {  # no group at all
        "id": ID_UNGROUPED,
        "type": "ssh",
        "name": "loose-host",
        "options": {"host": "192.0.2.60", "auth": "agent"},
    },
    # the same name in two groups
    {"id": ID_DUP_HOME, "type": "ssh", "name": "dup", "group": G_HOME, "options": {"host": "192.0.2.70", "auth": "agent"}},
    {"id": ID_DUP_SUB, "type": "ssh", "name": "dup", "group": G_SUB, "options": {"host": "192.0.2.80", "auth": "agent"}},
    # ignored: template, blacklisted, no host, not ssh
    {"id": "ssh:template", "type": "ssh", "name": "SSH connection", "isTemplate": True, "options": {"host": ""}},
    {"id": "ssh:custom:hidden-host:0", "type": "ssh", "name": "hidden-host", "options": {"host": "192.0.2.90", "auth": "agent"}},
    {"id": "ssh:custom:empty-host:0", "type": "ssh", "name": "empty-host", "options": {"host": ""}},
    {"id": "local:default", "type": "local", "name": "local shell"},
]

SECRETS = [
    {"type": "ssh:password", "key": {"user": "gyf", "host": "192.0.2.10", "port": 22}, "value": PASSWORD_1},
    {"type": "ssh:password", "key": {"user": "ops", "host": "", "port": 22}, "value": SHARED_PASSWORD},
    {"type": "ssh:password", "key": {"user": "svc", "host": "192.0.2.50", "port": 22}, "value": "svc-pw"},
    {"type": "file", "key": {"id": K1, "description": "key for key-host"}, "value": KEY1_PEM},
    {"type": "file", "key": {"id": K2, "description": "locked key"}, "value": KEY2_PEM},
    {"type": "ssh:key-passphrase", "key": {"hash": K2}, "value": KEY2_PASSPHRASE},
]


def store() -> dict:
    """A Tabby config store in its real (unencrypted) layout."""
    return {
        "profiles": json.loads(json.dumps(PROFILES)),
        "groups": json.loads(json.dumps(GROUPS)),
        "profileDefaults": {},
        "profileBlacklist": ["ssh:custom:hidden-host:0"],
        "secrets": json.loads(json.dumps(SECRETS)),
    }


def vault_yaml(conf: dict = None, password: str = VAULT_PASSWORD) -> str:
    """The same store as Tabby writes it with encryption enabled."""
    conf = conf or store()
    payload = {"config": {k: v for k, v in conf.items() if k != "secrets"}, "secrets": conf["secrets"]}

    salt, iv = os.urandom(8), os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, 100000, dklen=32)
    padder = PKCS7(128).padder()
    padded = padder.update(json.dumps(payload).encode()) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    stored = {
        "version": 1,
        "contents": base64.b64encode(encryptor.update(padded) + encryptor.finalize()).decode(),
        "keySalt": base64.b64encode(salt).decode(),
        "iv": base64.b64encode(iv).decode(),
    }
    return yaml.dump({"vault": stored, "encrypted": True, "configSync": {"configID": 1}}, allow_unicode=True)


def plaintext_yaml(conf: dict = None) -> str:
    return yaml.dump(conf or store(), allow_unicode=True)


@pytest.fixture(autouse=True)
def _reset_profile_cache():
    profiles_mod._cache.update({"key": None, "at": 0.0, "value": None})
    yield
    profiles_mod._cache.update({"key": None, "at": 0.0, "value": None})


@pytest.fixture
def user(django_user_model):
    return django_user_model.objects.create(username="admin")


def _add_config(user, content: str):
    from tabby.app.models import Config

    return Config.objects.create(user=user, name="test", content=content)


def _ws(user):
    with override_settings(MCP_VAULT_PASSWORD=VAULT_PASSWORD):
        return profiles_mod.load_workspace(user)


def _by_name(ws, name):
    return {s["name"]: s for s in ws["servers"]}[name]


# ---------------------------------------------------------------- vault


def test_vault_roundtrip():
    stored = yaml.safe_load(vault_yaml())["vault"]
    out = vault_mod.decrypt_stored_vault(stored, VAULT_PASSWORD)
    assert out["config"]["profiles"][0]["name"] == "pw-host"
    assert out["secrets"][0]["type"] == "ssh:password"


def test_vault_wrong_password_raises():
    stored = yaml.safe_load(vault_yaml())["vault"]
    with pytest.raises(Exception):
        vault_mod.decrypt_stored_vault(stored, "wrong")


def test_is_encrypted_config():
    assert vault_mod.is_encrypted_config(yaml.safe_load(vault_yaml()))
    assert not vault_mod.is_encrypted_config(store())


# ---------------------------------------------------------------- workspace (encrypted)


@pytest.mark.django_db
def test_encrypted_real_layout(user):
    _add_config(user, vault_yaml())
    ws = _ws(user)
    assert ws["encrypted"] is True
    assert sorted(s["name"] for s in ws["servers"]) == sorted(
        ["auto-host", "key-host", "dup", "dup", "defaults-host", "pw-host", "loose-host", "legacy-host"]
    )


@pytest.mark.django_db
def test_server_names_and_group_paths(user):
    _add_config(user, vault_yaml())
    ws = _ws(user)
    paths = {}
    for s in ws["servers"]:
        paths.setdefault(s["name"], []).append(s["group_path"])
    assert paths == {
        "auto-host": ["云服务器"],
        "key-host": ["云服务器 / 香港"],
        "dup": ["云服务器 / 香港", "本地"],
        "defaults-host": ["本地"],
        "pw-host": ["本地"],
        "loose-host": [""],
        "legacy-host": ["旧分组"],
    }
    key = _by_name(ws, "key-host")
    assert key["icon"] is None and (key["host"], key["port"], key["user"]) == ("192.0.2.20", 2222, "root")
    assert key["jump_host"] is True
    pw = _by_name(ws, "pw-host")
    assert (pw["icon"], pw["color"], pw["id"]) == ("fas fa-server", "#0275d8", ID_PW)


@pytest.mark.django_db
def test_group_ids_cover_ancestors(user):
    _add_config(user, vault_yaml())
    key = next(s for s in _ws(user)["servers"] if s["id"] == ID_KEY)
    assert key["group_ids"] == [G_SUB, G_ROOT]
    assert key["group_path_parts"] == ["云服务器", "香港"]
    legacy = next(s for s in _ws(user)["servers"] if s["id"] == ID_LEGACY)
    assert legacy["group_ids"] == ["旧分组"] and legacy["group_path_parts"] == ["旧分组"]


@pytest.mark.django_db
def test_effective_options_from_group_defaults(user):
    _add_config(user, vault_yaml())
    d = next(s for s in _ws(user)["servers"] if s["id"] == ID_DEFAULTS)
    assert d["user"] == "svc"
    assert d["auth"]["mode"] == "password"
    assert d["auth"]["password"] == "svc-pw"
    # explicit profile values win over the group default
    pw = next(s for s in _ws(user)["servers"] if s["id"] == ID_PW)
    assert pw["user"] == "gyf"


@pytest.mark.django_db
def test_effective_options_from_global_defaults(user):
    conf = store()
    conf["profileDefaults"] = {"ssh": {"user": "global-user"}}
    for p in conf["profiles"]:
        if p["id"] == ID_UNGROUPED:
            p["options"].pop("auth", None)
            p["options"]["user"] = None
    _add_config(user, vault_yaml(conf))
    loose = next(s for s in _ws(user)["servers"] if s["id"] == ID_UNGROUPED)
    assert loose["user"] == "global-user"


def test_password_lookup_exact_then_shared():
    assert profiles_mod.lookup_password(SECRETS, "gyf", "192.0.2.10", 22) == PASSWORD_1
    assert profiles_mod.lookup_password(SECRETS, "ops", "192.0.2.30", 22) == SHARED_PASSWORD
    assert profiles_mod.lookup_password(SECRETS, "nobody", "192.0.2.10", 22) is None
    assert profiles_mod.lookup_password(SECRETS, "gyf", "192.0.2.10", 2222) is None


def test_keys_resolved_with_passphrase():
    keys, unresolved = profiles_mod.resolve_keys(SECRETS, ["vault://" + K1, K2, "C:/keys/id_rsa"])
    assert unresolved == ["C:/keys/id_rsa"]
    assert [k["id"] for k in keys] == [K1, K2]
    assert keys[0]["key"] == KEY1_PEM and keys[0]["passphrase"] is None
    assert keys[1]["passphrase"] == KEY2_PASSPHRASE


def test_auth_modes():
    spec = profiles_mod.auth_spec({"auth": "password", "user": "gyf", "host": "192.0.2.10", "port": 22}, SECRETS)
    assert spec["methods"] == ["password"] and spec["password"] == PASSWORD_1 and spec["keys"] == []

    spec = profiles_mod.auth_spec(
        {"auth": "publicKey", "user": "root", "host": "192.0.2.20", "port": 2222, "privateKeys": ["vault://" + K1]},
        SECRETS,
    )
    assert spec["methods"] == ["publickey"] and len(spec["keys"]) == 1 and spec["password"] is None

    spec = profiles_mod.auth_spec({"auth": "agent", "user": "root", "host": "x", "port": 22}, SECRETS)
    assert spec["methods"] == ["agent"]

    spec = profiles_mod.auth_spec(
        {"auth": "keyboardInteractive", "user": "gyf", "host": "192.0.2.10", "port": 22}, SECRETS
    )
    assert spec["methods"] == ["keyboard-interactive"] and spec["password"] == PASSWORD_1

    # auth unset: keys, then password, then agent
    spec = profiles_mod.auth_spec({"auth": None, "user": "ops", "host": "192.0.2.30", "port": 22, "privateKeys": [K2]}, SECRETS)
    assert spec["methods"] == ["publickey", "password", "keyboard-interactive", "agent"]
    assert spec["mode"] == "auto"

    # nothing stored at all: agent only
    spec = profiles_mod.auth_spec({"auth": None, "user": "x", "host": "y", "port": 22}, [])
    assert spec["methods"] == ["agent"]

    spec = profiles_mod.auth_spec({"auth": None, "user": "a", "host": "b", "port": 22, "privateKeys": ["file:///tmp/k"]}, [])
    assert spec["methods"] == ["agent"] and spec["unresolved_keys"] == 1


@pytest.mark.django_db
def test_ignored_profiles(user):
    _add_config(user, vault_yaml())
    names = {s["name"] for s in _ws(user)["servers"]}
    assert not names & {"SSH connection", "hidden-host", "empty-host", "local shell"}


# ---------------------------------------------------------------- workspace (plaintext)


@pytest.mark.django_db
def test_plaintext_layout_uses_top_level_secrets(user):
    _add_config(user, plaintext_yaml())
    with override_settings(MCP_VAULT_PASSWORD=None):
        ws = profiles_mod.load_workspace(user)
    assert ws["encrypted"] is False
    pw = next(s for s in ws["servers"] if s["id"] == ID_PW)
    assert pw["auth"]["password"] == PASSWORD_1
    assert any("not encrypted" in n for n in ws["notes"])


@pytest.mark.django_db
def test_no_config(user):
    with pytest.raises(profiles_mod.WorkspaceError, match="no synced config"):
        profiles_mod.load_workspace(user)


@pytest.mark.django_db
def test_encrypted_without_password(user):
    _add_config(user, vault_yaml())
    with override_settings(MCP_VAULT_PASSWORD=None):
        with pytest.raises(profiles_mod.WorkspaceError, match="MCP_VAULT_PASSWORD"):
            profiles_mod.load_workspace(user)


@pytest.mark.django_db
def test_encrypted_wrong_password(user):
    _add_config(user, vault_yaml())
    with override_settings(MCP_VAULT_PASSWORD="nope"):
        with pytest.raises(profiles_mod.WorkspaceError, match="decryption failed"):
            profiles_mod.load_workspace(user)


@pytest.mark.django_db
def test_invalid_yaml(user):
    _add_config(user, "profiles: [unclosed")
    with pytest.raises(profiles_mod.WorkspaceError, match="not valid YAML"):
        profiles_mod.load_workspace(user)


@pytest.mark.django_db
def test_resync_is_immediate(user):
    cfg = _add_config(user, vault_yaml())
    assert len(_ws(user)["servers"]) == 8
    conf = store()
    conf["profiles"].append(
        {"id": "new", "type": "ssh", "name": "brand-new", "options": {"host": "192.0.2.99", "auth": "agent"}}
    )
    cfg.content = vault_yaml(conf)
    cfg.save()
    with override_settings(MCP_VAULT_PASSWORD=VAULT_PASSWORD, MCP_CACHE_TTL=3600):
        ws = profiles_mod.load_workspace(user)
    assert "brand-new" in {s["name"] for s in ws["servers"]}


# ---------------------------------------------------------------- ACL


def test_group_allowed_nested_and_legacy():
    entry = {
        "group_ids": [G_SUB, G_ROOT],
        "group_path_parts": ["云服务器", "香港"],
    }
    allowed = profiles_mod.normalize_allowed(["云服务器"])
    assert profiles_mod.group_allowed(entry, allowed)
    assert profiles_mod.group_allowed(entry, profiles_mod.normalize_allowed(["香港", "本地"]))
    assert not profiles_mod.group_allowed(entry, profiles_mod.normalize_allowed(["本地"]))
    assert profiles_mod.group_allowed(entry, profiles_mod.normalize_allowed([G_SUB]))
    assert not profiles_mod.group_allowed(entry, profiles_mod.normalize_allowed([]))
    assert not profiles_mod.group_allowed(entry, set())  # empty list = nothing


def test_group_allowed_ungrouped():
    entry = {"group_ids": [], "group_path_parts": []}
    assert profiles_mod.group_allowed(entry, profiles_mod.normalize_allowed(["Ungrouped"]))
    assert not profiles_mod.group_allowed(entry, profiles_mod.normalize_allowed(["云服务器"]))


def test_group_allowed_is_case_insensitive_and_trims():
    entry = {"group_ids": [], "group_path_parts": ["Prod"]}
    assert profiles_mod.group_allowed(entry, profiles_mod.normalize_allowed(["  prod "]))


@pytest.mark.django_db
def test_filter_servers(user):
    _add_config(user, vault_yaml())
    ws = _ws(user)
    names = lambda groups: sorted(s["name"] for s in profiles_mod.filter_servers(ws, groups))  # noqa: E731
    assert names(None) == sorted(
        ["auto-host", "key-host", "dup", "dup", "defaults-host", "pw-host", "loose-host", "legacy-host"]
    )
    assert names(["本地"]) == ["defaults-host", "dup", "pw-host"]
    assert names(["云服务器"]) == ["auto-host", "dup", "key-host"]  # includes the 香港 subgroup
    assert names(["香港"]) == ["dup", "key-host"]
    assert names(["旧分组"]) == ["legacy-host"]
    assert names(["ungrouped"]) == ["loose-host"]
    assert names([]) == []
    assert names(["no-such-group"]) == []


# ---------------------------------------------------------------- server selection


@pytest.mark.django_db
def test_resolve_server(user):
    _add_config(user, vault_yaml())
    ws = _ws(user)
    assert profiles_mod.resolve_server(ws, ID_KEY)["id"] == ID_KEY
    assert profiles_mod.resolve_server(ws, "pw-host")["id"] == ID_PW
    assert profiles_mod.resolve_server(ws, "PW-HOST")["id"] == ID_PW
    assert profiles_mod.resolve_server(ws, "香港/dup")["id"] == ID_DUP_SUB
    assert profiles_mod.resolve_server(ws, "本地 / dup")["id"] == ID_DUP_HOME
    assert profiles_mod.resolve_server(ws, G_SUB + "/dup")["id"] == ID_DUP_SUB
    assert profiles_mod.resolve_server(ws, "云服务器 / 香港 / dup")["id"] == ID_DUP_SUB
    # a parent group covers its subgroups
    assert profiles_mod.resolve_server(ws, "云服务器/dup")["id"] == ID_DUP_SUB
    assert profiles_mod.resolve_server(ws, "云服务器/key-host")["id"] == ID_KEY
    assert profiles_mod.resolve_server(ws, "云服务器 / key-host")["id"] == ID_KEY


@pytest.mark.django_db
def test_resolve_server_ambiguous(user):
    _add_config(user, vault_yaml())
    with pytest.raises(profiles_mod.WorkspaceError, match="matches several servers") as e:
        profiles_mod.resolve_server(_ws(user), "dup")
    assert "云服务器 / 香港 / dup" in str(e.value) and "本地 / dup" in str(e.value)


@pytest.mark.django_db
def test_resolve_server_not_found(user):
    _add_config(user, vault_yaml())
    with pytest.raises(profiles_mod.WorkspaceError, match="not found"):
        profiles_mod.resolve_server(_ws(user), "nope")
    with pytest.raises(profiles_mod.WorkspaceError, match="not found"):
        profiles_mod.resolve_server(_ws(user), "本地/nope")  # group given but no such server there
    with pytest.raises(profiles_mod.WorkspaceError, match="server is required"):
        profiles_mod.resolve_server(_ws(user), "  ")


@pytest.mark.django_db
def test_public_server_hides_credentials(user):
    _add_config(user, vault_yaml())
    for s in _ws(user)["servers"]:
        public = json.dumps(profiles_mod.public_server(s), ensure_ascii=False)
        for secret in (PASSWORD_1, SHARED_PASSWORD, KEY2_PASSPHRASE, "PRIVATE KEY", "svc-pw"):
            assert secret not in public
    summary = profiles_mod.public_server(_by_name(_ws(user), "auto-host"))["auth"]
    assert summary == {
        "mode": "auto",
        "methods": ["publickey", "password", "keyboard-interactive", "agent"],
        "has_password": True,
        "key_count": 1,
        "unresolved_keys": 0,
    }


# ---------------------------------------------------------------- ssh argv


def _entry(auth):
    return {
        "host": "192.0.2.10",
        "port": 22,
        "user": "gyf",
        "auth": auth,
    }


def _argv(auth, via="direct"):
    """Returns (args, env, key files as {path: content}); the temp key files
    are removed again."""
    args, env, keyfiles = sshops._ssh_argv(_entry(auth), via, remote_cmd="echo hi")
    assert args[0] in ("ssh", "sshpass")
    # env goes straight to the child process: strings only
    assert all(isinstance(v, str) for v in env.values())
    bodies = {path: open(path, newline="").read() for path in keyfiles}
    sshops._remove_files(keyfiles)
    assert not any(os.path.exists(f) for f in keyfiles)
    return args, env, bodies


def test_argv_password():
    args, env, _keys = _argv(profiles_mod.auth_spec({"auth": "password", "user": "gyf", "host": "192.0.2.10", "port": 22}, SECRETS))
    assert args[0:2] == ["sshpass", "-e"] and args[2] == "ssh"
    assert "PreferredAuthentications=password" in args
    assert args[-3:] == ["--", "gyf@192.0.2.10", "echo hi"]
    assert env["SSHPASS"] == PASSWORD_1
    assert PASSWORD_1 not in " ".join(args)  # never on the command line
    assert "-i" not in args


def test_argv_key():
    args, env, keys = _argv(
        profiles_mod.auth_spec(
            {"auth": "publicKey", "user": "root", "host": "h", "port": 22, "privateKeys": ["vault://" + K1]}, SECRETS
        )
    )
    assert args[0] == "ssh" and "IdentitiesOnly=yes" in args and "BatchMode=yes" in args
    assert list(keys.values()) == [KEY1_PEM]
    assert "SSHPASS" not in env


def test_argv_encrypted_key_is_unlocked():
    args, env, keys = _argv(
        profiles_mod.auth_spec({"auth": "publicKey", "user": "o", "host": "h", "port": 22, "privateKeys": [K2]}, SECRETS)
    )
    (body,) = keys.values()
    assert "ENCRYPTED" not in body and body != KEY2_PEM
    assert KEY2_PASSPHRASE not in " ".join(args)
    # the unlocked key must be loadable without a passphrase
    serialization.load_ssh_private_key(body.encode(), password=None)


def test_argv_crlf_keys_are_normalized():
    """Key files saved on Windows often have CRLF line endings."""
    crlf_secrets = [dict(s, value=s["value"].replace("\n", "\r\n")) if s["type"] == "file" else s for s in SECRETS]

    _args, _env, keys = _argv(
        profiles_mod.auth_spec({"auth": "publicKey", "user": "r", "host": "h", "port": 22, "privateKeys": ["vault://" + K1]}, crlf_secrets)
    )
    assert list(keys.values()) == [KEY1_PEM]

    _args, _env, keys = _argv(
        profiles_mod.auth_spec({"auth": "publicKey", "user": "o", "host": "h", "port": 22, "privateKeys": [K2]}, crlf_secrets)
    )
    (body,) = keys.values()
    assert "\r" not in body
    serialization.load_ssh_private_key(body.encode(), password=None)


def test_argv_key_without_final_newline():
    """Keys pasted into Tabby's vault usually have no final newline; OpenSSH
    cannot load those as they are."""
    stripped = [dict(s, value=s["value"].rstrip("\n")) if s["type"] == "file" else s for s in SECRETS]

    _args, _env, keys = _argv(
        profiles_mod.auth_spec({"auth": "publicKey", "user": "r", "host": "h", "port": 22, "privateKeys": ["vault://" + K1]}, stripped)
    )
    assert list(keys.values()) == [KEY1_PEM]

    _args, _env, keys = _argv(
        profiles_mod.auth_spec({"auth": "publicKey", "user": "o", "host": "h", "port": 22, "privateKeys": [K2]}, stripped)
    )
    (body,) = keys.values()
    assert body.endswith("-----END OPENSSH PRIVATE KEY-----\n")
    serialization.load_ssh_private_key(body.encode(), password=None)


def test_keys_handed_to_openssh_load():
    """What ssh itself accepts is the only thing that counts: the PKCS#8 PEM
    that cryptography writes by default is refused with "invalid format"."""
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        pytest.skip("ssh-keygen is not installed")
    for source, passphrase in ((KEY1_PEM, None), (KEY2_PEM, KEY2_PASSPHRASE)):
        files = []
        text = sshops._unlock_key(source, passphrase) if passphrase else source
        path = sshops._write_keyfile(text, files)
        try:
            out = subprocess.run([ssh_keygen, "-y", "-f", path], capture_output=True, text=True)
        finally:
            sshops._remove_files(files)
        assert out.returncode == 0, out.stderr
        key = serialization.load_ssh_private_key(source.encode(), password=passphrase.encode() if passphrase else None)
        expected = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        assert out.stdout.split()[:2] == expected.decode().split()[:2]


def test_unlock_older_pem_key():
    """Keys that predate OpenSSH's own format are PEM (PKCS#8 or OpenSSL's
    traditional encoding)."""
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw"),
    ).decode()
    assert "BEGIN OPENSSH PRIVATE KEY" not in pem

    body = sshops._unlock_key(pem, "pw")
    assert body.startswith("-----BEGIN OPENSSH PRIVATE KEY-----\n")
    restored = serialization.load_ssh_private_key(body.encode(), password=None)
    assert restored.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ) == key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    with pytest.raises(ValueError):
        sshops._unlock_key(pem, "not-the-passphrase")


def test_argv_auto_key_and_password():
    args, env, _keys = _argv(
        profiles_mod.auth_spec({"auth": None, "user": "ops", "host": "192.0.2.30", "port": 22, "privateKeys": [K2]}, SECRETS)
    )
    assert args[0:2] == ["sshpass", "-e"]
    assert "PreferredAuthentications=publickey,password,keyboard-interactive" in args
    assert "-i" in args and env["SSHPASS"] == SHARED_PASSWORD
    assert "BatchMode=yes" not in args


def test_argv_agent_only():
    args, env, _keys = _argv(profiles_mod.auth_spec({"auth": "agent", "user": "r", "host": "h", "port": 22}, SECRETS))
    assert args[0] == "ssh" and "BatchMode=yes" in args and "-i" not in args and "SSHPASS" not in env


def test_argv_keyboard_interactive_uses_password():
    args, env, _keys = _argv(
        profiles_mod.auth_spec({"auth": "keyboardInteractive", "user": "gyf", "host": "192.0.2.10", "port": 22}, SECRETS)
    )
    assert args[0] == "sshpass" and "PreferredAuthentications=keyboard-interactive" in args


@pytest.mark.parametrize(
    "opts, message",
    [
        ({"auth": "password", "user": "x", "host": "h", "port": 22}, "no password"),
        ({"auth": "publicKey", "user": "x", "host": "h", "port": 22}, "no private key"),
        ({"auth": "publicKey", "user": "x", "host": "h", "port": 22, "privateKeys": ["/path/id_rsa"]}, "not stored"),
    ],
)
def test_argv_clear_errors(opts, message):
    with pytest.raises(sshops.SshError, match=message):
        _argv(profiles_mod.auth_spec(opts, []))


def test_gateway_mode_adds_proxy_command_and_token():
    auth = profiles_mod.auth_spec({"auth": "agent", "user": "r", "host": "h.io", "port": 2222}, [])
    with override_settings(MCP_GATEWAY_URL="ws://gw:9000", MCP_GATEWAY_TOKEN="tok en\";x"):
        args, env, keyfiles = sshops._ssh_argv(dict(_entry(auth), host="h.io", port=2222, user="r"), "gateway")
        sshops._remove_files(keyfiles)
    proxy = next(a for a in args if a.startswith("ProxyCommand="))
    assert "relay.py" in proxy and proxy.endswith("h.io 2222")
    assert proxy.index("'tok en\";x'") < proxy.rindex("h.io")
    assert "2222" in args and args[-1] == "r@h.io"


def test_fallback_to_direct_only_on_relay_failure():
    server = _entry(profiles_mod.auth_spec({"auth": "agent", "user": "r", "host": "h", "port": 22}, []))
    with override_settings(MCP_CONNECT_MODE="auto", MCP_GATEWAY_URL="ws://gw:9000"):
        with mock.patch.object(sshops, "_run", return_value=(255, b"", b"tabby-relay: gateway error: connection-failed")) as run:
            run.side_effect = [(255, b"", b"tabby-relay: gateway error: connection-failed"), (0, b"ok\n", b"")]
            result = sshops.ssh_exec(server, "id")
    assert result == {**result, "via": "direct", "stdout": "ok\n", "exit_code": 0}

    with override_settings(MCP_CONNECT_MODE="auto", MCP_GATEWAY_URL="ws://gw:9000"):
        # a host that rejects us is not a relay problem: no second attempt
        with mock.patch.object(sshops, "_run", return_value=(255, b"", b"Permission denied (publickey).")) as run:
            result = sshops.ssh_exec(server, "id")
    assert result["via"] == "gateway" and run.call_count == 1


def test_missing_binary_is_reported():
    server = _entry(profiles_mod.auth_spec({"auth": "password", "user": "a", "host": "h", "port": 22},
                                           [{"type": "ssh:password", "key": {"user": "a", "host": "h", "port": 22}, "value": "p"}]))
    with override_settings(MCP_CONNECT_MODE="direct"):
        with mock.patch.object(sshops.subprocess, "Popen", side_effect=FileNotFoundError()):
            with pytest.raises(sshops.SshError, match="'sshpass' is not installed"):
                sshops.ssh_exec(server, "id")


def test_timeout_kills_and_reports():
    server = _entry(profiles_mod.auth_spec({"auth": "agent", "user": "a", "host": "h", "port": 22}, []))
    proc = mock.Mock()
    proc.pid = 4242  # os.killpg (Linux) needs a real pid
    proc.communicate.side_effect = [sshop_timeout(), (b"", b"")]
    with override_settings(MCP_CONNECT_MODE="direct"):
        with mock.patch.object(sshops.subprocess, "Popen", return_value=proc):
            with pytest.raises(sshops.SshError, match="timed out after 1s"):
                sshops.ssh_exec(server, "id", 1)
    assert proc.communicate.call_count == 2


def sshop_timeout():
    import subprocess

    return subprocess.TimeoutExpired(cmd="ssh", timeout=1)


# ---------------------------------------------------------------- MCP client model


@pytest.mark.django_db
def test_mcp_client_token_autogen():
    c = McpClient.objects.create(name="zcode")
    assert len(c.token) == 64  # token_hex(32)
    c2 = McpClient.objects.create(name="claude", allowed_groups=["home"])
    assert c2.allowed_groups == ["home"]


# ---------------------------------------------------------------- MCP endpoint helpers


def _rpc(method, params=None, id=1):
    body = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        body["params"] = params
    if id is not None:
        body["id"] = id
    return body


def _post(client, body, token=None, vault_password=VAULT_PASSWORD):
    kwargs = {"content_type": "application/json"}
    if token:
        kwargs["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    # the endpoint fixtures use the encrypted store; the test about a missing
    # password passes vault_password=None
    with override_settings(MCP_VAULT_PASSWORD=vault_password):
        return client.post("/mcp", json.dumps(body), **kwargs)


def _call(client, token, name, arguments):
    """Returns (data, is_error); data is the parsed JSON payload, or the raw
    message for tool errors."""
    result = _post(client, _rpc("tools/call", {"name": name, "arguments": arguments}), token=token).json()["result"]
    text = result["content"][0]["text"]
    is_error = result.get("isError", False)
    return (text if is_error else json.loads(text)), is_error


def _client(name="tester", groups=None):
    return McpClient.objects.create(name=name, allowed_groups=groups)


# ---------------------------------------------------------------- MCP endpoint


@pytest.mark.django_db
def test_endpoint_requires_auth(user):
    _add_config(user, vault_yaml())
    r = _post(Client(), _rpc("tools/list"))
    assert r.status_code == 401
    r = _post(Client(), _rpc("tools/list"), token="bogus")
    assert r.status_code == 401 and r.json()["error"]["code"] == -32001


@pytest.mark.django_db
def test_endpoint_get_405(user):
    assert Client().get("/mcp").status_code == 405


@pytest.mark.django_db
def test_endpoint_notification_202(user):
    c = _client()
    r = _post(Client(), {"jsonrpc": "2.0", "method": "notifications/initialized"}, token=c.token)
    assert r.status_code == 202


@pytest.mark.django_db
def test_initialize_and_tools_list(user):
    c = _client()
    r = _post(Client(), _rpc("initialize", {"protocolVersion": "2024-11-05"}), token=c.token)
    result = r.json()["result"]
    assert result["protocolVersion"] == "2024-11-05"
    assert result["serverInfo"]["name"] == "tabby-web-mcp"
    assert "tools" in result["capabilities"]

    r = _post(Client(), _rpc("tools/list"), token=c.token)
    tools = r.json()["result"]["tools"]
    assert {t["name"] for t in tools} == {"list_servers", "ssh_exec", "sftp_read", "sftp_write"}
    for t in tools:
        assert "inputSchema" in t


@pytest.mark.django_db
def test_list_servers_unrestricted(user):
    _add_config(user, vault_yaml())
    c = _client("all")  # allowed_groups None
    data, is_err = _call(Client(), c.token, "list_servers", {})
    assert not is_err
    assert data["total"] == 8
    assert data["restricted_to_groups"] is None
    assert {g["path"] for g in data["groups"]} == {"云服务器", "云服务器 / 香港", "本地", "", "旧分组"}
    assert "group_path_parts" not in data["servers"][0]
    pw = next(s for s in data["servers"] if s["name"] == "pw-host")
    assert pw["group"] == "本地" and pw["group_path"] == "本地"
    assert pw["auth"] == {
        "mode": "password",
        "methods": ["password"],
        "has_password": True,
        "key_count": 0,
        "unresolved_keys": 0,
    }
    text = json.dumps(data, ensure_ascii=False)
    for secret in (PASSWORD_1, SHARED_PASSWORD, KEY2_PASSPHRASE, "PRIVATE KEY", "svc-pw"):
        assert secret not in text


@pytest.mark.django_db
def test_list_servers_group_filtered(user):
    _add_config(user, vault_yaml())
    c = _client("home-only", ["本地"])
    data, is_err = _call(Client(), c.token, "list_servers", {})
    assert not is_err
    assert data["total"] == 3
    assert {s["group"] for s in data["servers"]} == {"本地"}
    assert data["restricted_to_groups"] == ["本地"]

    # by group id, and a parent group covering its subgroup
    by_id = _call(Client(), _client("by-id", [G_SUB]).token, "list_servers", {})[0]
    assert sorted(s["name"] for s in by_id["servers"]) == ["dup", "key-host"]
    nested = _call(Client(), _client("nested", ["云服务器"]).token, "list_servers", {})[0]
    assert sorted(s["name"] for s in nested["servers"]) == ["auto-host", "dup", "key-host"]


@pytest.mark.django_db
def test_ssh_exec_denied_for_other_group(user):
    _add_config(user, vault_yaml())
    c = _client("home-only", ["本地"])
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run") as run:
        text, is_err = _call(Client(), c.token, "ssh_exec", {"server": "key-host", "command": "id"})
    assert is_err and "not in this client's allowed groups" in text and "云服务器 / 香港" in text
    run.assert_not_called()


@pytest.mark.django_db
def test_ssh_exec_uses_resolved_real_layout(user):
    _add_config(user, vault_yaml())
    c = _client()
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(
        sshops, "_run", return_value=(0, b"uid=1001(gyf) gid=1001(gyf)\n", b"")
    ) as run:
        data, is_err = _call(Client(), c.token, "ssh_exec", {"server": "pw-host", "command": "id"})
    assert not is_err and data["exit_code"] == 0 and "uid=1001(gyf)" in data["stdout"]
    args = run.call_args[0][0]
    assert args[0:2] == ["sshpass", "-e"]
    assert args[args.index("--") + 1] == "gyf@192.0.2.10"


@pytest.mark.django_db
def test_ssh_exec_group_name_selector(user):
    _add_config(user, vault_yaml())
    c = _client("sub-only", ["香港"])
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(
        sshops, "_run", return_value=(0, b"", b"")
    ) as run:
        _, is_err = _call(Client(), c.token, "ssh_exec", {"server": "香港/dup", "command": "id"})
    assert not is_err
    assert run.call_args[0][0][-2] == "root@192.0.2.80"


@pytest.mark.django_db
def test_ssh_exec_errors_before_any_connection(user):
    _add_config(user, vault_yaml())
    c = _client()
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run") as run:
        text, is_err = _call(Client(), c.token, "ssh_exec", {"server": "nope", "command": "x"})
        assert is_err and "not found" in text and "pw-host" in text
        text, is_err = _call(Client(), c.token, "ssh_exec", {"server": "dup", "command": "x"})
        assert is_err and "matches several servers" in text
        text, is_err = _call(Client(), c.token, "ssh_exec", {"server": "pw-host", "command": ""})
        assert is_err and "command is required" in text
    run.assert_not_called()


@pytest.mark.django_db
def test_ssh_exec_reports_ssh_failure(user):
    _add_config(user, vault_yaml())
    c = _client()
    with override_settings(MCP_CONNECT_MODE="auto", MCP_GATEWAY_URL="ws://gw:9000"), mock.patch.object(
        sshops, "_run", return_value=(255, b"", b"Permission denied (password).\n")
    ) as run:
        # the host rejected the login: that is the command's result, not a relay
        # failure, so it is neither an error nor retried over a direct connection
        data, is_err = _call(Client(), c.token, "ssh_exec", {"server": "pw-host", "command": "id"})
    assert not is_err
    assert data["exit_code"] == 255 and "Permission denied" in data["stderr"]
    assert data["via"] == "gateway" and run.call_count == 1


@pytest.mark.django_db
def test_sync_token_has_full_access(user):
    _add_config(user, plaintext_yaml())
    r = _post(Client(), _rpc("tools/call", {"name": "list_servers", "arguments": {}}), token=user.config_sync_token)
    data = json.loads(r.json()["result"]["content"][0]["text"])
    assert data["total"] == 8


@pytest.mark.django_db
def test_unknown_method(user):
    _client()
    r = _post(Client(), _rpc("bogus/method"), token=McpClient.objects.first().token)
    assert r.json()["error"]["code"] == -32601


@pytest.mark.django_db
def test_workspace_error_surfaces_as_tool_error(user):
    _add_config(user, vault_yaml())  # encrypted, no password set
    c = _client()
    r = _post(
        Client(),
        _rpc("tools/call", {"name": "list_servers", "arguments": {}}),
        token=c.token,
        vault_password=None,
    )
    result = r.json()["result"]
    assert result["isError"] and "MCP_VAULT_PASSWORD" in result["content"][0]["text"]
