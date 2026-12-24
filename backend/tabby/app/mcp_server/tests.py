"""Local tests for the tabby MCP server app.

All logic runs against synthetic configs — no network, no real servers.

The fixtures use Tabby's *real* on-disk layout (see profiles.py for the
sources): connection settings under profile.options, credentials as typed
vault secrets, and groups as id-referenced entries with nesting.
"""

import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
from unittest import mock

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, RequestFactory, override_settings

from tabby.app.mcp_server import profiles as profiles_mod
from tabby.app.mcp_server import secrets_store
from tabby.app.mcp_server import sshops
from tabby.app.mcp_server import vault as vault_mod
from tabby.app.mcp_server import views
from tabby.app.mcp_server.models import McpClient, McpPepper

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

ALL_HOSTS = ["auto-host", "key-host", "dup", "dup", "defaults-host", "pw-host", "loose-host", "legacy-host"]
NO_SECRETS = (PASSWORD_1, SHARED_PASSWORD, KEY2_PASSPHRASE, "PRIVATE KEY", "svc-pw", VAULT_PASSWORD)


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
        "keySalt": salt.hex(),
        "iv": iv.hex(),
    }
    return yaml.dump({"vault": stored, "encrypted": True, "configSync": {"configID": 1}}, allow_unicode=True)


def plaintext_yaml(conf: dict = None) -> str:
    return yaml.dump(conf or store(), allow_unicode=True)


@pytest.fixture(autouse=True)
def _reset_profile_cache():
    profiles_mod.clear_cache()
    yield
    profiles_mod.clear_cache()


@pytest.fixture
def user(django_user_model):
    return django_user_model.objects.create(username="admin")


def _add_config(user, content: str):
    from tabby.app.models import Config

    return Config.objects.create(user=user, name="test", content=content)


def _ws(user, password=VAULT_PASSWORD):
    return profiles_mod.load_workspace(user, password)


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


def test_vault_matches_tabbys_hex_encoding():
    """Tabby writes keySalt and iv as hex: the fixture has to use that, or the
    tests would pass on a decode the desktop app never produces."""
    stored = yaml.safe_load(vault_yaml())["vault"]
    assert len(bytes.fromhex(stored["keySalt"])) == 8
    assert len(bytes.fromhex(stored["iv"])) == 16
    assert len(base64.b64decode(stored["contents"])) % 16 == 0


def test_vault_rejects_a_base64_salt_like_tabbys_field_format():
    stored = dict(yaml.safe_load(vault_yaml())["vault"])
    stored["keySalt"] = base64.b64encode(bytes.fromhex(stored["keySalt"])).decode()
    with pytest.raises(ValueError, match="hex"):
        vault_mod.decrypt_stored_vault(stored, VAULT_PASSWORD)


# ---------------------------------------------------------------- workspace (encrypted)


@pytest.mark.django_db
def test_encrypted_real_layout(user):
    _add_config(user, vault_yaml())
    ws = _ws(user)
    assert ws["encrypted"] is True
    assert sorted(s["name"] for s in ws["servers"]) == sorted(ALL_HOSTS)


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


def test_file_secret_value_is_base64_like_tabbys_vault():
    """Tabby's VaultFileProvider stores a 'file' secret with Buffer.toString('base64')
    and reads it back with Buffer.from(value, 'base64'). The key has to come out
    as PEM text, or OpenSSH is handed a base64 blob and refuses it (libcrypto)."""
    b64_secrets = [
        dict(s, value=base64.b64encode(s["value"].encode()).decode()) if s["type"] == "file" else s
        for s in SECRETS
    ]
    keys, unresolved = profiles_mod.resolve_keys(b64_secrets, ["vault://" + K1, K2])
    assert unresolved == []
    assert keys[0]["key"] == KEY1_PEM and keys[0]["passphrase"] is None
    assert keys[1]["key"] == KEY2_PEM and keys[1]["passphrase"] == KEY2_PASSPHRASE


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


# ---------------------------------------------------------------- workspace (plaintext, errors)


@pytest.mark.django_db
def test_plaintext_layout_uses_top_level_secrets(user):
    _add_config(user, plaintext_yaml())
    ws = profiles_mod.load_workspace(user, "")
    assert ws["encrypted"] is False
    pw = next(s for s in ws["servers"] if s["id"] == ID_PW)
    assert pw["auth"]["password"] == PASSWORD_1
    assert any("not encrypted" in n for n in ws["notes"])


@pytest.mark.django_db
def test_no_config(user):
    with pytest.raises(profiles_mod.WorkspaceError, match="no synced config"):
        profiles_mod.load_workspace(user, VAULT_PASSWORD)


@pytest.mark.django_db
def test_encrypted_needs_the_vault_password(user):
    _add_config(user, vault_yaml())
    with pytest.raises(profiles_mod.WorkspaceError, match="vault password"):
        profiles_mod.load_workspace(user, "")


@pytest.mark.django_db
def test_encrypted_wrong_password(user):
    _add_config(user, vault_yaml())
    with pytest.raises(profiles_mod.VaultPasswordError, match="wrong Tabby vault password"):
        profiles_mod.load_workspace(user, "nope")


@pytest.mark.django_db
def test_invalid_yaml(user):
    _add_config(user, "profiles: [unclosed")
    with pytest.raises(profiles_mod.WorkspaceError, match="not valid YAML"):
        profiles_mod.load_workspace(user, VAULT_PASSWORD)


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
    with override_settings(MCP_CACHE_TTL=3600):
        ws = profiles_mod.load_workspace(user, VAULT_PASSWORD)
    assert "brand-new" in {s["name"] for s in ws["servers"]}


@pytest.mark.django_db
def test_check_vault_password(user):
    _add_config(user, vault_yaml())
    profiles_mod.check_vault_password(user, VAULT_PASSWORD)  # fine
    with pytest.raises(profiles_mod.VaultPasswordError):
        profiles_mod.check_vault_password(user, "nope")


@pytest.mark.django_db
def test_check_vault_password_refuses_an_unencrypted_config(user):
    _add_config(user, plaintext_yaml())
    with pytest.raises(profiles_mod.WorkspaceError, match="'admin' is not encrypted"):
        profiles_mod.check_vault_password(user, "anything")


# ---------------------------------------------------------------- workspace cache


def _counting_parse(parses):
    """A stand-in for _parse_workspace that records what it was asked to parse."""

    def counting(content, password):
        parses.append(password)
        return parse(content, password)

    parse = profiles_mod._parse_workspace
    return counting


@pytest.mark.django_db
def test_cache_tells_users_contents_and_passwords_apart(user):
    other = type(user).objects.create(username="other")
    cfg = _add_config(user, vault_yaml())
    _add_config(other, vault_yaml())  # the same content, another user
    parses = []

    with override_settings(MCP_CACHE_TTL=3600), mock.patch.object(profiles_mod, "_parse_workspace", _counting_parse(parses)):
        for _ in range(2):
            profiles_mod.load_workspace(user, VAULT_PASSWORD)
        assert len(parses) == 1  # the second call is served from the cache
        profiles_mod.load_workspace(other, VAULT_PASSWORD)
        assert len(parses) == 2  # ...but not across users
        with pytest.raises(profiles_mod.VaultPasswordError):
            profiles_mod.load_workspace(user, "nope")
        with pytest.raises(profiles_mod.VaultPasswordError):
            profiles_mod.load_workspace(user, "nope")
        assert len(parses) == 4  # a failure is not cached either
        profiles_mod.load_workspace(user, VAULT_PASSWORD)
        assert len(parses) == 4
        cfg.content = vault_yaml(password="changed-vault-password")
        cfg.save()
        profiles_mod.load_workspace(user, "changed-vault-password")
        assert len(parses) == 5  # a resync is picked up at once


@pytest.mark.django_db
def test_cache_honours_the_ttl_and_its_size(user):
    cfg = _add_config(user, vault_yaml())
    parses = []

    with override_settings(MCP_CACHE_TTL=3600), mock.patch.object(profiles_mod, "_parse_workspace", _counting_parse(parses)):
        profiles_mod.load_workspace(user, VAULT_PASSWORD)
        profiles_mod.load_workspace(user, VAULT_PASSWORD)
        assert len(parses) == 1
        with override_settings(MCP_CACHE_TTL=0):
            profiles_mod.load_workspace(user, VAULT_PASSWORD)
        assert len(parses) == 2  # the TTL setting still applies
        key = profiles_mod._cache_key(user, cfg.content, VAULT_PASSWORD)
        profiles_mod._cache[key]["at"] -= 7200
        profiles_mod.load_workspace(user, VAULT_PASSWORD)
        assert len(parses) == 3  # so does expiry

        for i in range(profiles_mod.CACHE_MAX_ENTRIES + 5):
            profiles_mod._cache_put("key-%d" % i, {"servers": []})
        assert len(profiles_mod._cache) == profiles_mod.CACHE_MAX_ENTRIES
        assert "key-0" not in profiles_mod._cache and "key-36" in profiles_mod._cache  # the oldest go first
        profiles_mod._cache_put("old", {"servers": []})
        for i in range(profiles_mod.CACHE_MAX_ENTRIES - 1):
            profiles_mod._cache_put("fill-%d" % i, {"servers": []})
        profiles_mod._cache_get("old")  # a hit keeps an entry
        profiles_mod._cache_put("new", {"servers": []})
        assert "old" in profiles_mod._cache and "fill-0" not in profiles_mod._cache and "new" in profiles_mod._cache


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
    assert names(None) == sorted(ALL_HOSTS)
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
        for secret in NO_SECRETS:
            assert secret not in public
    summary = profiles_mod.public_server(_by_name(_ws(user), "auto-host"))["auth"]
    assert summary == {
        "mode": "auto",
        "methods": ["publickey", "password", "keyboard-interactive", "agent"],
        "has_password": True,
        "key_count": 1,
        "unresolved_keys": 0,
    }


@pytest.mark.django_db
def test_public_server_is_an_allowlist(user):
    _add_config(user, vault_yaml())
    pw = profiles_mod.public_server(_by_name(_ws(user), "pw-host"))
    assert set(pw) == {"id", "name", "group", "group_path", "host", "port", "user", "jump_host", "auth"}
    assert (pw["id"], pw["name"], pw["host"], pw["port"]) == (ID_PW, "pw-host", "192.0.2.10", 22)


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


# ---------------------------------------------------------------- output limits


def test_max_bytes_limit():
    assert sshops.max_bytes_limit(None) == 30720
    assert sshops.max_bytes_limit("4096") == 4096
    assert sshops.max_bytes_limit(10**9) == 262144  # never more than the hard cap
    for nonsense in ("abc", 0, -5, [], float("nan")):
        assert sshops.max_bytes_limit(nonsense) == 30720


def test_captured_keeps_the_head_and_counts_the_rest():
    kept = sshops.Captured(5)
    kept.drain(io.BytesIO(b"abcdefghij"))
    assert kept.data == b"abcde" and kept.total == 10 and kept.truncated
    assert kept.text() == "abcde"

    whole = sshops.Captured(16)
    whole.drain(io.BytesIO(b"abcdefghij"))
    assert whole.data == b"abcdefghij" and whole.total == 10 and not whole.truncated

    exact = sshops.Captured(4)
    exact.drain(io.BytesIO(b"abcd"))
    assert exact.data == b"abcd" and not exact.truncated

    unlimited = sshops.Captured(None)
    unlimited.drain(io.BytesIO(b"abcdefghij"))
    assert unlimited.data == b"abcdefghij" and not unlimited.truncated


def test_captured_reads_in_chunks():
    """A stream longer than one chunk is drained until its end."""
    kept = sshops.Captured(10)
    with mock.patch.object(sshops, "CHUNK", 4):
        kept.drain(io.BytesIO(b"x" * 15))
    assert kept.data == b"x" * 10 and kept.total == 15


def test_utf8_prefix_cut_inside_a_character():
    """A cut inside a multi-byte character must not turn text into binary."""
    data = "中文输出".encode("utf-8")  # 3 bytes per character
    assert sshops._utf8(data[:4], cut=True) == "中"
    assert sshops._utf8(data[:4], cut=False) is None  # a whole file ending like that is not text
    assert sshops._utf8(data, cut=True) == "中文输出"
    assert sshops._utf8(b"\x80\x81\x82", cut=True) is None  # binary is binary, wherever it is cut
    assert sshops._utf8(b"abc\xff", cut=True) is None
    assert sshops._utf8(b"", cut=True) == ""
    # 4-byte characters: an emoji cut after 2 bytes leaves the text before it
    emoji = "a\U0001f600".encode("utf-8")
    assert sshops._utf8(emoji[:3], cut=True) == "a"


def _ran(out=b"", err=b"", code=0, out_total=None, err_total=None):
    """What a mocked _run returns: (exit code, stdout, stderr)."""
    return code, sshops.Captured(None, out, out_total), sshops.Captured(None, err, err_total)


def _printed(out=b"", err=b"", code=0):
    """A _run stand-in that behaves as if the command had written `out` to
    stdout and `err` to stderr: whatever limits it is given are honoured."""

    def run(args, env, timeout, stdin_data=None, stdout_limit=sshops.DEFAULT_MAX_BYTES, stderr_limit=sshops.DEFAULT_MAX_BYTES):
        streams = []
        for limit, data in ((stdout_limit, out), (stderr_limit, err)):
            stream = sshops.Captured(limit)
            stream.drain(io.BytesIO(data))
            streams.append(stream)
        return code, streams[0], streams[1]

    return run


def _agent_server():
    return _entry(profiles_mod.auth_spec({"auth": "agent", "user": "r", "host": "h", "port": 22}, []))


def test_fallback_to_direct_only_on_relay_failure():
    server = _agent_server()
    with override_settings(MCP_CONNECT_MODE="auto", MCP_GATEWAY_URL="ws://gw:9000"):
        relay_down = _ran(err=b"tabby-relay: gateway error: connection-failed", code=255)
        with mock.patch.object(sshops, "_run", side_effect=[relay_down, _ran(b"ok\n")]) as run:
            result = sshops.ssh_exec(server, "id")
    assert run.call_count == 2
    assert result == {**result, "via": "direct", "stdout": "ok\n", "exit_code": 0, "truncated": False}

    with override_settings(MCP_CONNECT_MODE="auto", MCP_GATEWAY_URL="ws://gw:9000"):
        # a host that rejects us is not a relay problem: no second attempt
        with mock.patch.object(sshops, "_run", return_value=_ran(err=b"Permission denied (publickey).", code=255)) as run:
            result = sshops.ssh_exec(server, "id")
    assert result["via"] == "gateway" and run.call_count == 1


def test_ssh_exec_output_is_cut_at_max_bytes():
    server = _agent_server()
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", side_effect=_printed(b"x" * 100, b"y" * 60)) as run:
        result = sshops.ssh_exec(server, "id", max_bytes=10)
        default = sshops.ssh_exec(server, "id")
    assert result["stdout"] == "x" * 10 and result["stderr"] == "y" * 10
    assert result["truncated"] is True and result["stdout_bytes"] == 100 and result["stderr_bytes"] == 60
    assert "max_bytes=10" in result["note"] and "262144" in result["note"]
    assert default["stdout"] == "x" * 100 and default["truncated"] is False
    assert "note" not in default and "stdout_bytes" not in default
    assert run.call_args_list[0][0][4:] == (10, 10)
    assert run.call_args_list[1][0][4:] == (30720, 30720)  # the default

    # more than the hard cap counts as the cap
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", side_effect=_printed()) as run:
        sshops.ssh_exec(server, "id", max_bytes=10**12)
    assert run.call_args[0][4:] == (262144, 262144)


def test_ssh_exec_cut_keeps_whole_characters():
    server = _agent_server()
    cut = _ran(out="汉字汉字".encode("utf-8")[:7], out_total=999)
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", return_value=cut):
        result = sshops.ssh_exec(server, "id")
    assert result["stdout"] == "汉字" and result["truncated"] is True


def test_ssh_read_file_limits_and_reports():
    server = _agent_server()
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", side_effect=_printed(b"hello world")) as run:
        whole = sshops.ssh_read_file(server, "/etc/hostname")
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", side_effect=_printed(b"hello world" * 1000)) as run:
        cut = sshops.ssh_read_file(server, "/etc/hostname", max_bytes=100)
    binary_prefix = b"\xff\xfe" + bytes(range(256)) * 4
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", side_effect=_printed(binary_prefix)):
        binary = sshops.ssh_read_file(server, "/bin/true", max_bytes=16)
    assert whole == {
        "path": "/etc/hostname",
        "size": 11,
        "encoding": "text",
        "content": "hello world",
        "truncated": False,
        "via": "direct",
        "duration_ms": whole["duration_ms"],
    }
    assert cut["truncated"] is True and cut["size"] == 11000 and cut["content"] == ("hello world" * 100)[:100]
    assert "11000" in cut["note"] and "max_bytes=100" in cut["note"]
    assert run.call_args[0][4:] == (100, 30720)  # the limit applies to the file, stderr keeps the default
    assert binary["encoding"] == "base64" and base64.b64decode(binary["content"]) == binary_prefix[:16]
    assert binary["truncated"] is True and binary["size"] == len(binary_prefix)


def test_ssh_read_file_cut_inside_a_character_stays_text():
    server = _agent_server()
    cut = _ran(out="配置文件".encode("utf-8")[:7], out_total=100)
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", return_value=cut):
        result = sshops.ssh_read_file(server, "/etc/conf")
    assert result["encoding"] == "text" and result["content"] == "配置"


def test_missing_binary_is_reported():
    server = _entry(profiles_mod.auth_spec({"auth": "password", "user": "a", "host": "h", "port": 22},
                                           [{"type": "ssh:password", "key": {"user": "a", "host": "h", "port": 22}, "value": "p"}]))
    with override_settings(MCP_CONNECT_MODE="direct"):
        with mock.patch.object(sshops.subprocess, "Popen", side_effect=FileNotFoundError()):
            with pytest.raises(sshops.SshError, match="'sshpass' is not installed"):
                sshops.ssh_exec(server, "id")


def test_timeout_kills_and_reports():
    server = _agent_server()
    proc = mock.Mock()
    proc.pid = 4242  # os.killpg (Linux) needs a real pid
    proc.stdout = mock.Mock(read=mock.Mock(return_value=b""))
    proc.stderr = mock.Mock(read=mock.Mock(return_value=b""))
    proc.wait.side_effect = [sshop_timeout(), 0]
    with override_settings(MCP_CONNECT_MODE="direct"):
        with mock.patch.object(sshops.subprocess, "Popen", return_value=proc):
            with pytest.raises(sshops.SshError, match="timed out after 1s"):
                sshops.ssh_exec(server, "id", 1)
    assert proc.wait.call_count == 2


def sshop_timeout():
    return subprocess.TimeoutExpired(cmd="ssh", timeout=1)


# ---- _run against real processes (the Python interpreter is always there)


def _python(code, **kwargs):
    return sshops._run([sys.executable, "-c", code], dict(os.environ), 30, **kwargs)


def test_run_drains_a_huge_output_without_keeping_it():
    code, out, err = _python(
        "import sys; sys.stdout.write('x' * 3000000); sys.stderr.write('e' * 2000000)",
        stdout_limit=1000,
        stderr_limit=500,
    )
    assert code == 0
    assert out.data == b"x" * 1000 and out.total == 3000000 and out.truncated
    assert err.data == b"e" * 500 and err.total == 2000000 and err.truncated


def test_run_feeds_stdin_and_separates_the_streams():
    payload = os.urandom(1024 * 1024)
    code, out, err = _python(
        "import sys; d = sys.stdin.buffer.read(); sys.stdout.buffer.write(d[::-1]); sys.stderr.write('warn' * 10)",
        stdin_data=payload,
        stdout_limit=None,
    )
    assert code == 0 and out.data == payload[::-1] and not out.truncated
    assert err.data == b"warn" * 10


def test_run_survives_a_command_that_ignores_its_input():
    """A command that exits before reading stdin must not block the writer."""
    code, out, err = _python("import sys; sys.stdout.buffer.write(b'bye\\n')", stdin_data=b"x" * (4 * 1024 * 1024))
    assert code == 0 and out.data == b"bye\n"


def test_run_reports_a_nonzero_exit():
    code, out, err = _python("import sys; sys.exit(3)")
    assert code == 3 and out.data == b"" and err.data == b""


# ---------------------------------------------------------------- secrets store


@pytest.mark.django_db
def test_token_is_stored_as_a_hash_and_opens_its_own_record(user):
    _add_config(user, vault_yaml())
    token = secrets_store.issue(McpClient(name="zcode", user=user), VAULT_PASSWORD)
    client = McpClient.objects.get(name="zcode")
    assert re.fullmatch(r"[0-9a-f]{64}", token)
    assert client.token_hash == hashlib.sha256(token.encode()).hexdigest()
    assert token not in repr(client.__dict__) and VAULT_PASSWORD not in repr(client.__dict__)
    assert client.vault_nonce and client.vault_blob and len(bytes(client.vault_nonce)) == 12
    assert secrets_store.unlock(client, token) == VAULT_PASSWORD
    assert secrets_store.token_matches(client, token) and not secrets_store.token_matches(client, token[::-1])


@pytest.mark.django_db
def test_unlock_needs_the_token_and_the_pepper(user):
    _add_config(user, vault_yaml())
    token = secrets_store.issue(McpClient(name="zcode", user=user), VAULT_PASSWORD)
    client = McpClient.objects.get(name="zcode")
    with pytest.raises(secrets_store.SecretError, match="cannot be decrypted"):
        secrets_store.unlock(client, "f" * 64)
    McpPepper.objects.all().delete()
    with pytest.raises(secrets_store.SecretError, match="pepper is missing"):
        secrets_store.unlock(client, token)


@pytest.mark.django_db
def test_the_pepper_is_created_once_and_only_for_writing(user):
    assert secrets_store.load_pepper() is None
    assert McpPepper.objects.count() == 0
    pepper = secrets_store.ensure_pepper()
    assert len(pepper) == 32 and secrets_store.ensure_pepper() == pepper
    assert secrets_store.load_pepper() == pepper and McpPepper.objects.count() == 1


@pytest.mark.django_db
def test_records_are_sealed_with_a_fresh_nonce(user):
    _add_config(user, vault_yaml())
    first = secrets_store.issue(McpClient(name="one", user=user), VAULT_PASSWORD)
    second = secrets_store.issue(McpClient(name="two", user=user), VAULT_PASSWORD)
    one, two = McpClient.objects.get(name="one"), McpClient.objects.get(name="two")
    assert first != second and one.token_hash != two.token_hash
    assert bytes(one.vault_nonce) != bytes(two.vault_nonce) and bytes(one.vault_blob) != bytes(two.vault_blob)
    # what is stored does not contain the password, whatever key is tried on it
    assert VAULT_PASSWORD.encode() not in bytes(one.vault_blob)


@pytest.mark.django_db
def test_issue_refuses_a_vault_password_that_does_not_work(user):
    _add_config(user, vault_yaml())
    with pytest.raises(profiles_mod.VaultPasswordError):
        secrets_store.issue(McpClient(name="zcode", user=user), "nope")
    assert McpClient.objects.count() == 0 and McpPepper.objects.count() == 0


@pytest.mark.django_db
def test_issue_refuses_an_unencrypted_or_missing_config(user):
    with pytest.raises(profiles_mod.WorkspaceError, match="no synced config"):
        secrets_store.issue(McpClient(name="zcode", user=user), VAULT_PASSWORD)
    _add_config(user, plaintext_yaml())
    with pytest.raises(profiles_mod.WorkspaceError, match="not encrypted"):
        secrets_store.issue(McpClient(name="zcode", user=user), VAULT_PASSWORD)
    assert McpClient.objects.count() == 0


# ---------------------------------------------------------------- management commands


def _cli(*args, stdin=""):
    out = io.StringIO()
    with mock.patch("sys.stdin", io.StringIO(stdin)):
        call_command(*args, stdout=out)
    return out.getvalue()


def _cli_error(*args, stdin=""):
    with mock.patch("sys.stdin", io.StringIO(stdin)), pytest.raises(CommandError) as e:
        call_command(*args, stdout=io.StringIO())
    return str(e.value)


def _token_of(output: str) -> str:
    (token,) = re.findall(r"^token: ([0-9a-f]{64})$", output, flags=re.MULTILINE)
    return token


def _prints_a_token(output: str) -> bool:
    return re.search(r"^token: [0-9a-f]{64}$", output, flags=re.MULTILINE) is not None


@pytest.mark.django_db
def test_create_prints_the_token_once(user):
    _add_config(user, vault_yaml())
    output = _cli("create_mcp_client", "zcode", stdin=VAULT_PASSWORD + "\n")
    token = _token_of(output)
    client = McpClient.objects.get(name="zcode")
    assert client.user == user and client.enabled and client.allowed_groups is None
    assert secrets_store.token_matches(client, token) and secrets_store.unlock(client, token) == VAULT_PASSWORD
    assert output.count(token) == 1 and VAULT_PASSWORD not in output
    assert "no MCP clients" not in _cli("list_mcp_clients")
    assert not _prints_a_token(_cli("list_mcp_clients"))  # never again


@pytest.mark.django_db
def test_create_takes_groups_and_note(user):
    _add_config(user, vault_yaml())
    _cli("create_mcp_client", "home", "--groups", "本地, 云服务器", "--note", "the home agent", stdin=VAULT_PASSWORD + "\n")
    client = McpClient.objects.get(name="home")
    assert client.allowed_groups == ["本地", "云服务器"] and client.note == "the home agent"
    listing = _cli("list_mcp_clients")
    for expected in ("home", "admin", "enabled", "本地, 云服务器", "the home agent"):
        assert expected in listing


@pytest.mark.django_db
def test_create_refuses_a_wrong_vault_password(user):
    _add_config(user, vault_yaml())
    message = _cli_error("create_mcp_client", "zcode", stdin="not-the-vault-password\n")
    assert "no MCP client was created" in message and "wrong Tabby vault password" in message
    assert "not-the-vault-password" not in message  # the attempt is not echoed
    assert McpClient.objects.count() == 0 and McpPepper.objects.count() == 0


@pytest.mark.django_db
def test_create_needs_a_password_on_stdin(user):
    _add_config(user, vault_yaml())
    assert "stdin ended before the vault password line" in _cli_error("create_mcp_client", "zcode")
    assert "vault password is empty" in _cli_error("create_mcp_client", "zcode", stdin="\n")
    assert McpClient.objects.count() == 0


@pytest.mark.django_db
def test_create_refuses_an_unencrypted_config(user):
    _add_config(user, plaintext_yaml())
    assert "not encrypted" in _cli_error("create_mcp_client", "zcode", stdin=VAULT_PASSWORD + "\n")
    assert McpClient.objects.count() == 0


@pytest.mark.django_db
def test_same_name_updates_without_a_password(user):
    _add_config(user, vault_yaml())
    token = _token_of(_cli("create_mcp_client", "home", "--groups", "本地", stdin=VAULT_PASSWORD + "\n"))
    output = _cli("create_mcp_client", "home", "--note", "changed my mind")  # no password on stdin
    client = McpClient.objects.get(name="home")
    assert secrets_store.token_matches(client, token)  # the token is unchanged
    assert client.note == "changed my mind" and client.allowed_groups == ["本地"]  # a left-out option keeps its value
    assert "existing token" in output and "One name is one token" in output and not _prints_a_token(output)
    _cli("create_mcp_client", "home", "--groups", "", "--disable")
    client.refresh_from_db()
    assert client.allowed_groups is None and not client.enabled
    _cli("create_mcp_client", "home")  # without --disable the client is enabled again
    client.refresh_from_db()
    assert client.enabled


@pytest.mark.django_db
def test_reencrypt_keeps_the_token_and_makes_it_work_again(user):
    cfg = _add_config(user, vault_yaml())
    token = _token_of(_cli("create_mcp_client", "home", stdin=VAULT_PASSWORD + "\n"))
    cfg.content = vault_yaml(password="brand-new-vault-password")
    cfg.save()
    text, is_err = _call(Client(), token, "list_servers", {})
    assert is_err and "create_mcp_client 'home' --reencrypt" in text and "brand-new" not in text and token not in text

    output = _cli("create_mcp_client", "home", "--reencrypt", stdin="brand-new-vault-password\r\n" + token + "\n")
    client = McpClient.objects.get(name="home")
    assert secrets_store.token_matches(client, token) and secrets_store.unlock(client, token) == "brand-new-vault-password"
    assert "same token" in output and not _prints_a_token(output) and "brand-new" not in output
    data, is_err = _call(Client(), token, "list_servers", {})
    assert not is_err and data["total"] == 8


@pytest.mark.django_db
def test_reencrypt_refuses_a_wrong_token_or_password(user):
    _add_config(user, vault_yaml())
    token = _token_of(_cli("create_mcp_client", "home", stdin=VAULT_PASSWORD + "\n"))
    before = list(McpClient.objects.values_list("token_hash", "vault_nonce", "vault_blob"))
    message = _cli_error("create_mcp_client", "home", "--reencrypt", stdin="x\n" + "f" * 64 + "\n")
    assert "not the token" in message
    message = _cli_error("create_mcp_client", "home", "--reencrypt", stdin="nope\n" + token + "\n")
    assert "left as it was" in message
    assert list(McpClient.objects.values_list("token_hash", "vault_nonce", "vault_blob")) == before


@pytest.mark.django_db
def test_rotate_invalidates_the_old_token(user):
    _add_config(user, vault_yaml())
    old = _token_of(_cli("create_mcp_client", "home", stdin=VAULT_PASSWORD + "\n"))
    output = _cli("create_mcp_client", "home", "--rotate", stdin=VAULT_PASSWORD + "\n")
    new = _token_of(output)
    assert new != old and "old token stopped working" in output
    assert _post(Client(), _rpc("tools/list"), token=old).status_code == 401
    assert _post(Client(), _rpc("tools/list"), token=new).status_code == 200


@pytest.mark.django_db
def test_rotate_and_reencrypt_need_an_existing_client(user):
    _add_config(user, vault_yaml())
    assert "no MCP client named" in _cli_error("create_mcp_client", "ghost", "--rotate", stdin=VAULT_PASSWORD + "\n")
    assert "no MCP client named" in _cli_error("create_mcp_client", "ghost", "--reencrypt", stdin="\n\n")
    assert McpClient.objects.count() == 0


@pytest.mark.django_db
def test_the_user_is_obvious_only_when_there_is_one(user):
    _add_config(user, vault_yaml())
    other = type(user).objects.create(username="other")
    _add_config(other, vault_yaml())
    message = _cli_error("create_mcp_client", "b", stdin=VAULT_PASSWORD + "\n")
    assert "several users" in message and "admin" in message and "other" in message
    _cli("create_mcp_client", "a", "--user", "admin", stdin=VAULT_PASSWORD + "\n")
    _cli("create_mcp_client", "b", "--user", "Other", stdin=VAULT_PASSWORD + "\n")
    assert [c.user.username for c in McpClient.objects.order_by("name")] == ["admin", "other"]
    assert "no user named" in _cli_error("create_mcp_client", "c", "--user", "nobody", stdin=VAULT_PASSWORD + "\n")


@pytest.mark.django_db
def test_an_existing_client_keeps_its_user(user):
    _add_config(user, vault_yaml())
    type(user).objects.create(username="other")  # so that --user is not redundant
    _cli("create_mcp_client", "a", "--user", "admin", stdin=VAULT_PASSWORD + "\n")
    for extra in ([], ["--rotate"]):
        message = _cli_error("create_mcp_client", "a", "--user", "other", *extra, stdin=VAULT_PASSWORD + "\n")
        assert "delete and recreate" in message
    assert McpClient.objects.get(name="a").user == user


@pytest.mark.django_db
def test_a_disabled_user_gets_no_client(user):
    user.is_active = False
    user.save()
    _add_config(user, vault_yaml())
    assert "no active user" in _cli_error("create_mcp_client", "a", stdin=VAULT_PASSWORD + "\n")
    assert "is disabled" in _cli_error("create_mcp_client", "a", "--user", "admin", stdin=VAULT_PASSWORD + "\n")


@pytest.mark.django_db
def test_delete_removes_the_client_and_its_token(user):
    _add_config(user, vault_yaml())
    token = _token_of(_cli("create_mcp_client", "home", stdin=VAULT_PASSWORD + "\n"))
    assert "refusing to delete" in _cli_error("delete_mcp_client", "home")  # no terminal, no --yes
    assert "no MCP client named" in _cli_error("delete_mcp_client", "ghost", "--yes")
    assert "deleted" in _cli("delete_mcp_client", "home", "--yes")
    assert not McpClient.objects.filter(name="home").exists() and McpPepper.objects.count() == 1  # the pepper stays
    assert _post(Client(), _rpc("tools/list"), token=token).status_code == 401


class _Terminal(io.StringIO):
    """stdin as a terminal: the commands may ask questions on it."""

    def isatty(self):
        return True


@pytest.mark.django_db
def test_delete_asks_before_deleting_on_a_terminal(user):
    _add_config(user, vault_yaml())
    _cli("create_mcp_client", "home", stdin=VAULT_PASSWORD + "\n")
    for answer, expected in (("n", "aborted"), ("", "aborted"), ("y", "deleted")):
        with mock.patch("sys.stdin", _Terminal()), mock.patch("builtins.input", return_value=answer) as ask:
            output = io.StringIO()
            call_command("delete_mcp_client", "home", stdout=output)
        assert expected in output.getvalue()
        assert "Delete MCP client 'home'?" in ask.call_args[0][0]
    assert not McpClient.objects.filter(name="home").exists()


# ---------------------------------------------------------------- MCP endpoint helpers


def _rpc(method, params=None, id=1):
    body = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        body["params"] = params
    if id is not None:
        body["id"] = id
    return body


def _post(client, body, token=None):
    kwargs = {"content_type": "application/json"}
    if token:
        kwargs["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    return client.post("/mcp", json.dumps(body), **kwargs)


def _call(client, token, name, arguments):
    """Returns (data, is_error); data is the parsed JSON payload, or the raw
    message for tool errors."""
    result = _post(client, _rpc("tools/call", {"name": name, "arguments": arguments}), token=token).json()["result"]
    text = result["content"][0]["text"]
    is_error = result.get("isError", False)
    return (text if is_error else json.loads(text)), is_error


def _client(user, name="tester", groups=None, password=VAULT_PASSWORD):
    """A client with a working token; the token is kept as `client.token`."""
    client = McpClient(name=name, user=user, allowed_groups=groups)
    client.token = secrets_store.issue(client, password)
    return client


# ---------------------------------------------------------------- MCP endpoint


@pytest.mark.django_db
def test_endpoint_requires_auth(user):
    _add_config(user, vault_yaml())
    r = _post(Client(), _rpc("tools/list"))
    assert r.status_code == 401
    r = _post(Client(), _rpc("tools/list"), token="bogus")
    assert r.status_code == 401 and r.json()["error"]["code"] == -32001


@pytest.mark.django_db
def test_sync_token_does_not_open_mcp(user):
    _add_config(user, vault_yaml())
    c = _client(user)
    for token in (user.config_sync_token, user.config_sync_token.upper(), "f" * 64):
        r = _post(Client(), _rpc("tools/call", {"name": "list_servers", "arguments": {}}), token=token)
        assert r.status_code == 401 and r.json()["error"]["message"] == "invalid MCP client token"
    assert _post(Client(), _rpc("tools/list"), token=c.token).status_code == 200


@pytest.mark.django_db
def test_authentication_ignores_the_request_user(user):
    """A sync token in the request logs that user in (TokenMiddleware); an
    MCP token always acts for the user it was issued for."""
    _add_config(user, vault_yaml())
    c = _client(user)
    other = type(user).objects.create(username="other")
    request = RequestFactory().post("/mcp", HTTP_AUTHORIZATION=f"Bearer {c.token}")
    request.user = other
    found_user, found_client, vault_password = views._authenticate(request)
    assert found_user == user and found_client == c and vault_password == VAULT_PASSWORD


@pytest.mark.django_db
def test_a_disabled_client_or_user_is_rejected(user):
    _add_config(user, vault_yaml())
    c = _client(user)
    c.enabled = False
    c.save()
    r = _post(Client(), _rpc("tools/list"), token=c.token)
    assert r.status_code == 401 and r.json()["error"]["message"] == "invalid MCP client token"
    c.enabled = True
    c.save()
    user.is_active = False
    user.save()
    r = _post(Client(), _rpc("tools/list"), token=c.token)
    assert r.status_code == 401 and "disabled" in r.json()["error"]["message"]


@pytest.mark.django_db
def test_an_unreadable_vault_password_asks_to_reencrypt(user):
    _add_config(user, vault_yaml())
    c = _client(user)
    c.vault_blob = b"damaged" * 4
    c.save()
    r = _post(Client(), _rpc("tools/list"), token=c.token)
    assert r.status_code == 403
    error = r.json()["error"]
    assert error["code"] == -32002 and "create_mcp_client 'tester' --reencrypt" in error["message"]
    for secret in (VAULT_PASSWORD, c.token):
        assert secret not in r.content.decode()


@pytest.mark.django_db
def test_endpoint_get_405(user):
    assert Client().get("/mcp").status_code == 405


@pytest.mark.django_db
def test_endpoint_notification_202(user):
    _add_config(user, vault_yaml())
    c = _client(user)
    r = _post(Client(), {"jsonrpc": "2.0", "method": "notifications/initialized"}, token=c.token)
    assert r.status_code == 202


@pytest.mark.django_db
def test_initialize_and_tools_list(user):
    _add_config(user, vault_yaml())
    c = _client(user)
    r = _post(Client(), _rpc("initialize", {"protocolVersion": "2024-11-05"}), token=c.token)
    result = r.json()["result"]
    assert result["protocolVersion"] == "2024-11-05"
    assert result["serverInfo"]["name"] == "tabby-web-mcp"
    assert "tools" in result["capabilities"]

    r = _post(Client(), _rpc("tools/list"), token=c.token)
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    assert set(tools) == {"list_servers", "ssh_exec", "sftp_read", "sftp_write"}
    for t in tools.values():
        assert "inputSchema" in t
    for name in ("ssh_exec", "sftp_read"):
        assert "max_bytes" in tools[name]["inputSchema"]["properties"]
    assert "max_bytes" not in tools["sftp_write"]["inputSchema"]["properties"]


@pytest.mark.django_db
def test_list_servers_unrestricted(user):
    _add_config(user, vault_yaml())
    c = _client(user, "all")  # allowed_groups None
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
    for secret in NO_SECRETS:
        assert secret not in text


@pytest.mark.django_db
def test_list_servers_leaves_out_presentation_fields(user):
    _add_config(user, vault_yaml())
    data, is_err = _call(Client(), _client(user).token, "list_servers", {})
    assert not is_err
    for s in data["servers"]:
        assert set(s) == {"id", "name", "group", "group_path", "host", "port", "user", "jump_host", "auth"}


@pytest.mark.django_db
def test_list_servers_group_filtered(user):
    _add_config(user, vault_yaml())
    c = _client(user, "home-only", ["本地"])
    data, is_err = _call(Client(), c.token, "list_servers", {})
    assert not is_err
    assert data["total"] == 3
    assert {s["group"] for s in data["servers"]} == {"本地"}
    assert data["restricted_to_groups"] == ["本地"]

    # by group id, and a parent group covering its subgroup
    by_id = _call(Client(), _client(user, "by-id", [G_SUB]).token, "list_servers", {})[0]
    assert sorted(s["name"] for s in by_id["servers"]) == ["dup", "key-host"]
    nested = _call(Client(), _client(user, "nested", ["云服务器"]).token, "list_servers", {})[0]
    assert sorted(s["name"] for s in nested["servers"]) == ["auto-host", "dup", "key-host"]


@pytest.mark.django_db
def test_a_client_sees_its_own_users_servers(user):
    other = type(user).objects.create(username="other")
    _add_config(user, vault_yaml())
    conf = store()
    conf["profiles"] = [p for p in conf["profiles"] if p["id"] in (ID_KEY, ID_AUTO)]
    _add_config(other, vault_yaml(conf))
    mine = _call(Client(), _client(user, "mine").token, "list_servers", {})[0]
    theirs = _client(other, "theirs")
    assert len(mine["servers"]) == 8
    assert sorted(s["name"] for s in _call(Client(), theirs.token, "list_servers", {})[0]["servers"]) == ["auto-host", "key-host"]
    # the token of one user is of no use on another user's vault password
    conf = store()
    _add_config(other, vault_yaml(conf, password="someone-elses-vault"))
    text, is_err = _call(Client(), theirs.token, "list_servers", {})
    assert is_err and "--reencrypt" in text


@pytest.mark.django_db
def test_ssh_exec_denied_for_other_group(user):
    _add_config(user, vault_yaml())
    c = _client(user, "home-only", ["本地"])
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run") as run:
        text, is_err = _call(Client(), c.token, "ssh_exec", {"server": "key-host", "command": "id"})
    assert is_err and "not in this client's allowed groups" in text and "云服务器 / 香港" in text
    run.assert_not_called()


@pytest.mark.django_db
def test_ssh_exec_uses_resolved_real_layout(user):
    _add_config(user, vault_yaml())
    c = _client(user)
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", return_value=_ran(b"uid=1001(gyf) gid=1001(gyf)\n")) as run:
        data, is_err = _call(Client(), c.token, "ssh_exec", {"server": "pw-host", "command": "id"})
    assert not is_err and data["exit_code"] == 0 and "uid=1001(gyf)" in data["stdout"]
    args = run.call_args[0][0]
    assert args[0:2] == ["sshpass", "-e"]
    assert args[args.index("--") + 1] == "gyf@192.0.2.10"


@pytest.mark.django_db
def test_ssh_exec_group_name_selector(user):
    _add_config(user, vault_yaml())
    c = _client(user, "sub-only", ["香港"])
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", return_value=_ran()) as run:
        _, is_err = _call(Client(), c.token, "ssh_exec", {"server": "香港/dup", "command": "id"})
    assert not is_err
    assert run.call_args[0][0][-2] == "root@192.0.2.80"


@pytest.mark.django_db
def test_ssh_exec_errors_before_any_connection(user):
    _add_config(user, vault_yaml())
    c = _client(user)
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
    c = _client(user)
    with override_settings(MCP_CONNECT_MODE="auto", MCP_GATEWAY_URL="ws://gw:9000"), mock.patch.object(
        sshops, "_run", return_value=_ran(err=b"Permission denied (password).\n", code=255)
    ) as run:
        # the host rejected the login: that is the command's result, not a relay
        # failure, so it is neither an error nor retried over a direct connection
        data, is_err = _call(Client(), c.token, "ssh_exec", {"server": "pw-host", "command": "id"})
    assert not is_err
    assert data["exit_code"] == 255 and "Permission denied" in data["stderr"]
    assert data["via"] == "gateway" and run.call_count == 1


@pytest.mark.django_db
def test_max_bytes_reaches_the_ssh_layer(user):
    _add_config(user, vault_yaml())
    c = _client(user)
    with override_settings(MCP_CONNECT_MODE="direct"), mock.patch.object(sshops, "_run", side_effect=_printed(b"0123456789")):
        data, _ = _call(Client(), c.token, "ssh_exec", {"server": "pw-host", "command": "id", "max_bytes": 6})
        assert data["stdout"] == "012345" and data["truncated"] is True and data["stdout_bytes"] == 10
        assert "max_bytes=6" in data["note"]
        data, _ = _call(Client(), c.token, "sftp_read", {"server": "pw-host", "path": "x", "max_bytes": "8"})
        assert data["content"] == "01234567" and data["truncated"] is True and data["size"] == 10
        assert "max_bytes=8" in data["note"]
        data, _ = _call(Client(), c.token, "sftp_read", {"server": "pw-host", "path": "x"})
        assert data["content"] == "0123456789" and data["truncated"] is False and "note" not in data


@pytest.mark.django_db
def test_changed_vault_password_is_a_tool_error_with_a_hint(user):
    cfg = _add_config(user, vault_yaml())
    c = _client(user)
    cfg.content = vault_yaml(password="rotated-in-tabby")
    cfg.save()
    text, is_err = _call(Client(), c.token, "list_servers", {})
    assert is_err and "wrong Tabby vault password" in text and "create_mcp_client 'tester' --reencrypt" in text
    assert "rotated-in-tabby" not in text and VAULT_PASSWORD not in text and c.token not in text
    # methods that do not read the config keep working
    assert _post(Client(), _rpc("tools/list"), token=c.token).status_code == 200


@pytest.mark.django_db
def test_workspace_errors_surface_as_tool_errors(user):
    cfg = _add_config(user, vault_yaml())
    token = _client(user).token
    cfg.content = "profiles: [unclosed"
    cfg.save()
    text, is_err = _call(Client(), token, "list_servers", {})
    assert is_err and "not valid YAML" in text and "--reencrypt" not in text
    cfg.delete()
    text, is_err = _call(Client(), token, "list_servers", {})
    assert is_err and "no synced config found" in text


@pytest.mark.django_db
def test_unknown_method(user):
    _add_config(user, vault_yaml())
    c = _client(user)
    r = _post(Client(), _rpc("bogus/method"), token=c.token)
    assert r.json()["error"]["code"] == -32601


@pytest.mark.django_db
def test_admin_shows_no_secrets(user):
    from django.contrib import admin

    model_admin = admin.site._registry[McpClient]
    request = RequestFactory().get("/admin/")
    request.user = mock.Mock()  # a superuser
    shown = set(model_admin.get_fields(request))
    assert shown == {"name", "user", "note", "allowed_groups", "enabled", "created_at", "modified_at"}
    assert set(model_admin.list_display) == {"name", "note", "user", "enabled", "allowed_groups", "created_at"}
