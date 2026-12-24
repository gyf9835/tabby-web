"""Seed a smoke-test tabby-web container with a synthetic encrypted config.

Prints one line:  SMOKE_IDENTITIES {"sync_token": ...}

Run inside the container, with SMOKE_VAULT_PASSWORD, SMOKE_KEY1 and
SMOKE_KEY2 set, as:

    docker exec -i -e ... <container> sh -c 'cd /app && /venv/*/bin/python -' < seed.py

The config is Tabby's real layout (it is derived from the test fixtures), so
the MCP server has to resolve groups, users and credentials exactly as it
would for a real synced config.

The MCP tokens are not made here: run.sh issues them with create_mcp_client,
the way an administrator does, so that command is exercised as well.
"""

import json
import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tabby.settings")

import django

django.setup()

import base64  # noqa: E402

from django.contrib.auth import get_user_model  # noqa: E402

from tabby.app.mcp_server.tests import ID_AUTO, ID_KEY, ID_PW, K1, K2, store, vault_yaml  # noqa: E402
from tabby.app.models import Config  # noqa: E402

# Where the three servers point at: the sshd container started by run.sh.
SSHD = os.environ.get("SMOKE_SSHD_HOST", "tabby-smoke-sshd")
SSHD_PORT = int(os.environ.get("SMOKE_SSHD_PORT", "22"))
SSHD_USER = os.environ.get("SMOKE_SSHD_USER", "smoke")
SSHD_PASSWORD = os.environ.get("SMOKE_SSHD_PASSWORD", "smoke-pw")
VAULT_PASSWORD = os.environ["SMOKE_VAULT_PASSWORD"]

conf = store()
profiles = []
for profile in conf["profiles"]:
    if profile["id"] not in (ID_PW, ID_KEY, ID_AUTO):
        continue
    options = profile["options"]
    options.update({"host": SSHD, "port": SSHD_PORT, "user": SSHD_USER})
    options.pop("jumpHost", None)
    profiles.append(profile)
conf["profiles"] = profiles
conf["secrets"] = [
    {
        "type": "ssh:password",
        "key": {"user": SSHD_USER, "host": SSHD, "port": SSHD_PORT},
        "value": SSHD_PASSWORD,
    },
    # A vault 'file' secret holds the file base64-encoded, as Tabby's
    # VaultFileProvider writes it (Buffer.toString('base64')).
    {
        "type": "file",
        "key": {"id": K1, "description": "key1"},
        "value": base64.b64encode(os.environ["SMOKE_KEY1"].encode()).decode(),
    },
    {
        "type": "file",
        "key": {"id": K2, "description": "key2, passphrase-protected"},
        "value": base64.b64encode(os.environ["SMOKE_KEY2"].encode()).decode(),
    },
    {"type": "ssh:key-passphrase", "key": {"hash": K2}, "value": os.environ.get("SMOKE_KEY2_PASSPHRASE", "smoke-key-pass")},
]

User = get_user_model()
user, _ = User.objects.get_or_create(
    username="admin",
    defaults={"config_sync_token": "smoke-sync-token-0000000000000000000000000000000000000000000000000000000000000000"},
)
config = Config.objects.create(user=user, name="smoke", content=vault_yaml(conf, VAULT_PASSWORD))
user.active_config = config
user.save()

print("SMOKE_IDENTITIES " + json.dumps({"sync_token": user.config_sync_token}))
