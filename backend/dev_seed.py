"""Local dev seed: a synthetic encrypted config in Tabby's real layout.

No real data: the servers, groups and credentials come from the test fixtures
in tabby/app/mcp_server/tests.py. Only `key-host` is reachable from this
machine (it points at dev_sshd.py, the fake sshd on 127.0.0.1:2201).

The dev tokens are issued the way create_mcp_client issues them. A token is
stored as a hash only, so a client that exists already is left alone: its
token keeps working as long as the vault password below does not change.
"""
import os
import sys

import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tabby.settings")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
django.setup()

# Django has to be set up before any model can be imported
from django.contrib.auth import get_user_model  # noqa: E402
from tabby.app.mcp_server import secrets_store  # noqa: E402
from tabby.app.mcp_server.models import McpClient  # noqa: E402
from tabby.app.mcp_server.tests import ID_KEY, K1, store, vault_yaml  # noqa: E402
from tabby.app.models import Config  # noqa: E402

VAULT_PASSWORD = "dev-vault-pass"
PRIVKEY = open(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dev_test_ssh_key"), encoding="utf-8"
).read()


def dev_store():
    conf = store()
    for profile in conf["profiles"]:
        if profile["id"] == ID_KEY:
            profile["options"].update({"host": "127.0.0.1", "port": 2201, "user": "dev"})
            profile["options"].pop("jumpHost", None)
    for secret in conf["secrets"]:
        if secret["type"] == "file" and secret["key"]["id"] == K1:
            secret["value"] = PRIVKEY
    return conf


User = get_user_model()
user, _ = User.objects.get_or_create(
    username="admin",
    defaults={"config_sync_token": "dev-sync-token-0000000000000000000000000000000000000000000000000000000000000000"},
)
Config.objects.filter(user=user, name="dev-synthetic").delete()
config = Config.objects.create(user=user, name="dev-synthetic", content=vault_yaml(dev_store(), VAULT_PASSWORD))
user.is_staff = True
user.is_superuser = True
if not user.password:
    user.set_password("dev")  # local dev database only
user.active_config = config
user.save()

for name, groups in (("dev-all", None), ("dev-home", ["本地"])):
    if McpClient.objects.filter(name=name).exists():
        print(f"{name}: exists already, its token is unchanged")
        continue
    client = McpClient(name=name, user=user, allowed_groups=groups)
    token = secrets_store.issue(client, VAULT_PASSWORD)
    print(f"{name} token:", token, "groups:", groups or "(all)")
