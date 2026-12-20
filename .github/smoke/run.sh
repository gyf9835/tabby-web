#!/usr/bin/env bash
# Smoke test for a built tabby-web image (Linux + Docker only).
#
#   IMAGE=ghcr.io/gyf9835/tabby-web:sha-<commit> .github/smoke/run.sh
#
# 1. the image has the SSH toolchain, and the unit tests pass on the Python it
#    ships with (3.7, i.e. the interpreter production actually runs)
# 2. the image, started the way deploy/docker-compose.yml starts it, serves
#    the web app
# 3. the management commands issue MCP tokens the way an administrator does,
#    and refuse what they must
# 4. /mcp works end to end against a real sshd through the upstream connection
#    gateway: password auth (sshpass), key auth, a passphrase-protected key,
#    the file tools, the per-client group restriction and the output limits
# 5. the tokens survive a restart of tabby-web
set -euo pipefail

IMAGE="${IMAGE:?set IMAGE to the tabby-web image to test}"
BUNDLED_TABBY="${BUNDLED_TABBY:-}"
GATEWAY_IMAGE="${GATEWAY_IMAGE:-ghcr.io/eugeny/tabby-connection-gateway:master}"
PORT="${PORT:-18080}"

VAULT_PASSWORD="smoke-vault-$(openssl rand -hex 8)"
GATEWAY_TOKEN="smoke-gw-$(openssl rand -hex 8)"
NOT_A_TOKEN="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
KEY_DIR="$(mktemp -d)"
NET="tabby-smoke-$$"
SSHD="tabby-smoke-sshd"
TABBY="tabby-smoke-tabby"
GATEWAY="tabby-smoke-gateway"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$HERE/../../backend"

FAILURES=0
say() { printf '\n==> %s\n' "$*"; }
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILURES=$((FAILURES + 1)); }
# The tokens are secrets for as long as the containers live; the log is kept
# free of them (and of the vault password, which the commands never echo).
redact() { sed -E 's/^(token: ).*/\1<not for the log>/'; }

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        for container in "$TABBY" "$GATEWAY" "$SSHD"; do
            printf '\n----- docker logs %s -----\n' "$container"
            docker logs "$container" 2>&1 | tail -n 60 || true
        done
    fi
    docker rm -f "$TABBY" "$GATEWAY" "$SSHD" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    docker volume rm tabby-smoke-data >/dev/null 2>&1 || true
    rm -rf "$KEY_DIR"
    exit "$status"
}
trap cleanup EXIT

wait_for_tabby() {
    for _ in $(seq 1 40); do
        if curl -fsS -o /dev/null "http://127.0.0.1:$PORT/api/1/versions" 2>/dev/null; then
            return 0
        fi
        sleep 3
    done
    return 1
}

# A management command in the tabby-web container, with this shell's stdin.
mcp() { docker exec -i "$TABBY" /manage.sh "$@"; }

say "SSH toolchain and Python modules in $IMAGE"
docker run --rm "$IMAGE" sh -c '
    command -v ssh && command -v sshpass &&
    /venv/*/bin/python -c "import yaml, cryptography, websockets, bcrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
AESGCM(b\"0\" * 32).decrypt(b\"0\" * 12, AESGCM(b\"0\" * 32).encrypt(b\"0\" * 12, b\"x\", None), None)
print(\"python deps ok\")"'

PY_VERSION="$(docker run --rm "$IMAGE" sh -c '/venv/*/bin/python -V' 2>&1)"
say "unit tests on the image's own Python ($PY_VERSION)"
docker run --rm "$IMAGE" sh -c '
    for d in /app-dist/*/*/; do echo "$(find "$d" -type f | wc -l) files  $d"; done
    find /app-dist -maxdepth 4 -path "*tabby-core*" | sort | head -12'
# The test settings live outside the package that goes into the image.
docker run --rm -w /app \
    -v "$BACKEND/pytest.ini:/app/pytest.ini:ro" \
    -v "$BACKEND/conftest.py:/app/conftest.py:ro" \
    -v "$BACKEND/test_urls.py:/app/test_urls.py:ro" \
    -v "$BACKEND/dev_test_settings.py:/app/dev_test_settings.py:ro" \
    "$IMAGE" sh -c '
        /venv/*/bin/pip install -q "pytest<8" "pytest-django<4.9" &&
        /venv/*/bin/python -m pytest -q tabby/app/mcp_server tabby/app/test_local_auth.py tabby/app/test_add_version.py'

say "starting an sshd target, the connection gateway and tabby-web"
ssh-keygen -q -t ed25519 -N "" -C smoke-key-1 -f "$KEY_DIR/key1"
ssh-keygen -q -t ed25519 -N "smoke-key-pass" -C smoke-key-2 -f "$KEY_DIR/key2"
docker network create "$NET" >/dev/null
docker volume create tabby-smoke-data >/dev/null

# The sshd target is built from the image under test (Alpine + apk available).
docker run -d --name "$SSHD" --network "$NET" \
    -e AUTHORIZED_KEYS="$(cat "$KEY_DIR/key1.pub" "$KEY_DIR/key2.pub")" \
    "$IMAGE" sh -c '
        apk add --no-cache openssh-server >/dev/null &&
        ssh-keygen -A >/dev/null &&
        adduser -D -s /bin/sh smoke &&
        printf "smoke:smoke-pw\n" | chpasswd &&
        mkdir -p /home/smoke/.ssh &&
        printf "%s\n" "$AUTHORIZED_KEYS" > /home/smoke/.ssh/authorized_keys &&
        chown -R smoke:smoke /home/smoke/.ssh &&
        chmod 700 /home/smoke/.ssh && chmod 600 /home/smoke/.ssh/authorized_keys &&
        exec /usr/sbin/sshd -D -e -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=no'

# Upstream gateway, unmodified, with the same flags the compose recipe uses.
docker run -d --name "$GATEWAY" --network "$NET" \
    -e TABBY_AUTH_TOKEN="$GATEWAY_TOKEN" \
    "$GATEWAY_IMAGE" --token-auth --host 0.0.0.0

# No vault password here: each MCP token carries its own (sealed).
docker run -d --name "$TABBY" --network "$NET" -p "127.0.0.1:$PORT:80" \
    -e DATABASE_URL=sqlite:////data/tabby.sqlite -e PORT=80 -e DEBUG=False \
    -e DJANGO_SECRET_KEY=smoke-secret -e APP_DIST_STORAGE=file:///app-dist \
    -e MCP_CONNECT_MODE=gateway \
    -e MCP_GATEWAY_URL="ws://$GATEWAY:9000" -e MCP_GATEWAY_TOKEN="$GATEWAY_TOKEN" \
    -v tabby-smoke-data:/data \
    "$IMAGE"

if ! wait_for_tabby; then
    echo "tabby-web did not answer on port $PORT"
    exit 1
fi

say "seeding a Tabby-format encrypted config (the user and the config, no tokens)"
# The config builder (store(), vault_yaml()) lives with the tests, which import pytest
docker exec "$TABBY" sh -c '/venv/*/bin/pip install -q "pytest<8"' >/dev/null
# (manage.py shell would also read a script from stdin, but not on every
# platform; feeding the interpreter directly has no such condition.)
SEED_OUTPUT="$(docker exec -i \
    -e SMOKE_VAULT_PASSWORD="$VAULT_PASSWORD" \
    -e SMOKE_KEY1="$(cat "$KEY_DIR/key1")" \
    -e SMOKE_KEY2="$(cat "$KEY_DIR/key2")" \
    "$TABBY" sh -c 'cd /app && /venv/*/bin/python -' <"$HERE/seed.py")"
printf '%s\n' "$SEED_OUTPUT" | grep -v '^SMOKE_IDENTITIES' || true
SYNC_TOKEN="$(printf '%s\n' "$SEED_OUTPUT" | sed -n 's/^SMOKE_IDENTITIES .*"sync_token": "\([^"]*\)".*/\1/p' | tail -n 1)"
if [ -z "$SYNC_TOKEN" ]; then
    echo "seed.py printed no sync token"
    exit 1
fi

say "issuing MCP tokens with create_mcp_client, the way an administrator does"
# stdin is no terminal here, so the commands read the vault password from it.
ALL_TOKEN="$(printf '%s\n' "$VAULT_PASSWORD" | mcp create_mcp_client smoke-all | sed -n 's/^token: //p')"
HOME_TOKEN="$(printf '%s\n' "$VAULT_PASSWORD" | mcp create_mcp_client smoke-home --groups "本地" --note "the home agent" | sed -n 's/^token: //p')"
for name in ALL_TOKEN HOME_TOKEN; do
    if ! printf '%s' "${!name}" | grep -Eq '^[0-9a-f]{64}$'; then
        echo "$name was not issued"
        exit 1
    fi
done
pass "create_mcp_client issued smoke-all and smoke-home (one token line each)"

if OUT="$(printf 'not-the-vault-password\n' | mcp create_mcp_client smoke-bad 2>&1)"; then
    fail "a wrong vault password does not create a client (the command succeeded)"
    printf '%s\n' "$OUT" | redact
elif printf '%s' "$OUT" | grep -q '^token: '; then
    fail "a wrong vault password does not create a client (it printed a token)"
else
    pass "a wrong vault password does not create a client: $(printf '%s\n' "$OUT" | tail -n 1)"
fi
if mcp list_mcp_clients | grep -q '^smoke-bad'; then
    fail "the refused attempt left a client behind"
else
    pass "the refused attempt left no client behind"
fi

if OUT="$(printf '%s\n%s\n' "$VAULT_PASSWORD" "$NOT_A_TOKEN" | mcp create_mcp_client smoke-home --reencrypt 2>&1)"; then
    fail "--reencrypt with a wrong current token is accepted"
    printf '%s\n' "$OUT" | redact
else
    pass "--reencrypt with a wrong current token is refused: $(printf '%s\n' "$OUT" | tail -n 1)"
fi
# --reencrypt, with the real token: the same token, sealed again.
RE_OUT="$(printf '%s\n%s\n' "$VAULT_PASSWORD" "$HOME_TOKEN" | mcp create_mcp_client smoke-home --reencrypt 2>&1)"
if printf '%s\n' "$RE_OUT" | grep -q 'same token' && ! printf '%s\n' "$RE_OUT" | grep -q '^token: [0-9a-f]\{64\}$'; then
    pass "--reencrypt keeps the token and prints no new one"
else
    fail "--reencrypt did not keep the token to itself"
    printf '%s\n' "$RE_OUT" | redact
fi

say "--rotate, list_mcp_clients and delete_mcp_client"
OLD_TMP="$(printf '%s\n' "$VAULT_PASSWORD" | mcp create_mcp_client smoke-tmp | sed -n 's/^token: //p')"
NEW_TMP="$(printf '%s\n' "$VAULT_PASSWORD" | mcp create_mcp_client smoke-tmp --rotate | sed -n 's/^token: //p')"
if [ -n "$OLD_TMP" ] && [ -n "$NEW_TMP" ] && [ "$OLD_TMP" != "$NEW_TMP" ]; then
    pass "--rotate issues a different token"
else
    fail "--rotate did not issue a new token"
fi
LISTED="$(mcp list_mcp_clients)"
for expected in '^smoke-all ' '^smoke-home ' '^smoke-tmp ' 'the home agent' '本地' 'user admin'; do
    if printf '%s\n' "$LISTED" | grep -q -- "$expected"; then
        pass "list_mcp_clients shows '$expected'"
    else
        fail "list_mcp_clients does not show '$expected'"
    fi
done
mcp delete_mcp_client smoke-tmp --yes >/dev/null
if mcp list_mcp_clients | grep -q '^smoke-tmp '; then
    fail "delete_mcp_client did not remove smoke-tmp"
else
    pass "delete_mcp_client removed smoke-tmp"
fi
if OUT="$(mcp delete_mcp_client smoke-tmp --yes 2>&1)"; then
    fail "deleting a client that is not there succeeds"
else
    pass "deleting a client that is not there is an error: $(printf '%s\n' "$OUT" | tail -n 1)"
fi

say "restarting tabby-web: the tokens must survive it (the pepper lives in the database)"
docker restart "$TABBY" >/dev/null
if wait_for_tabby; then
    pass "tabby-web is back"
else
    fail "tabby-web did not come back"
fi
STATUS="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT/mcp" \
    -H "Authorization: Bearer $ALL_TOKEN" -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')"
if [ "$STATUS" = "200" ]; then
    pass "a token issued before the restart still opens /mcp"
else
    fail "a token issued before the restart does not open /mcp (status $STATUS)"
fi

say "checking the web app and /mcp through an MCP client"
IDS="$(python3 - "$SYNC_TOKEN" "$ALL_TOKEN" "$HOME_TOKEN" "$OLD_TMP" "$NEW_TMP" <<'EOF'
import json
import sys

keys = ("sync_token", "all", "home", "rotated_away", "deleted")
print(json.dumps(dict(zip(keys, sys.argv[1:]))))
EOF
)"
python3 "$HERE/mcp_calls.py" --url "http://127.0.0.1:$PORT/mcp" --ids "$IDS" --bundled "$BUNDLED_TABBY" || FAILURES=$((FAILURES + 1))

say "how the sshd target saw the logins"
docker logs "$SSHD" 2>&1 | grep -E '^Accepted (password|publickey)' | awk '{print $2}' | sort | uniq -c
KEY_LOGINS="$(docker logs "$SSHD" 2>&1 | grep -c '^Accepted publickey' || true)"
if [ "$KEY_LOGINS" -lt 2 ]; then
    fail "expected key-host and auto-host to log in with their keys"
fi

if [ "$FAILURES" -ne 0 ]; then
    printf '\n%s check(s) failed\n' "$FAILURES"
    exit 1
fi
