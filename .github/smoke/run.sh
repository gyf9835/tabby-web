#!/usr/bin/env bash
# Smoke test for a built tabby-web image (Linux + Docker only).
#
#   IMAGE=ghcr.io/gyf9835/tabby-web:sha-<commit> .github/smoke/run.sh
#
# 1. the image has the SSH toolchain, and the unit tests pass on the Python it
#    ships with (3.7, i.e. the interpreter production actually runs)
# 2. the image, started the way deploy/docker-compose.yml starts it, serves
#    the web app
# 3. /mcp works end to end against a real sshd through the upstream connection
#    gateway: password auth (sshpass), key auth, a passphrase-protected key,
#    the file tools, and the per-client group restriction
set -euo pipefail

IMAGE="${IMAGE:?set IMAGE to the tabby-web image to test}"
BUNDLED_TABBY="${BUNDLED_TABBY:-}"
GATEWAY_IMAGE="${GATEWAY_IMAGE:-ghcr.io/eugeny/tabby-connection-gateway:master}"
PORT="${PORT:-18080}"

VAULT_PASSWORD="smoke-vault-$(openssl rand -hex 8)"
GATEWAY_TOKEN="smoke-gw-$(openssl rand -hex 8)"
KEY_DIR="$(mktemp -d)"
NET="tabby-smoke-$$"
SSHD="tabby-smoke-sshd"
TABBY="tabby-smoke-tabby"
GATEWAY="tabby-smoke-gateway"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$HERE/../../backend"

say() { printf '\n==> %s\n' "$*"; }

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

say "SSH toolchain and Python modules in $IMAGE"
docker run --rm "$IMAGE" sh -c '
    command -v ssh && command -v sshpass &&
    /venv/*/bin/python -c "import yaml, cryptography, websockets, bcrypt; print(\"python deps ok\")"'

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

docker run -d --name "$TABBY" --network "$NET" -p "127.0.0.1:$PORT:80" \
    -e DATABASE_URL=sqlite:////data/tabby.sqlite -e PORT=80 -e DEBUG=False \
    -e DJANGO_SECRET_KEY=smoke-secret -e APP_DIST_STORAGE=file:///app-dist \
    -e MCP_VAULT_PASSWORD="$VAULT_PASSWORD" -e MCP_CONNECT_MODE=gateway \
    -e MCP_GATEWAY_URL="ws://$GATEWAY:9000" -e MCP_GATEWAY_TOKEN="$GATEWAY_TOKEN" \
    -v tabby-smoke-data:/data \
    "$IMAGE"

for _ in $(seq 1 40); do
    if curl -fsS -o /dev/null "http://127.0.0.1:$PORT/api/1/versions" 2>/dev/null; then
        break
    fi
    sleep 3
done
if ! curl -fsS -o /dev/null "http://127.0.0.1:$PORT/api/1/versions"; then
    echo "tabby-web did not answer on port $PORT"
    exit 1
fi

say "seeding a Tabby-format encrypted config"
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
IDS="$(printf '%s\n' "$SEED_OUTPUT" | sed -n 's/^SMOKE_IDENTITIES //p' | tail -n 1)"
if [ -z "$IDS" ]; then
    echo "seed.py printed no identities"
    exit 1
fi

say "checking the web app and /mcp through an MCP client"
python3 "$HERE/mcp_calls.py" --url "http://127.0.0.1:$PORT/mcp" --ids "$IDS" --bundled "$BUNDLED_TABBY"

say "how the sshd target saw the logins"
docker logs "$SSHD" 2>&1 | grep -E '^Accepted (password|publickey)' | awk '{print $2}' | sort | uniq -c
KEY_LOGINS="$(docker logs "$SSHD" 2>&1 | grep -c '^Accepted publickey' || true)"
if [ "$KEY_LOGINS" -lt 2 ]; then
    echo "expected key-host and auto-host to log in with their keys"
    exit 1
fi
