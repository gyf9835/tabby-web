"""Where the MCP clients' secrets live.

An McpClient's token is stored as its SHA-256 only. Each client also carries
the Tabby vault password of its user, sealed for exactly that token:

    key  = HKDF-SHA256(token || pepper)
    blob = AES-256-GCM(key, nonce, vault password)     a fresh nonce per record

The pepper is 32 random bytes in a single database row, created the first time
a client is issued. A database dump alone is therefore not enough to read any
vault password: the matching token is needed as well. A token together with the
database does open everything, which is the accepted trade-off.
"""

import hashlib
import hmac
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.db import IntegrityError

from . import profiles
from .models import McpPepper

TOKEN_BYTES = 32  # 64 hex characters, 256 bits
PEPPER_BYTES = 32
KEY_BYTES = 32
NONCE_BYTES = 12
_HKDF_INFO = b"tabby-web MCP vault password, v1"


class SecretError(Exception):
    """A stored vault password cannot be recovered: the client needs
    `create_mcp_client <name> --reencrypt`."""


def new_token() -> str:
    return secrets.token_hex(TOKEN_BYTES)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_matches(client, token: str) -> bool:
    return hmac.compare_digest(client.token_hash, hash_token(token))


def ensure_pepper() -> bytes:
    """The pepper, created by whoever needs it first."""
    row = McpPepper.objects.filter(pk=1).first()
    if row is None:
        try:
            row = McpPepper.objects.create(id=1, value=os.urandom(PEPPER_BYTES))
        except IntegrityError:
            row = McpPepper.objects.get(pk=1)
    return bytes(row.value)


def load_pepper():
    """The pepper as it is, or None when no client was ever issued. Serving a
    request never creates it."""
    row = McpPepper.objects.filter(pk=1).first()
    return bytes(row.value) if row else None


def _key(token: str, pepper: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=_HKDF_INFO).derive(
        token.encode("utf-8") + pepper
    )


def encrypt_password(password: str, token: str, pepper: bytes) -> tuple:
    """Returns (nonce, blob)."""
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(_key(token, pepper)).encrypt(nonce, password.encode("utf-8"), None)


def decrypt_password(nonce, blob, token: str, pepper: bytes) -> str:
    try:
        plain = AESGCM(_key(token, pepper)).decrypt(bytes(nonce), bytes(blob), None)
        return plain.decode("utf-8")
    except (InvalidTag, ValueError):
        raise SecretError("the vault password stored for this token cannot be decrypted")


def issue(client, password: str, token: str = None) -> str:
    """Saves `client` with `token` (a fresh one unless given), sealing the
    owner's vault `password` for it.

    The password is checked against the owner's current synced config first
    and raises profiles.WorkspaceError when it does not open it; nothing is
    stored then. Returns the token: the only moment it is available."""
    token = token or new_token()
    profiles.check_vault_password(client.user, password)
    nonce, blob = encrypt_password(password, token, ensure_pepper())
    client.token_hash = hash_token(token)
    client.vault_nonce = nonce
    client.vault_blob = blob
    client.save()
    return token


def unlock(client, token: str) -> str:
    """The owner's vault password for a client authenticated by `token`.
    Raises SecretError when it cannot be recovered."""
    pepper = load_pepper()
    if pepper is None:
        raise SecretError("the server's MCP pepper is missing")
    return decrypt_password(client.vault_nonce, client.vault_blob, token, pepper)
