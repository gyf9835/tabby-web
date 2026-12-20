"""SSH operations executed with OpenSSH.

Connections go through the tabby-connection-gateway WebSocket relay via
ProxyCommand (the SSH handshake stays end-to-end); direct mode is available as
a fallback. Password auth uses sshpass (SSHPASS env), key auth uses temp key
files, so credentials never appear in a process command line.
"""

import base64
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import time

from django.conf import settings

from . import profiles as profiles_mod

MAX_OUTPUT = 4 * 1024 * 1024
MAX_FILE = 4 * 1024 * 1024


class SshError(Exception):
    pass


def _relay_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "relay.py")


def _gateway_url() -> str:
    return settings.MCP_GATEWAY_URL or ""


def _gateway_token() -> str:
    return settings.MCP_GATEWAY_TOKEN or ""


def connect_modes() -> list:
    mode = (settings.MCP_CONNECT_MODE or "gateway").lower()
    if mode == "gateway":
        return ["gateway"]
    if mode == "direct":
        return ["direct"]
    return ["gateway", "direct"]  # auto


def _proxy_cmd(host: str, port: int) -> str:
    return " ".join(
        [
            shlex.quote(sys.executable),
            shlex.quote(_relay_path()),
            shlex.quote(_gateway_url()),
            shlex.quote(_gateway_token()),
            shlex.quote(host),
            shlex.quote(str(port)),
        ]
    )


def _base_ssh_opts() -> list:
    return [
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "LogLevel=ERROR",
    ]


def _lf(text: str) -> str:
    """Private keys as Tabby stores them are not always well-formed for
    OpenSSH: files saved on Windows have CRLF line endings, pasted keys often
    lack the final newline. Tabby's own SSH client accepts both, OpenSSH
    rejects both ("error in libcrypto")."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text if text.endswith("\n") else text + "\n"


def _unlock_key(text: str, passphrase) -> str:
    """Strip a private key's passphrase in-process (no ssh-keygen, nothing in
    argv). Returns the key as an unencrypted OpenSSH-format PEM: the PKCS#8
    encoding cryptography writes otherwise is refused by ssh ("invalid format"),
    and the failure is silent when a password can be tried next."""
    from cryptography.hazmat.primitives import serialization

    data = _lf(text).encode("utf-8")
    password = passphrase.encode("utf-8")
    # OpenSSH's own format, or an older PEM key (PKCS#8 / OpenSSL's traditional encoding)
    load = serialization.load_ssh_private_key if b"BEGIN OPENSSH PRIVATE KEY" in data else serialization.load_pem_private_key
    key = load(data, password=password)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode("ascii")


def _write_keyfile(text: str, keyfiles: list) -> str:
    fd, path = tempfile.mkstemp(prefix="mcpkey-", suffix=".pem")
    # newline="" keeps the key byte-exact (Windows text mode would break it)
    with os.fdopen(fd, "w", newline="") as f:
        f.write(_lf(text))
    os.chmod(path, 0o600)
    keyfiles.append(path)
    return path


def _auth_args_and_env(auth: dict, env: dict, keyfiles: list):
    """Returns (prefix_args, ssh_opts). prefix_args wrap the ssh binary.
    Temporary key files are appended to `keyfiles` for the caller to remove."""
    methods = auth.get("methods") or []
    password = auth.get("password")
    keys = auth.get("keys") or []
    opts = []

    for k in keys:
        text = k["key"]
        if k.get("passphrase"):
            try:
                text = _unlock_key(text, k["passphrase"])
            except Exception as e:  # noqa: BLE001
                raise SshError(
                    "a private key for this server is passphrase-protected and "
                    f"could not be unlocked (unsupported key format?): {e}"
                )
        opts += ["-i", _write_keyfile(text, keyfiles)]
    if keys:
        opts += ["-o", "IdentitiesOnly=yes"]

    needs_password = "password" in methods or "keyboard-interactive" in methods
    if password is not None:
        env["SSHPASS"] = password
        opts += [
            "-o",
            "PreferredAuthentications=" + ",".join(m for m in methods if m != "agent"),
            "-o",
            "NumberOfPasswordPrompts=1",
        ]
        return ["sshpass", "-e"], opts
    if needs_password:
        raise SshError(
            "this server is configured for password authentication, but no password "
            "for it is stored in the synced config"
        )

    opts += ["-o", "BatchMode=yes"]
    if "publickey" in methods:
        if not keys:
            if auth.get("unresolved_keys"):
                raise SshError(
                    "the private key(s) configured for this server are not stored in "
                    "the synced config (Tabby only syncs keys kept in its vault)"
                )
            raise SshError("this server is configured for public key authentication, but no private key is configured")
        if "agent" not in methods:
            opts += ["-o", "PreferredAuthentications=publickey"]
    return [], opts


def _remove_files(paths):
    for path in paths:
        try:
            os.unlink(path)
        except OSError:
            pass


def _ssh_argv(server: dict, via: str, remote_cmd=None):
    """Returns (args, env, keyfiles). env is passed to the child process, so it
    can only hold strings; the key files to clean up are returned separately."""
    host, port, user = server["host"], int(server.get("port") or 22), server.get("user") or "root"

    env = dict(os.environ)
    keyfiles = []
    try:
        auth_prefix, auth_opts = _auth_args_and_env(server["auth"], env, keyfiles)
        args = auth_prefix + ["ssh"] + _base_ssh_opts() + auth_opts
        if via == "gateway":
            if not _gateway_url():
                raise SshError("MCP_GATEWAY_URL is not configured")
            args += ["-o", f"ProxyCommand={_proxy_cmd(host, port)}"]
        args += ["-p", str(port)]
        args += ["--", f"{user}@{host}"]
        if remote_cmd:
            args.append(remote_cmd)
    except Exception:
        # key files may already have been written when assembly fails halfway
        _remove_files(keyfiles)
        raise
    return args, env, keyfiles


def _kill(proc):
    # the ssh process group also holds the ProxyCommand relay
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        pass


def _run(args, env, timeout, stdin_data=None):
    if stdin_data is None:
        # give ssh's stdin an immediate EOF so it never blocks on forwarding
        stdin_data = b""
    popen_kwargs = {"start_new_session": True} if hasattr(os, "killpg") else {}
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            **popen_kwargs,
        )
    except FileNotFoundError:
        raise SshError(f"'{args[0]}' is not installed on the tabby-web server")
    try:
        out, err = proc.communicate(input=stdin_data, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill(proc)
        proc.communicate()
        raise SshError(f"command timed out after {timeout}s")
    return proc.returncode, out or b"", err or b""


def _looks_like_relay_failure(stderr: str) -> bool:
    return "tabby-relay" in stderr or "connection-failed" in stderr


def _run_over_modes(server: dict, remote_cmd, timeout, stdin_data=None):
    """Tries each connection mode; falls back only when the relay itself is
    what failed (not when the host rejected us). Returns (rc, out, err, via)."""
    modes = connect_modes()
    errors = []
    for via in modes:
        last = via == modes[-1]
        keyfiles = []
        try:
            args, env, keyfiles = _ssh_argv(server, via, remote_cmd=remote_cmd)
            code, out, err = _run(args, env, timeout, stdin_data)
        except SshError as e:
            if last:
                raise
            errors.append(f"{via}: {e}")
            continue
        finally:
            _remove_files(keyfiles)
        if code == 255 and not last and _looks_like_relay_failure(err.decode(errors="replace")):
            errors.append(f"{via}: {err.decode(errors='replace').strip()[:300]}")
            continue
        return code, out, err, via
    raise SshError("; ".join(errors) or "all connection modes failed")


def ssh_exec(server: dict, command: str, timeout_s: int = 30) -> dict:
    started = time.time()
    code, out, err, via = _run_over_modes(server, command, timeout_s)
    return {
        "exit_code": code,
        "stdout": out.decode(errors="replace")[:MAX_OUTPUT],
        "stderr": err.decode(errors="replace")[:MAX_OUTPUT],
        "via": via,
        "duration_ms": int((time.time() - started) * 1000),
    }


def ssh_read_file(server: dict, path: str) -> dict:
    if "\n" in path or len(path) > 1024:
        raise SshError("invalid path")
    started = time.time()
    code, out, err, via = _run_over_modes(server, f"cat -- {shlex.quote(path)}", 60)
    if code != 0:
        raise SshError(f"read failed (exit {code}): {err.decode(errors='replace')[:500] or 'unknown error'}")
    try:
        content, encoding = out.decode("utf-8"), "text"
    except UnicodeDecodeError:
        content, encoding = base64.b64encode(out).decode("ascii"), "base64"
    return {
        "path": path,
        "size": len(out),
        "encoding": encoding,
        "content": content[:MAX_FILE],
        "truncated": len(out) > MAX_FILE,
        "via": via,
        "duration_ms": int((time.time() - started) * 1000),
    }


def ssh_write_file(server: dict, path: str, data: bytes) -> dict:
    if "\n" in path or len(path) > 1024:
        raise SshError("invalid path")
    if len(data) > MAX_FILE:
        raise SshError(f"payload too large ({len(data)} bytes, max {MAX_FILE})")
    started = time.time()
    code, out, err, via = _run_over_modes(server, f"cat > {shlex.quote(path)}", 60, stdin_data=data)
    if code != 0:
        raise SshError(f"write failed (exit {code}): {err.decode(errors='replace')[:500] or 'unknown error'}")
    return {
        "path": path,
        "written_bytes": len(data),
        "via": via,
        "duration_ms": int((time.time() - started) * 1000),
        "note": "file recreated via stream; ownership/permissions may reset",
    }


def list_servers(ws: dict, allowed_groups=None) -> dict:
    servers = profiles_mod.filter_servers(ws, allowed_groups)
    groups = {}
    for s in servers:
        g = groups.setdefault(
            s["group_path"], {"name": s["group"], "path": s["group_path"], "servers": 0}
        )
        g["servers"] += 1
    return {
        "encrypted_config": ws["encrypted"],
        "mode": settings.MCP_CONNECT_MODE,
        "gateway_configured": bool(_gateway_url()),
        "restricted_to_groups": allowed_groups,
        "total": len(servers),
        "groups": sorted(groups.values(), key=lambda g: g["path"].lower()),
        "servers": [profiles_mod.public_server(s) for s in servers],
        "notes": list(ws.get("notes") or []),
    }
