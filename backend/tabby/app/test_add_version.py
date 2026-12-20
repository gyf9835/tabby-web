"""add_version must lay the plugins out directly under the version directory.

How fs.put() treats a directory changed between fsspec versions, and the
image ends up with a newer fsspec than the lock file says (gcsfs brings its
own). A nested layout leaves the web client with 404s for every plugin file.
"""

import io
import json
import tarfile

import requests
from django.core.management import call_command
from django.test import override_settings


class _Response:
    def __init__(self, body=b"", payload=None):
        self.content = body
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


def _tarball(plugin):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name in (f"{plugin}.js", "package.json"):
            data = json.dumps({"name": plugin}).encode()
            info = tarfile.TarInfo(f"package/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_add_version_layout(tmp_path, monkeypatch):
    registry = "https://registry.invalid"

    def fake_get(url, *args, **kwargs):
        parts = url.split("/")
        if parts[-1] == "download":
            return _Response(body=_tarball(parts[-3]))
        return _Response(payload={"dist": {"tarball": url + "/download"}})

    monkeypatch.setattr(requests, "get", fake_get)

    with override_settings(
        APP_DIST_STORAGE=f"file://{tmp_path / 'app-dist'}", NPM_REGISTRY=registry
    ):
        call_command("add_version", "9.9.9")

    version_dir = tmp_path / "app-dist" / "9.9.9"
    entries = sorted(p.name for p in version_dir.iterdir())
    assert "tabby-core" in entries and "tabby-web-container" in entries
    # plugins sit directly in the version directory, nothing wrapped around them
    assert not any((version_dir / name / "tabby-core").exists() for name in entries)
    for plugin in ("tabby-core", "tabby-ssh", "tabby-web"):
        assert (version_dir / plugin / "package.json").is_file()
        assert (version_dir / plugin / f"{plugin}.js").is_file()
