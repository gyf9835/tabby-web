import fsspec
import logging
import requests
import os
import shutil
import tarfile
import tempfile
from django.core.management.base import BaseCommand
from django.conf import settings
from pathlib import Path
from urllib.parse import urlparse


class Command(BaseCommand):
    help = "Downloads a new app version"

    def add_arguments(self, parser):
        parser.add_argument("version", type=str)

    def handle(self, *args, **options):
        version = options["version"]
        target = f"{settings.APP_DIST_STORAGE}/{version}"

        fs = fsspec.filesystem(urlparse(settings.APP_DIST_STORAGE).scheme)

        plugin_list = [
            "tabby-web-container",
            "tabby-core",
            "tabby-settings",
            "tabby-terminal",
            "tabby-ssh",
            "tabby-community-color-schemes",
            "tabby-serial",
            "tabby-telnet",
            "tabby-web",
            "tabby-web-demo",
        ]

        with tempfile.TemporaryDirectory() as tempdir:
            tempdir = Path(tempdir)
            for plugin in plugin_list:
                logging.info(f"Resolving {plugin}@{version}")
                response = requests.get(f"{settings.NPM_REGISTRY}/{plugin}/{version}")
                response.raise_for_status()
                info = response.json()
                url = info["dist"]["tarball"]

                logging.info(f"Downloading {plugin}@{version} from {url}")
                response = requests.get(url)

                plugin_final_target = Path(tempdir) / plugin

                # Write to a closed file before opening it again: on Windows an
                # open NamedTemporaryFile cannot be reopened by anyone else, and
                # tarfile needs a real path.
                fd, tarball_path = tempfile.mkstemp(suffix=".tgz")
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(response.content)

                    # Extract with tarfile rather than shelling out to tar: the
                    # tar on PATH may be MSYS's, which rejects Windows paths.
                    with tempfile.TemporaryDirectory() as extraction_tmp:
                        with tarfile.open(tarball_path, "r:gz") as archive:
                            archive.extractall(extraction_tmp)
                        shutil.move(
                            Path(extraction_tmp) / "package", plugin_final_target
                        )
                finally:
                    os.unlink(tarball_path)

            if fs.exists(target):
                fs.rm(target, recursive=True)
            # Copy entry by entry. fs.put() of a whole directory means "into
            # the directory" on newer fsspec (which gcsfs pulls into the
            # image), which nests everything under a tmp* directory.
            for source in sorted(tempdir.rglob("*")):
                destination = f"{target}/{source.relative_to(tempdir).as_posix()}"
                if source.is_dir():
                    fs.makedirs(destination, exist_ok=True)
                else:
                    fs.put_file(str(source), destination)
