import re
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from django.core.management.base import BaseCommand, CommandError
from paperless.version import __version__ as paperless_version

from paperless_esig.integration import bootstrap
from paperless_esig.openssl import OpenSSL
from paperless_esig.verify import load_roots


class Command(BaseCommand):
    help = "Initialize Paperless ESig RU custom fields and tags."

    def handle(self, *args, **options):
        if paperless_version not in {(3, 5, 1), (3, 6, 3)}:
            raise CommandError(
                "Paperless ESig RU requires Paperless-ngx 3.5.1 or 3.6.3."
            )
        try:
            version("paperless-esig")
        except PackageNotFoundError:
            pass
        else:
            raise CommandError(
                "Remove paperless-esig before enabling paperless-esig-ru."
            )
        load_roots()
        with TemporaryDirectory() as directory:
            openssl = OpenSSL(Path(directory), monotonic() + 10)
            match = re.match(
                rb"OpenSSL (3)\.(\d+)\.(\d+)", openssl.run(["version"]).out
            )
            if not match or tuple(map(int, match.groups())) < (3, 0, 22):
                raise CommandError(
                    "Paperless ESig RU requires OpenSSL 3.0.22 or newer in the 3.x series."
                )
            openssl.digest(b"Paperless ESig RU", "md_gost12_256")
        bootstrap()
