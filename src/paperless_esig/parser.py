"""Paperless-ngx parser for ZIP bundles with detached CMS signatures.

Derived from Exerra's paperless-esig, GPL-3.0-or-later.
"""

import os
import signal
import subprocess
import sys
from contextlib import suppress
from pathlib import Path
from tempfile import TemporaryDirectory

from django.apps import apps
from django.conf import settings
from documents.parsers import ParseError, encode_thumbnail_webp

from paperless_esig import __version__
from paperless_esig.bundle import BundleError, open_bundle

ZIP = "application/zip"


class ESigDocumentParser:
    name = "Paperless ESig RU"
    version = __version__
    author = "Exerra, Paperless ESig RU contributors"
    url = "https://github.com/ddark008/paperless-esig-ru"
    can_produce_archive = True
    requires_pdf_rendition = True

    @classmethod
    def supported_mime_types(cls):
        return {ZIP: ".zip", "application/octet-stream": ".zip"}

    @classmethod
    def score(cls, mime_type, filename, path=None):
        if mime_type == ZIP:
            return 10
        # libmagic can report octet-stream for a complete ZIP buffer during
        # upload validation, then correctly recognize ZIP from the file path.
        if path is None and not filename and mime_type == "application/octet-stream":
            return 10
        return None

    def __init__(self, logging_group=None):
        settings.SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
        self._temporary = TemporaryDirectory(dir=settings.SCRATCH_DIR)
        self._directory = Path(self._temporary.name)
        self._pdf = None
        self._text = ""
        self._pages = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._temporary.cleanup()

    def configure(self, context):
        pass

    def parse(self, document_path, mime_type, *, produce_archive=True):
        if not apps.is_installed("paperless_esig"):
            raise ParseError(
                "Добавьте paperless_esig в PAPERLESS_APPS для импорта ZIP с ЭП"
            )
        try:
            with TemporaryDirectory(dir=self._directory) as work:
                bundle = open_bundle(document_path, Path(work))
                parsed_pdf = self._directory / "preview.pdf"
                bundle.pdf.replace(parsed_pdf)
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "paperless_esig.preview",
                    str(parsed_pdf),
                    str(self._directory),
                ],
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                if process.wait(timeout=30):
                    raise ParseError("PDF повреждён или превышает лимит обработки")
            except subprocess.TimeoutExpired as error:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise ParseError("PDF не удалось обработать за 30 секунд") from error
            self._text = (self._directory / "text.txt").read_text(encoding="utf-8")
            self._pages = int((self._directory / "pages.txt").read_text())
            encode_thumbnail_webp(
                self._directory / "page.png", self._directory / "preview.webp"
            )
            self._pdf = parsed_pdf
        except BundleError as error:
            raise ParseError(str(error)) from error

    def get_text(self):
        return self._text

    def get_date(self):
        return None

    def get_archive_path(self):
        return self._pdf

    def get_thumbnail(self, document_path, mime_type, file_name=None):
        if self._pdf is None:
            self.parse(document_path, mime_type)
        return self._directory / "preview.webp"

    def get_page_count(self, document_path, mime_type):
        return self._pages

    def extract_metadata(self, document_path, mime_type):
        return []
