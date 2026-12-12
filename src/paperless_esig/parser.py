"""Paperless-ngx parser for ZIP bundles with detached CMS signatures.

Derived from Exerra's paperless-esig, GPL-3.0-or-later.
"""

from pathlib import Path
from tempfile import TemporaryDirectory

from django.conf import settings
from documents.parsers import ParseError, make_thumbnail_from_pdf
from paperless.parsers.utils import extract_pdf_text, get_page_count_for_pdf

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

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._temporary.cleanup()

    def configure(self, context):
        pass

    def parse(self, document_path, mime_type, *, produce_archive=True):
        try:
            with TemporaryDirectory(dir=self._directory) as work:
                bundle = open_bundle(document_path, Path(work))
                parsed_pdf = self._directory / "preview.pdf"
                bundle.pdf.replace(parsed_pdf)
            self._text = extract_pdf_text(parsed_pdf) or ""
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
        return make_thumbnail_from_pdf(self._pdf, self._directory)

    def get_page_count(self, document_path, mime_type):
        return get_page_count_for_pdf(self._pdf) if self._pdf is not None else None

    def extract_metadata(self, document_path, mime_type):
        return []
