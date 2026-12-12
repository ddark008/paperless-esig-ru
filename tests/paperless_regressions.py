"""Run with the installed Paperless Django stack and the extension enabled."""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

from documents import bulk_edit
from documents.parsers import ParseError
from documents.signals import document_consumption_started

from paperless_esig import integration
from paperless_esig.bundle import digest


def verification_precedes_transaction():
    with TemporaryDirectory() as directory:
        source = Path(directory) / "fixture.zip"
        with ZipFile(source, "w") as archive:
            archive.writestr("sample.pdf", b"%PDF-1.7\nfixture")
            archive.writestr("sample.pdf.sig", b"fixture")
        result = {
            "checked_at": "2026-12-12T12:00:00+00:00",
            "pdf": "sample.pdf",
            "zip_sha256": digest(source),
            "summary": dict.fromkeys(
                ("signature", "certificate", "revocation"), "unknown"
            ),
            "tag": "ЭП: не удалось проверить",
        }
        with patch.object(
            integration, "verify_original", return_value=result
        ) as verify:
            document_consumption_started.send(
                sender=object, filename=source, logging_group=None
            )
            verify.assert_called_once_with(source)
        with (
            patch.object(
                integration, "verify_original", side_effect=AssertionError("rechecked")
            ),
            patch.object(
                integration,
                "definitions",
                side_effect=RuntimeError("reached database"),
            ),
        ):
            document = SimpleNamespace(
                mime_type="application/zip",
                root_document_id=None,
                checksum=digest(source),
            )
            try:
                integration.on_consumed(object, document, source)
            except RuntimeError as error:
                assert str(error) == "reached database"
            else:
                raise AssertionError("Expected metadata persistence to start")
        document.checksum = "0" * 64
        with patch.object(
            integration, "definitions", side_effect=AssertionError("wrote metadata")
        ):
            try:
                integration.on_consumed(object, document, source)
            except ParseError as error:
                assert "изменился" in str(error)
            else:
                raise AssertionError("Changed ZIP was accepted")
        result["extra"] = "x" * (256 * 1024)
        with patch.object(integration, "verify_original", return_value=result):
            try:
                document_consumption_started.send(
                    sender=object, filename=source, logging_group=None
                )
            except ParseError:
                pass
            else:
                raise AssertionError("Oversized report reached the transaction")


def reject_merge_in_both_directions():
    documents = [
        SimpleNamespace(pk=1, root_document_id=None, mime_type="application/zip"),
        SimpleNamespace(pk=2, root_document_id=None, mime_type="application/pdf"),
    ]
    with patch.object(bulk_edit.Document.global_objects, "filter") as query:
        query.return_value.exists.return_value = False
        for root in (1, 2):
            try:
                bulk_edit.validate_merge_as_versions_state(documents, root)
            except ValueError as error:
                assert "ZIP" in str(error)
            else:
                raise AssertionError(f"ZIP merge allowed under root {root}")


if __name__ == "__main__":
    failures = []
    for case in (verification_precedes_transaction, reject_merge_in_both_directions):
        try:
            case()
            print(f"PASS {case.__name__}")
        except AssertionError as error:
            failures.append(case.__name__)
            print(f"FAIL {case.__name__}: {error}")
    if failures:
        raise SystemExit(1)
