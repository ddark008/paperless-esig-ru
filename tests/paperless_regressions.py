"""Run with the installed Paperless Django stack and the extension enabled."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

from django.conf import settings
from django.db.models import Q
from django.test import override_settings
from documents import bulk_edit, consumer
from documents.data_models import ConsumableDocument, DocumentSource
from documents.parsers import ParseError
from documents.serialisers import DocumentVersionSerializer, PostDocumentSerializer
from documents.signals import document_consumption_started
from rest_framework.exceptions import ValidationError

from paperless_esig import integration
from paperless_esig.bundle import MAX_ZIP, digest
from paperless_esig.intake import HOLDING_DIR, protect_consume_task
from paperless_esig.parser import ESigDocumentParser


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
        with (
            patch.object(
                integration.magic, "from_file", return_value="application/zip"
            ),
            patch.object(integration, "verify_original", return_value=result) as verify,
        ):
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
        with (
            patch.object(
                integration.magic, "from_file", return_value="application/zip"
            ),
            patch.object(integration, "verify_original", return_value=result),
        ):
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


def signed_source_cannot_be_merged():
    settings.SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    zip_source = SimpleNamespace(
        pk=1, id=1, root_document_id=None, mime_type="application/zip"
    )
    pdf_source = SimpleNamespace(
        pk=2,
        id=2,
        root_document_id=None,
        mime_type="application/pdf",
        source_path=Path("/synthetic.pdf"),
        archive_serial_number=None,
    )
    with (
        patch.object(bulk_edit.Document.objects, "select_related") as normal_sources,
        patch.object(bulk_edit.pdf_ops, "PdfMerger") as merger,
    ):
        query = normal_sources.return_value.filter.return_value
        query.__iter__.return_value = [zip_source]
        try:
            bulk_edit.merge(
                [1], source_mode=bulk_edit.SourceModeChoices.EXPLICIT_SELECTION
            )
        except ValueError as error:
            assert "ZIP" in str(error)
        else:
            raise AssertionError("Merge let signed pages through")
        session = merger.return_value.__enter__.return_value
        session.add.assert_not_called()
        query.__iter__.return_value = [pdf_source]
        query.get.return_value = zip_source
        try:
            bulk_edit.merge(
                [2],
                metadata_document_id=1,
                source_mode=bulk_edit.SourceModeChoices.EXPLICIT_SELECTION,
            )
        except ValueError as error:
            assert "метаданных" in str(error)
        else:
            raise AssertionError("Merge let signed metadata through")
        session.add.assert_called_once_with(pdf_source.source_path)
        with patch.object(bulk_edit.Document.objects, "filter") as history:
            history.return_value.exists.return_value = True
            try:
                bulk_edit.merge([2], delete_originals=True)
            except ValueError as error:
                assert "истории версий" in str(error)
            else:
                raise AssertionError("Merge allowed deleting a historical ZIP")
            history.assert_called_once_with(
                Q(pk__in=[2]) | Q(root_document_id__in=[2]), mime_type="application/zip"
            )
            session.add.assert_called_once_with(pdf_source.source_path)


def claimed_zip_survives_worker_failure():
    with TemporaryDirectory() as directory:
        inbox = Path(directory)
        source = inbox / "incoming.zip"
        original = b"synthetic original"
        replacement = b"synthetic replacement"
        source.write_bytes(original)
        input_doc = ConsumableDocument(
            source=DocumentSource.ConsumeFolder, original_file=source
        )
        input_doc.mime_type = "application/zip"

        def worker(doc, overrides):
            assert doc.original_file.read_bytes() == original
            source.write_bytes(replacement)
            assert doc.original_path == source
            raise RuntimeError("synthetic commit failure")

        task = SimpleNamespace(run=worker, request=SimpleNamespace(id="synthetic-task"))
        with override_settings(CONSUMPTION_DIR=inbox):
            run = protect_consume_task(task)
            try:
                run(input_doc)
            except RuntimeError as error:
                assert str(error) == "synthetic commit failure"
            else:
                raise AssertionError("Expected worker failure")
            try:
                run(input_doc)
            except ParseError:
                pass
            else:
                raise AssertionError("Retry claimed a replacement")
        (kept,) = (inbox / HOLDING_DIR).glob("*/original")
        assert kept.read_bytes() == original
        assert not (kept.parent / "work" / source.name).exists()
        assert source.read_bytes() == replacement


def changed_source_is_preserved():
    with TemporaryDirectory() as directory:
        base = Path(directory)
        script = base / "pre-consume"
        script.touch()
        original = base / "incoming.zip"
        working = base / "working.zip"
        original.write_bytes(b"synthetic input")
        working.write_bytes(original.read_bytes())
        integration.report_path(working).touch()
        request = SimpleNamespace(
            working_copy=working,
            input_doc=SimpleNamespace(original_file=original),
            task_id="",
            log=SimpleNamespace(info=lambda *args: None),
        )

        def edit_original(*args):
            original.write_bytes(b"changed by the synthetic script")

        with override_settings(PRE_CONSUME_SCRIPT=script):
            with patch.object(consumer, "run_subprocess") as runner:
                consumer.ConsumerPlugin.run_pre_consume_script(request)
                runner.assert_called_once()
            with patch.object(consumer, "run_subprocess", side_effect=edit_original):
                try:
                    consumer.ConsumerPlugin.run_pre_consume_script(request)
                except ParseError as error:
                    assert "изменил исходный ZIP" in str(error)
                else:
                    raise AssertionError("Changed original was accepted")
        assert original.read_bytes() == b"changed by the synthetic script"
        assert working.read_bytes() == b"synthetic input"
        with (
            override_settings(PRE_CONSUME_SCRIPT=script),
            patch.object(
                consumer, "run_subprocess", side_effect=lambda *args: original.unlink()
            ),
        ):
            try:
                consumer.ConsumerPlugin.run_pre_consume_script(request)
            except ParseError as error:
                assert "удалил или переместил исходный ZIP" in str(error)
            else:
                raise AssertionError("Missing original was accepted")
        assert working.read_bytes() == b"synthetic input"


def oversized_zip_is_rejected_before_reading():
    class HeaderOnly(BytesIO):
        def read(self, size=-1):
            assert size == 4, "Serializer tried to materialize the upload"
            return super().read(size)

    upload = SimpleNamespace(
        size=MAX_ZIP + 1, file=HeaderOnly(b"PK\x03\x04"), name="synthetic.zip"
    )
    for serializer in (PostDocumentSerializer(), DocumentVersionSerializer()):
        try:
            serializer.validate_document(upload)
        except ValidationError as error:
            assert "128" in str(error)
        else:
            raise AssertionError("Oversized ZIP was accepted")


def parser_requires_enabled_django_app():
    with (
        patch("paperless_esig.parser.apps.is_installed", return_value=False),
        ESigDocumentParser() as parser,
    ):
        try:
            parser.parse(Path("/synthetic.zip"), "application/zip")
        except ParseError as error:
            assert "PAPERLESS_APPS" in str(error)
        else:
            raise AssertionError("ZIP imported without its report receiver")


def non_renderable_pdf_is_rejected():
    with TemporaryDirectory() as directory, ESigDocumentParser() as parser:
        source = Path(directory) / "broken.zip"
        with ZipFile(source, "w") as archive:
            archive.writestr("document.pdf", b"%PDF-1.7\ninvalid PDF structure")
            archive.writestr("document.pdf.sig", b"synthetic fixture")
        try:
            parser.parse(source, "application/zip")
        except ParseError as error:
            assert "PDF повреждён" in str(error)
        else:
            raise AssertionError("Unreadable PDF was accepted")


if __name__ == "__main__":
    failures = []
    for case in (
        verification_precedes_transaction,
        reject_merge_in_both_directions,
        signed_source_cannot_be_merged,
        changed_source_is_preserved,
        claimed_zip_survives_worker_failure,
        oversized_zip_is_rejected_before_reading,
        parser_requires_enabled_django_app,
        non_renderable_pdf_is_rejected,
    ):
        try:
            case()
            print(f"PASS {case.__name__}")
        except AssertionError as error:
            failures.append(case.__name__)
            print(f"FAIL {case.__name__}: {error}")
    if failures:
        raise SystemExit(1)
