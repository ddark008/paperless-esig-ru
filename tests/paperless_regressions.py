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


def evidence_lifecycle():
    import json
    import subprocess
    from concurrent.futures import ThreadPoolExecutor

    from paperless_esig.verify import ReportTooLarge, render_note

    with (
        TemporaryDirectory() as directory,
        override_settings(DATA_DIR=Path(directory), SCRATCH_DIR=Path(directory)),
    ):
        base = Path(directory)
        source = base / "synthetic.zip"
        with ZipFile(source, "w") as archive:
            archive.writestr("a.pdf", b"%PDF-1.7\nfixture")
            archive.writestr("a.sig", b"synthetic signature")
        original = source.read_bytes()
        with patch.object(
            integration.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired("verify", 100),
        ) as run:
            try:
                integration.verify_original(source)
            except ParseError:
                assert run.call_args.kwargs["timeout"] == 100
                assert source.read_bytes() == original
                assert list(base.iterdir()) == [source]
            else:
                raise AssertionError("accepted killed child")
        with ThreadPoolExecutor(2) as pool:
            first, second = pool.map(integration.verify_original, [source, source])
        assert first["evidence_id"] != second["evidence_id"]
        root = integration.evidence_root()
        note = SimpleNamespace(note=render_note(first, integration.RESULT_SEPARATOR))
        document = SimpleNamespace(
            checksum=digest(source),
            source_path=source,
            notes=SimpleNamespace(
                filter=lambda note__startswith: (
                    [note] if note.note.startswith(note__startswith) else []
                )
            ),
        )
        assert integration.verify_evidence(document) == first["evidence_id"]
        document.title = "ручная правка"
        with patch.object(
            integration.Document.objects, "filter", return_value=[document]
        ):
            integration.check_duplicate(document.checksum)
            assert document.title == "ручная правка"
            assert note.note == render_note(first, integration.RESULT_SEPARATOR)
        for status, expected in (
            ("pass", ["проверена", "доверенный", "не отозван"]),
            ("unknown", ["не удалось проверить"] * 3),
            ("fail", ["неверна", "недействительный", "отозван"]),
        ):
            values = integration.field_values(
                {**first, "summary": dict.fromkeys(integration.FIELDS, status)}
            )
            assert [
                values[name]["value_text"] for name, _ in integration.FIELDS.values()
            ] == expected
            assert (
                values[integration.DATE_FIELD]["value_date"].isoformat()
                == first["checked_at"][:10]
            )
        first["padding"] = ""
        size = len(render_note(first, integration.RESULT_SEPARATOR).encode())
        first["padding"] = "x" * (256 * 1024 - size)
        assert (
            len(render_note(first, integration.RESULT_SEPARATOR).encode()) == 256 * 1024
        )
        first["padding"] += "x"
        try:
            render_note(first, integration.RESULT_SEPARATOR)
        except ReportTooLarge:
            pass
        else:
            raise AssertionError("oversized report accepted")
        blob = base / "blob"
        blob.write_bytes(b"independent synthetic evidence")
        key = digest(blob)
        blob.rename(base / key)

        def save():
            data = {
                k: v
                for k, v in second.items()
                if k not in {"manifest_sha256", "evidence_id"}
            }
            data["objects"] = {key: {"kind": "certificate", "source": "synthetic"}}
            return data

        with patch.object(
            integration.shutil, "copyfileobj", side_effect=OSError("disk full")
        ):
            try:
                integration.store_evidence(save(), base)
            except OSError:
                assert not list(root.glob(".pending-*"))
                assert source.read_bytes() == original
            else:
                raise AssertionError("partial write accepted")
        for mode in ("manifest", "file", "reference", "hash", "symlink"):
            data = save()
            data["files"] = [dict(data["files"][0])]
            if mode == "reference":
                data["files"][0]["signature"] = "absent.sig"
            if mode == "hash":
                data["files"][0]["sha256"] = "0" * 64
            integration.store_evidence(data, base)
            folder = root / data["evidence_id"]
            if mode == "symlink":
                (folder / key).unlink()
                (folder / key).symlink_to(base / key)
            if mode in ("file", "manifest"):
                (folder / (key if mode == "file" else "manifest.json")).write_bytes(
                    b"changed"
                )
            note.note = render_note(data, integration.RESULT_SEPARATOR)
            before = note.note
            with patch.object(
                integration.Document.objects, "filter", return_value=[document]
            ):
                for fn, arg in (
                    (integration.verify_evidence, document),
                    (integration.check_duplicate, document.checksum),
                ):
                    try:
                        fn(arg)
                    except ParseError:
                        assert note.note == before and source.read_bytes() == original
                    else:
                        raise AssertionError(f"accepted {mode}")
        assert json.loads(before.split(integration.RESULT_SEPARATOR)[1])["schema"] == 2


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
        with (
            override_settings(CONSUMPTION_DIR=inbox),
            patch("paperless_esig.intake.check_duplicate"),
        ):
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


def recheck_lifecycle():
    """Run only on the disposable release database."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from django.core.management import call_command
    from django.db import connections, transaction
    from documents.models import Document, Tag

    doc = Document.objects.get(title="signed")
    old = doc.notes.get().note
    tag = doc.tags.get()
    assert tag.name == integration.LOCAL_TAG
    with transaction.atomic():
        Tag.objects.create(name=integration.LEGACY_TAG)
        try:
            integration.bootstrap()
        except ValueError:
            pass
        else:
            raise AssertionError("conflicting tag accepted")
        transaction.set_rollback(True)
    Tag.objects.filter(pk=tag.pk).update(name=integration.LEGACY_TAG)
    integration.bootstrap()
    integration.bootstrap()
    assert doc.tags.get().pk == tag.pk and doc.tags.get().name == tag.name

    # Exercise a schema 2 manifest that still names the pre-upgrade tag.
    with transaction.atomic(), TemporaryDirectory() as scratch:
        folder = Document.objects.get(title="folder")
        note, reports = integration.verified_reports(folder)
        previous = reports[0]
        objects = integration.evidence_root() / previous["evidence_id"]
        previous.update(tag=integration.LEGACY_TAG, policy="ru-cms-v2.1")
        del previous["manifest_sha256"]
        integration.store_evidence(previous, objects)
        note.note = integration.render_note(previous, integration.RESULT_SEPARATOR)
        note.save(update_fields=["note"])
        original_path = Path(scratch) / "folder.zip"
        integration.report_path(original_path).write_text(note.note)
        integration.on_consumed(object, folder, original_path)
        assert folder.notes.get().note == note.note
        transaction.set_rollback(True)

    doc.tags.add(Tag.objects.create(name="manual"))
    integration.Note.objects.create(
        document=doc,
        note="manual note",
        user_id=doc.owner_id,
        format=integration.Note.Format.PLAIN,
    )
    call_command("esig_recheck", str(doc.pk))
    assert doc.notes.filter(note=integration.HISTORY_PREFIX + old).exists()
    current = integration.verify_evidence(doc)
    assert doc.notes.count() == 3
    original = integration.verify_original

    def broken_source(path):
        result = original(path)
        path.write_bytes(b"changed")
        return result

    raw = doc.source_path.read_bytes()
    try:
        with patch.object(integration, "verify_original", broken_source):
            integration.recheck(doc.pk)
    except ParseError:
        pass
    else:
        raise AssertionError("changed source accepted")
    finally:
        doc.source_path.write_bytes(raw)

    def changed_pair(path):
        result = original(path)
        result["files"][0]["signature_sha256"] = "0" * 64
        return result

    for operation in (
        patch.object(integration, "verify_original", changed_pair),
        patch.object(
            integration, "verify_original", side_effect=ParseError("interrupted")
        ),
        patch.object(
            integration, "index_after_commit", side_effect=ParseError("rollback")
        ),
    ):
        with operation:
            try:
                integration.recheck(doc.pk)
            except ParseError:
                pass
            else:
                raise AssertionError("failed publication accepted")
        assert doc.notes.count() == 3 and integration.verify_evidence(doc) == current

    gate = Barrier(2, timeout=30)

    def together(path):
        gate.wait()
        return original(path)

    def publish():
        try:
            return integration.recheck(doc.pk)
        except ParseError as error:
            assert "Конфликт версии" in str(error)
            return "conflict"
        finally:
            connections.close_all()

    with (
        patch.object(integration, "verify_original", together),
        ThreadPoolExecutor(2) as pool,
    ):
        assert sorted(pool.map(lambda _: publish(), range(2))) == sorted(
            ["conflict", tag.name]
        )
    assert doc.notes.count() == 4
    assert integration.verify_evidence(doc) != current

    def timeout(self, pair):
        self.deadline = 0
        return pair_check(self, pair)

    # The verifier normally runs in a subprocess. Inject the timeout before publication.
    from paperless_esig import verify

    pair_check = verify.Verifier.pair

    def timed_report(path):
        with (
            TemporaryDirectory() as tmp,
            patch.object(verify.Verifier, "pair", timeout),
        ):
            result = verify.check(path, Path(tmp))
            assert result["partial"] and result["summary"]["signature"] == "unknown"
            integration.store_evidence(result, Path(tmp) / "objects")
            return result

    with patch.object(integration, "verify_original", timed_report):
        assert integration.recheck(doc.pk) == "ЭП: не удалось проверить"
    assert doc.notes.count() == 5
    assert (
        "Метка времени — не проверена"
        in doc.notes.get(note__startswith=integration.REPORT_PREFIX).note
    )
    call_command("esig_recheck", str(doc.pk))
    _, reports = integration.verified_reports(doc)
    assert len(reports) == 5
    assert not set(integration.reconcile()).intersection(
        r["evidence_id"] for r in reports
    )


if __name__ == "__main__":
    failures = []
    for case in (
        evidence_lifecycle,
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
