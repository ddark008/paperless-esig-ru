"""Store one verification report on the Paperless document that owns the ZIP."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from datetime import datetime
from functools import wraps
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import magic
from django.conf import settings
from django.db import transaction
from documents.models import CustomField, CustomFieldInstance, Document, Note, Tag
from documents.parsers import ParseError
from documents.signals.handlers import add_to_index
from filelock import FileLock

from paperless_esig.bundle import digest, open_bundle
from paperless_esig.parser import ZIP
from paperless_esig.verify import (
    LOCAL_TAG,
    REPORT_PREFIX,
    ReportTooLarge,
    bundle_files,
    render_note,
)

FIELDS = {
    "signature": ("ЭП: подпись", ("проверена", "неверна")),
    "certificate": ("ЭП: сертификат", ("доверенный", "недействительный")),
    "revocation": ("ЭП: отзыв", ("не отозван", "отозван")),
}
DATE_FIELD = "ЭП: дата проверки"
TAGS = ("ЭП: проверена", "ЭП: не удалось проверить", "ЭП: ошибка", LOCAL_TAG)
LEGACY_TAG = "ЭП: проверена локально"
HISTORY_PREFIX = "Архив ЭП / "
LOCAL_COLOR = "#ffda44"
TAG_PROPERTIES = {
    "owner": None,
    "tn_parent": None,
    "matching_algorithm": Tag.MATCH_NONE,
    "match": "",
    "is_inbox_tag": False,
}
RESULT_SEPARATOR = "\n--- JSON ---\n"


def definitions(*, create=False):
    fields = {}
    for name, kind in [
        *((name, "string") for name, _ in FIELDS.values()),
        (DATE_FIELD, "date"),
    ]:
        if create:
            field, _ = CustomField.objects.get_or_create(
                name=name, defaults={"data_type": kind}
            )
        else:
            field = CustomField.objects.get(name=name)
        if field.data_type != kind:
            raise ValueError(f"Поле {name} должно иметь тип {kind}")
        fields[name] = field
    tags = {}
    for name in TAGS:
        names = [name, LEGACY_TAG] if name == LOCAL_TAG else [name]
        found = list(Tag.objects.filter(name__in=names)[:2])
        if not found and create:
            color = {"color": LOCAL_COLOR} if name == LOCAL_TAG else {}
            found = [Tag.objects.create(name=name, **TAG_PROPERTIES, **color)]
        if len(found) != 1 or any(
            getattr(found[0], key) != value for key, value in TAG_PROPERTIES.items()
        ):
            raise ValueError(
                f"Тег {name} отсутствует или конфликтует с настройками расширения"
            )
        if (
            create
            and name == LOCAL_TAG
            and (found[0].name != name or found[0].color != LOCAL_COLOR)
        ):
            found[0].name = name
            found[0].color = LOCAL_COLOR
            found[0].save(update_fields=["name", "color"])
        tags[name] = found[0]
    tags[LEGACY_TAG] = tags[LOCAL_TAG]
    return fields, tags


def bootstrap():
    with (
        FileLock(settings.DATA_DIR / "esig-bootstrap.lock", timeout=30),
        transaction.atomic(),
    ):
        definitions(create=True)


def field_values(result):
    values = {}
    for key, (name, (passed, failed)) in FIELDS.items():
        status = result["summary"][key]
        label = {"pass": passed, "fail": failed, "unknown": "не удалось проверить"}[
            status
        ]
        values[name] = {"value_text": label}
    values[DATE_FIELD] = {
        "value_date": datetime.fromisoformat(result["checked_at"]).date()
    }
    return values


def evidence_root():
    root = Path(settings.DATA_DIR) / "esig-evidence"
    if root.parent.resolve() != root.parent.absolute():
        raise ParseError("Символическая ссылка в DATA_DIR")
    root.mkdir(mode=0o700, exist_ok=True)
    require_private(root, directory=True)
    return root


def require_private(path, *, directory=False):
    info = path.lstat()
    expected = stat.S_IFDIR | 0o700 if directory else stat.S_IFREG | 0o600
    if (
        info.st_uid != os.geteuid()
        or info.st_mode != expected
        or (not directory and info.st_nlink != 1)
    ):
        raise ParseError("Проверьте владельца и права доступа к доказательствам ЭП")


def evidence_file(folder, key):
    if not re.fullmatch("[0-9a-f]{64}", key):
        raise ParseError("Неверный идентификатор доказательства")
    return folder / key


def validate_files(folder, result):
    require_private(folder, directory=True)
    manifest = folder / "manifest.json"
    require_private(manifest)
    if digest(manifest) != result["manifest_sha256"]:
        raise ParseError("Нарушена целостность манифеста ЭП")
    expected = {k: v for k, v in result.items() if k != "manifest_sha256"}
    if json.loads(manifest.read_bytes()) != expected:
        raise ParseError("Манифест ЭП расходится с отчётом")
    for key in result["objects"]:
        path = evidence_file(folder, key)
        require_private(path)
        if digest(path) != key:
            raise ParseError("Нарушена целостность доказательства ЭП")


def store_evidence(result, objects):
    root = evidence_root()
    key = uuid4().hex
    result["evidence_id"] = key
    pending = root / (".pending-" + key)
    final = root / key
    manifest = json.dumps(result, ensure_ascii=False, sort_keys=True).encode()
    result["manifest_sha256"] = hashlib.sha256(manifest).hexdigest()
    render_note(result, RESULT_SEPARATOR)
    size = sum(evidence_file(objects, k).stat().st_size for k in result["objects"])
    if shutil.disk_usage(root).free < size + len(manifest):
        raise ParseError("Недостаточно места для доказательств ЭП")
    pending.mkdir(mode=0o700)
    try:
        for name in [*result["objects"], "manifest.json"]:
            with (pending / name).open("xb") as out:
                os.fchmod(out.fileno(), 0o600)
                if name == "manifest.json":
                    out.write(manifest)
                else:
                    with evidence_file(objects, name).open("rb") as src:
                        shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
        validate_files(pending, result)
        with FileLock(root / ".publish.lock", timeout=10):
            if os.path.lexists(final):
                raise ParseError("Идентификатор набора ЭП уже занят")
            pending.rename(final)
    finally:
        if pending.exists():
            shutil.rmtree(pending)


def verified_reports(document):
    """Validate current and historical manifests against one copy of the ZIP."""
    try:
        notes = list(document.notes.filter(note__startswith=REPORT_PREFIX)[:2])
        if len(notes) != 1:
            raise ParseError("Отсутствует однозначный отчёт ЭП")
        with TemporaryDirectory(dir=settings.SCRATCH_DIR) as scratch:
            bundle = open_bundle(document.source_path, Path(scratch))
            original, files = bundle.original_hash, bundle_files(bundle)
        reports = []
        history = document.notes.filter(note__startswith=HISTORY_PREFIX + REPORT_PREFIX)
        for note in [notes[0], *history]:
            result = json.loads(note.note.split(RESULT_SEPARATOR, 1)[1])
            key = result["evidence_id"]
            if not re.fullmatch("[0-9a-f]{32}", key) or result["schema"] != 2:
                raise ParseError("Неверный идентификатор набора ЭП")
            validate_files(evidence_root() / key, result)
            if (
                not (original == document.checksum == result["zip_sha256"])
                or files != result["files"]
            ):
                raise ParseError("Нарушена целостность оригинала ЭП")
            reports.append(result)
        return notes[0], reports
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        raise ParseError("Набор доказательств ЭП повреждён или недоступен") from error


def verify_evidence(document):
    return verified_reports(document)[1][0]["evidence_id"]


def check_duplicate(checksum):
    for document in Document.objects.filter(checksum=checksum, mime_type=ZIP):
        verify_evidence(document)


def reconcile():
    """Run after stopping imports. Never delete unlinked evidence."""
    linked = set()
    for document in Document.objects.filter(mime_type=ZIP).iterator():
        _, reports = verified_reports(document)
        linked.update(r["evidence_id"] for r in reports)
    return sorted(
        p.name for p in evidence_root().iterdir() if p.is_dir() and p.name not in linked
    )


def verify_original(original_file):
    with TemporaryDirectory(dir=settings.SCRATCH_DIR) as directory:
        report = Path(directory) / "report.json"
        try:
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "paperless_esig.verify",
                    directory,
                    str(original_file),
                    str(report),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=100,
                check=True,
            )
        except (subprocess.SubprocessError, OSError) as error:
            raise ParseError("Проверка ЭП прервана. Повторите загрузку ZIP") from error
        result = json.loads(report.read_text())
        if "bundle_error" in result:
            raise ParseError(result["bundle_error"])
        store_evidence(result, Path(directory) / "objects")
        return result


def report_path(original_file):
    path = Path(original_file)
    key = hashlib.sha256(os.fsencode(path.name)).hexdigest()
    return path.with_name(f".esig-{key}")


def on_started(sender, filename, **kwargs):
    if magic.from_file(filename, mime=True) != ZIP:
        return
    try:
        note = render_note(verify_original(filename), RESULT_SEPARATOR)
    except ReportTooLarge as error:
        raise ParseError(
            "Отчёт ЭП превышает 256 КиБ. Разделите комплект подписей"
        ) from error
    # Paperless removes this private working directory after each import.
    with report_path(filename).open("x", encoding="utf-8") as stream:
        stream.write(note)


def protect_pre_consume_source(run_script):
    @wraps(run_script)
    def checked(consumer):
        if (
            not settings.PRE_CONSUME_SCRIPT
            or not report_path(consumer.working_copy).is_file()
        ):
            return run_script(consumer)

        source = Path(consumer.input_doc.original_file)
        before = digest(source)
        result = run_script(consumer)
        try:
            after = digest(source)
        except OSError as error:
            raise ParseError(
                "Скрипт импорта удалил или переместил исходный ZIP"
            ) from error
        if after != before:
            raise ParseError("Скрипт импорта изменил исходный ZIP")
        return result

    return checked


def signed_version(document):
    return document.root_document_id and (
        document.mime_type == ZIP or document.root_document.mime_type == ZIP
    )


def existing_report(document, fields, tags):
    notes = list(document.notes.filter(note__startswith=REPORT_PREFIX)[:2])
    instances = list(document.custom_fields.filter(field__in=fields.values()))
    assigned = set(
        document.tags.filter(pk__in=[t.pk for t in tags.values()]).values_list(
            "pk", flat=True
        )
    )
    if not notes and not instances and not assigned:
        return None
    if (
        len(notes) == 1
        and RESULT_SEPARATOR in notes[0].note
        and len(instances) == len(fields)
    ):
        previous = json.loads(notes[0].note.split(RESULT_SEPARATOR, 1)[1])
        expected = {
            fields[name].pk: value for name, value in field_values(previous).items()
        }
        if (
            previous["zip_sha256"] == document.checksum
            and assigned == {tags[previous["tag"]].pk}
            and {f.field_id for f in instances} == set(expected)
            and all(
                getattr(f, k) == v
                for f in instances
                for k, v in expected[f.field_id].items()
            )
        ):
            return notes[0]
    raise ParseError("В карточке уже есть неполный или другой результат проверки ЭП")


def recheck(pk):
    document = Document.objects.get(pk=pk, mime_type=ZIP, root_document_id=None)
    before, reports = verified_reports(document)
    result = verify_original(document.source_path)
    text = render_note(result, RESULT_SEPARATOR)
    # SQLite ignores SELECT FOR UPDATE. Serialize publishers sharing DATA_DIR.
    with (
        FileLock(settings.DATA_DIR / f"esig-recheck-{pk}.lock", timeout=30),
        transaction.atomic(),
    ):
        current = Document.objects.select_for_update().get(
            pk=pk, mime_type=ZIP, root_document_id=None
        )
        fields, tags = definitions()
        note = existing_report(current, fields, tags)
        if (
            not note
            or note.pk != before.pk
            or note.note != before.note
            or current.checksum != document.checksum
            or result["zip_sha256"] != current.checksum
            or result["files"] != reports[0]["files"]
            or digest(current.source_path) != current.checksum
        ):
            raise ParseError("Конфликт версии отчёта или исходного ZIP")
        if (
            Note.objects.filter(pk=note.pk, document=current, note=before.note).update(
                note=HISTORY_PREFIX + before.note
            )
            != 1
        ):
            raise ParseError("Конфликт версии отчёта")
        Note.objects.create(
            document=current,
            note=text,
            format=Note.Format.PLAIN,
            user_id=current.owner_id,
        )
        for name, values in field_values(result).items():
            if current.custom_fields.filter(field=fields[name]).update(**values) != 1:
                raise ParseError("Конфликт полей ЭП")
        old, new = tags[reports[0]["tag"]], tags[result["tag"]]
        if old.pk != new.pk:
            current.tags.remove(old)
            current.tags.add(new)
        index_after_commit(Document, current)
    return result["tag"]


def on_consumed(sender, document, original_file, **kwargs):
    if signed_version(document):
        raise ParseError(
            "Загрузите подписанный ZIP и его новые версии отдельными документами"
        )
    if document.mime_type != ZIP:
        return

    try:
        note = report_path(original_file).read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise ParseError("Отчёт ЭП для исходного ZIP отсутствует") from error
    result = json.loads(note.split(RESULT_SEPARATOR, 1)[1])
    zip_sha256 = document.checksum
    if result["zip_sha256"] != zip_sha256:
        raise ParseError("Подписанный ZIP изменился во время импорта")
    fields, tags = definitions()
    if existing_report(document, fields, tags):
        verify_evidence(document)
        return
    for name, values in field_values(result).items():
        CustomFieldInstance.objects.create(
            document=document, field=fields[name], **values
        )
    document.tags.add(tags[result["tag"]])
    Note.objects.create(
        document=document,
        note=note,
        format=Note.Format.PLAIN,
        user_id=document.owner_id,
    )


def index_after_commit(sender, document, **kwargs):
    if signed_version(document):
        return
    if document.mime_type != ZIP:
        add_to_index(sender, document, **kwargs)
        return
    # Paperless 3.5.1 indexes inside the consumption transaction by default.
    pk = document.pk

    def index():
        add_to_index(sender, Document.objects.get(pk=pk))

    transaction.on_commit(index, robust=True)
