"""Store one verification report on the Paperless document that owns the ZIP."""

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime
from functools import wraps
from pathlib import Path
from tempfile import TemporaryDirectory

import magic
from django.conf import settings
from django.db import transaction
from documents.models import CustomField, CustomFieldInstance, Document, Note, Tag
from documents.parsers import ParseError
from documents.signals.handlers import add_to_index
from filelock import FileLock

from paperless_esig.bundle import digest
from paperless_esig.parser import ZIP
from paperless_esig.verify import REPORT_PREFIX, ReportTooLarge, render_note

FIELDS = {
    "signature": ("ЭП: подпись", ("проверена", "неверна")),
    "certificate": ("ЭП: сертификат", ("доверенный", "недействительный")),
    "revocation": ("ЭП: отзыв", ("не отозван", "отозван")),
}
DATE_FIELD = "ЭП: дата проверки"
TAGS = ("ЭП: проверена", "ЭП: не удалось проверить", "ЭП: ошибка")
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
        found = list(Tag.objects.filter(name=name)[:2])
        if not found and create:
            found = [Tag.objects.create(name=name, **TAG_PROPERTIES)]
        if len(found) != 1 or any(
            getattr(found[0], key) != value for key, value in TAG_PROPERTIES.items()
        ):
            raise ValueError(
                f"Тег {name} отсутствует или конфликтует с настройками расширения"
            )
        tags[name] = found[0]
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
    notes = list(document.notes.filter(note__startswith=REPORT_PREFIX)[:2])
    existing_fields = list(document.custom_fields.filter(field__in=fields.values()))
    existing_tags = set(
        document.tags.filter(pk__in=[t.pk for t in tags.values()]).values_list(
            "pk", flat=True
        )
    )
    if notes or existing_fields or existing_tags:
        if (
            len(notes) == 1
            and RESULT_SEPARATOR in notes[0].note
            and len(existing_fields) == len(fields)
        ):
            previous = json.loads(notes[0].note.split(RESULT_SEPARATOR, 1)[1])
            values = field_values(previous)
            expected = {fields[name].pk: value for name, value in values.items()}
            if (
                previous["zip_sha256"] == zip_sha256
                and existing_tags == {tags[previous["tag"]].pk}
                and {f.field_id for f in existing_fields} == set(expected)
                and all(
                    getattr(f, k) == v
                    for f in existing_fields
                    for k, v in expected[f.field_id].items()
                )
            ):
                return
        raise ParseError(
            "В карточке уже есть неполный или другой результат проверки ЭП"
        )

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
