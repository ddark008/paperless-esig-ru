"""Own automatic ZIP inputs before Paperless can delete them."""

import hashlib
import json
import logging
import os
import shutil
import stat
from dataclasses import replace
from functools import wraps
from pathlib import Path

from django.conf import settings
from documents.data_models import DocumentSource
from documents.models import Document
from documents.parsers import ParseError

from paperless_esig.bundle import MAX_ZIP, digest
from paperless_esig.integration import check_duplicate
from paperless_esig.parser import ZIP

HOLDING_DIR = ".paperless-esig"
logger = logging.getLogger(__name__)


def protect_consume_task(task):
    run = task.run

    @wraps(run)
    def protected(input_doc, overrides=None):
        source = input_doc.original_file
        inbox = Path(settings.CONSUMPTION_DIR).resolve()
        if input_doc.mime_type != ZIP:
            return run(input_doc, overrides)
        if input_doc.source != DocumentSource.ConsumeFolder:
            check_duplicate(digest(source))
            return run(input_doc, overrides)
        holding = inbox / HOLDING_DIR
        if not source.is_relative_to(inbox) or source.is_relative_to(holding):
            raise ParseError(
                "Автоматический импорт ZIP требует вход в настроенной папке consume"
            )

        task_id = task.request.id
        if not task_id:
            raise ParseError("Для захвата ZIP требуется идентификатор задачи")
        holding.mkdir(mode=0o700, exist_ok=True)
        info = holding.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise ParseError(
                "Каталог восстановления ЭП должен принадлежать воркеру и иметь права 0700"
            )
        key = hashlib.sha256(task_id.encode()).hexdigest()
        job = holding / key
        try:
            job.mkdir(mode=0o700)
        except FileExistsError as error:
            raise ParseError(
                f"Задача ZIP уже обрабатывалась. Проверьте каталог восстановления {key}"
            ) from error

        original = job / "original"
        work = job / "work"
        work.mkdir()
        (job / "source.json").write_text(
            json.dumps({"task_id": task_id, "path": str(source.relative_to(inbox))}),
            encoding="utf-8",
        )
        os.rename(source, original)
        if (
            not stat.S_ISREG(original.lstat().st_mode)
            or original.stat().st_size > MAX_ZIP
        ):
            raise ParseError(
                f"Входной ZIP не является обычным файлом или превышает лимит. Копия оставлена в {key}"
            )
        checksum = digest(original)
        working = work / source.name
        shutil.copy2(original, working)
        if digest(working) != checksum or digest(original) != checksum:
            raise ParseError(f"ZIP изменился при захвате. Копия оставлена в {key}")

        try:
            check_duplicate(checksum)
            result = run(
                replace(
                    input_doc,
                    original_file=working,
                    original_path=input_doc.original_path or source,
                ),
                overrides,
            )
        finally:
            try:
                if (
                    working.exists()
                    and digest(original) == checksum
                    and digest(working) == checksum
                ):
                    working.unlink()
            except OSError:
                logger.warning(
                    "Could not clean up ZIP work copy %s", key, exc_info=True
                )
        document_id = None
        if result:
            document_id = result.get("document_id")
            if not result.get("duplicate_in_trash"):
                document_id = document_id or result.get("duplicate_of")
        if document_id:
            document = Document.objects.filter(
                pk=document_id, checksum=checksum
            ).first()
            try:
                if (
                    document
                    and digest(document.source_path) == checksum
                    and digest(original) == checksum
                ):
                    original.unlink()
                    (job / "complete").touch()
                    return result
            except OSError:
                logger.warning(
                    "Could not confirm ZIP cleanup for %s", key, exc_info=True
                )
        logger.warning("ZIP retained in recovery directory %s", key)
        return result

    return protected
