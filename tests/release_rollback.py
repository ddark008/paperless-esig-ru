"""Run in a Django shell with payload set to a synthetic base64 ZIP."""

from base64 import b64decode
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from django.conf import settings
from django.db import OperationalError, connection
from documents.data_models import ConsumableDocument, DocumentSource
from documents.models import Document
from documents.tasks import consume_file

from paperless_esig.integration import reconcile, verify_evidence

source = Path(settings.CONSUMPTION_DIR) / "synthetic-direct" / "rollback.zip"
source.parent.mkdir(exist_ok=True)
original = b64decode(payload)  # noqa: F821 - provided by release_check.py
source.write_bytes(original)
before = set(reconcile())
commit = connection._commit


def fail_zip_commit():
    if Document.objects.filter(title="rollback").exists():
        raise OperationalError("synthetic commit failure")
    return commit()


with patch.object(connection, "_commit", side_effect=fail_zip_commit):
    result = consume_file.apply(
        args=[
            ConsumableDocument(
                source=DocumentSource.ConsumeFolder, original_file=source
            )
        ],
        task_id=str(uuid4()),
        throw=False,
    )
    assert result.failed() and "synthetic commit failure" in str(result.result)
assert not Document.objects.filter(title="rollback").exists()
orphans = set(reconcile()) - before
assert len(orphans) == 1
holding = source.parent.parent / ".paperless-esig"
assert any(path.read_bytes() == original for path in holding.glob("*/original"))
retained = next(
    path for path in holding.glob("*/original") if path.read_bytes() == original
)
recovery = source.with_name("recovered.zip")
recovery.write_bytes(retained.read_bytes())
result = consume_file.apply(
    args=[
        ConsumableDocument(source=DocumentSource.ConsumeFolder, original_file=recovery)
    ],
    task_id=str(uuid4()),
    throw=True,
)
restored = Document.objects.get(pk=result.result["document_id"])
assert restored.title == "recovered" and restored.source_path.read_bytes() == original

assert verify_evidence(restored) not in orphans
assert set(reconcile()) - before == orphans
