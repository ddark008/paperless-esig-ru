from contextvars import ContextVar
from functools import wraps

from django.apps import AppConfig


class ESigConfig(AppConfig):
    name = "paperless_esig"

    def ready(self):
        from django.conf import settings
        from django.db.models import Q
        from documents import bulk_edit
        from documents.consumer import ConsumerPlugin
        from documents.data_models import DocumentMetadataOverrides
        from documents.models import CustomField, Document, Tag
        from documents.serialisers import (
            DocumentVersionSerializer,
            PostDocumentSerializer,
        )
        from documents.signals import (
            document_consumption_finished,
            document_consumption_started,
        )
        from documents.signals.handlers import add_to_index
        from documents.tasks import consume_file
        from rest_framework.exceptions import ValidationError

        from paperless_esig.bundle import MAX_ZIP
        from paperless_esig.intake import HOLDING_DIR, protect_consume_task
        from paperless_esig.integration import (
            DATE_FIELD,
            FIELDS,
            TAGS,
            index_after_commit,
            on_consumed,
            on_started,
            protect_pre_consume_source,
        )
        from paperless_esig.parser import ZIP

        validate_merge = bulk_edit.validate_merge_as_versions_state

        @wraps(validate_merge)
        def validate_merge_with_esig(documents, root_document_id):
            if any(document.mime_type == ZIP for document in documents):
                raise ValueError(
                    "Подписанный ZIP и другие версии храните отдельными документами"
                )
            return validate_merge(documents, root_document_id)

        # Paperless calls this validator at the API and under the write lock.
        bulk_edit.validate_merge_as_versions_state = validate_merge_with_esig

        merging = ContextVar("esig_merging", default=False)
        merge = bulk_edit.merge
        resolve_source = bulk_edit._resolve_root_and_source_doc
        from_document = DocumentMetadataOverrides.from_document

        @wraps(merge)
        def merge_with_esig(doc_ids, **kwargs):
            # Paperless deletes every version of a selected root after merging.
            if (
                kwargs.get("delete_originals")
                and Document.objects.filter(
                    Q(pk__in=doc_ids) | Q(root_document_id__in=doc_ids), mime_type=ZIP
                ).exists()
            ):
                raise ValueError("Нельзя удалить ZIP из истории версий при объединении")
            token = merging.set(True)
            try:
                return merge(doc_ids, **kwargs)
            finally:
                merging.reset(token)

        @wraps(resolve_source)
        def resolve_merge_source(*args, **kwargs):
            pair = resolve_source(*args, **kwargs)
            if merging.get() and pair.source_doc.mime_type == ZIP:
                raise ValueError(
                    "Подписанный ZIP нельзя использовать при объединении PDF"
                )
            return pair

        @wraps(from_document)
        def merge_metadata(document):
            if merging.get() and document.mime_type == ZIP:
                raise ValueError(
                    "Подписанный ZIP нельзя использовать как источник метаданных"
                )
            overrides = from_document(document)
            if merging.get():
                field_names = [DATE_FIELD, *(name for name, _ in FIELDS.values())]
                fields = CustomField.objects.filter(name__in=field_names).values_list(
                    "pk", flat=True
                )
                tags = set(
                    Tag.objects.filter(name__in=TAGS).values_list("pk", flat=True)
                )
                for pk in fields:
                    overrides.custom_fields.pop(pk, None)
                overrides.tag_ids = [pk for pk in overrides.tag_ids if pk not in tags]
            return overrides

        bulk_edit.merge = merge_with_esig
        bulk_edit._resolve_root_and_source_doc = resolve_merge_source
        DocumentMetadataOverrides.from_document = staticmethod(merge_metadata)

        validate_upload = PostDocumentSerializer.validate_document

        @wraps(validate_upload)
        def validate_zip_upload(serializer, document):
            if document.size > MAX_ZIP:
                header = document.file.read(4)
                document.file.seek(0)
                if header.startswith(b"PK") or document.name.lower().endswith(".zip"):
                    raise ValidationError("ZIP превышает 128 МиБ")
            return validate_upload(serializer, document)

        PostDocumentSerializer.validate_document = validate_zip_upload
        # Paperless binds this method before Django calls ready().
        DocumentVersionSerializer.validate_document = (
            PostDocumentSerializer().validate_document
        )
        settings.CONSUMER_IGNORE_DIRS = [*settings.CONSUMER_IGNORE_DIRS, HOLDING_DIR]
        consume_file.run = protect_consume_task(consume_file)
        ConsumerPlugin.run_pre_consume_script = protect_pre_consume_source(
            ConsumerPlugin.run_pre_consume_script
        )

        document_consumption_started.connect(
            on_started, dispatch_uid="paperless_esig.prepare", weak=False
        )

        document_consumption_finished.disconnect(add_to_index)
        document_consumption_finished.connect(
            on_consumed, dispatch_uid="paperless_esig.store", weak=False
        )
        document_consumption_finished.connect(
            index_after_commit, dispatch_uid="paperless_esig.index", weak=False
        )
