from functools import wraps

from django.apps import AppConfig


class ESigConfig(AppConfig):
    name = "paperless_esig"

    def ready(self):
        from documents import bulk_edit
        from documents.signals import (
            document_consumption_finished,
            document_consumption_started,
        )
        from documents.signals.handlers import add_to_index

        from paperless_esig.integration import (
            index_after_commit,
            on_consumed,
            on_started,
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

        # Paperless 3.5.1 calls this validator at the API and under the write lock.
        bulk_edit.validate_merge_as_versions_state = validate_merge_with_esig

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
