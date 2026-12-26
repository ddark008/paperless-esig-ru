from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError
from documents.models import Document
from documents.parsers import ParseError

from paperless_esig.integration import recheck


class Command(BaseCommand):
    help = "Повторно проверить один подписанный ZIP и сохранить историю."

    def add_arguments(self, parser):
        parser.add_argument("document_id", type=int)

    def handle(self, *args, **options):
        try:
            return recheck(options["document_id"])
        except Document.DoesNotExist as error:
            raise CommandError("Не найден исходный подписанный ZIP") from error
        except ParseError as error:
            raise CommandError(str(error)) from error
        except (DatabaseError, OSError, ValueError, KeyError, TypeError) as error:
            raise CommandError("Не удалось сохранить проверку ЭП") from error
