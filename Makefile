.PHONY: test image integration-test release-test

test:
	uv run pytest

image:
	podman build --format docker -t paperless-esig-ru:0.1.3 .

integration-test:
	podman run --rm --network none --entrypoint python3 \
		-e PAPERLESS_SECRET_KEY=isolated-local-regression-key \
		-e PAPERLESS_DATA_DIR=/tmp -e PAPERLESS_MEDIA_ROOT=/tmp -e PAPERLESS_LOGGING_DIR=/tmp \
		-e PYTHONPATH=/code:/usr/src/paperless/src \
		-v "${CURDIR}/src:/code:ro" -v "${CURDIR}/tests:/tests:ro" \
		localhost/paperless-esig-ru:0.1.3 \
		-c 'import os, runpy; os.environ["DJANGO_SETTINGS_MODULE"]="paperless.settings"; import django; django.setup(); runpy.run_path("/tests/paperless_regressions.py", run_name="__main__")'

PLATFORM ?= linux/amd64
IMAGE ?= localhost/paperless-esig-ru:0.1.3
PAPERLESS_BASE ?= ghcr.io/paperless-ngx/paperless-ngx:3.5.1

release-test:
	python3 tests/release_check.py "$(IMAGE)" --platform "$(PLATFORM)" --base "$(PAPERLESS_BASE)"
