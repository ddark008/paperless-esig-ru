.PHONY: test image integration-test

test:
	uv run pytest

image:
	podman build --format docker -t paperless-esig-ru:0.1.1 .

integration-test:
	podman run --rm --network none --entrypoint python3 \
		-e PAPERLESS_SECRET_KEY=isolated-local-regression-key \
		-e PAPERLESS_DATA_DIR=/tmp -e PAPERLESS_MEDIA_ROOT=/tmp -e PAPERLESS_LOGGING_DIR=/tmp \
		-e PYTHONPATH=/code:/usr/src/paperless/src \
		-v "${CURDIR}/src:/code:ro" -v "${CURDIR}/tests:/tests:ro" \
		localhost/paperless-esig-ru:0.1.1 \
		-c 'import os, runpy; os.environ["DJANGO_SETTINGS_MODULE"]="paperless.settings"; import django; django.setup(); runpy.run_path("/tests/paperless_regressions.py", run_name="__main__")'
