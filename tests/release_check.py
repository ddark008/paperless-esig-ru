"""Start a release image with /init, a real worker and disposable volumes."""

import argparse
import base64
import json
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("image")
parser.add_argument("--platform", default="linux/amd64")
parser.add_argument("--base", default="ghcr.io/paperless-ngx/paperless-ngx:3.6.3")
args = parser.parse_args()

prefix = f"esig-release-{secrets.token_hex(4)}"
app, redis, network = [f"{prefix}-{suffix}" for suffix in ("app", "redis", "net")]
volumes = {name: f"{prefix}-{name}" for name in ("consume", "data", "media")}
mounts = [
    arg
    for name, volume in volumes.items()
    for arg in ("-v", f"{volume}:/usr/src/paperless/{name}:U")
]
credentials = {"username": "esig-release", "password": secrets.token_urlsafe(18)}
env = {
    "PAPERLESS_SECRET_KEY": secrets.token_urlsafe(48),
    "PAPERLESS_REDIS": f"redis://{redis}:6379",
    "PAPERLESS_ADMIN_USER": credentials["username"],
    "PAPERLESS_ADMIN_PASSWORD": credentials["password"],
    "PAPERLESS_TASK_WORKERS": "1",
    "PAPERLESS_CONSUMER_RECURSIVE": "true",
    "PAPERLESS_CONSUMER_POLLING_INTERVAL": "10",
    "PAPERLESS_CONSUMER_DELETE_DUPLICATES": "true",
    "PAPERLESS_CONSUMER_IGNORE_DIRS": '["synthetic-direct"]',
}
oidc = "allauth.socialaccount.providers.openid_connect"


def podman(*cmd, stdin=None, check=True):
    result = subprocess.run(
        ["podman", *cmd], input=stdin, check=False, capture_output=True, text=True
    )
    if check and result.returncode:
        raise RuntimeError(f"podman {cmd[0]} failed: {result.stderr.strip()}")
    return (
        result.stdout + result.stderr if cmd[0] == "logs" else result.stdout
    ).strip()


def app_env(extension):
    values = env | {"PAPERLESS_APPS": f"{oidc},paperless_esig" if extension else oidc}
    return [arg for key, value in values.items() for arg in ("-e", f"{key}={value}")]


def manage(code, *, running=True):
    command = ("python3", "manage.py", "shell", "--no-imports", "-c", code)
    if running:
        return podman("exec", app, *command)
    return podman(
        "run",
        "--rm",
        "--platform",
        args.platform,
        "--user",
        "1040:1040",
        "--network",
        network,
        "--entrypoint",
        "python3",
        *mounts,
        *app_env(True),
        args.image,
        *command[1:],
    )


def start(image, extension):
    podman(
        "run",
        "-d",
        "--name",
        app,
        "--platform",
        args.platform,
        "--user",
        "1040:1040",
        "--network",
        network,
        "-p",
        "127.0.0.1::8000",
        *mounts,
        *app_env(extension),
        image,
    )
    port = podman("port", app, "8000/tcp").rsplit(":", 1)[1]
    return f"http://127.0.0.1:{port}"


def api(path, body=None, content_type=None, *, raw=False):
    headers = {"Authorization": f"Token {token}"} if token else {}
    if content_type:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(url + path, data=body, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read() if raw else json.load(response)


def wait_for(probe, *, seconds=120):
    stop = time.monotonic() + seconds
    while time.monotonic() < stop:
        result = probe()
        if result:
            return result
        time.sleep(0.5)
    raise TimeoutError(f"Timeout waiting for {probe.__name__}")


def startup_error(reason):
    logs = podman("logs", "--tail", "60", app)
    for secret in (env["PAPERLESS_SECRET_KEY"], credentials["password"]):
        logs = logs.replace(secret, "<REDACTED>")
    return AssertionError(f"{reason}\n{logs}")


def authenticate():
    def login():
        try:
            return api("/api/token/", urllib.parse.urlencode(credentials).encode())[
                "token"
            ]
        except urllib.error.HTTPError as exc:
            if exc.code < 500:
                raise
        except OSError:
            if podman("inspect", app, "--format", "{{.State.Status}}") == "exited":
                raise startup_error("Paperless exited before accepting requests")
            return None

    try:
        return wait_for(login, seconds=360)
    except TimeoutError as exc:
        raise startup_error(str(exc)) from exc


def task_status(task_id):
    def completed():
        rows = api(f"/api/tasks/?task_id={task_id}")
        if isinstance(rows, dict):
            rows = rows["results"]
        if rows and rows[0]["status"].lower() in {"success", "failure"}:
            return rows[0]
        return None

    return wait_for(completed)["status"].lower()


def upload(name):
    boundary = secrets.token_hex(16)
    content = base64.b64decode(fixtures[name])
    payload = (
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="{name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        + content
        + f"\r\n--{boundary}--\r\n".encode()
    )
    return task_status(
        api(
            "/api/documents/post_document/",
            payload,
            f"multipart/form-data; boundary={boundary}",
        )
    )


def docs():
    return {row["title"]: row for row in api("/api/documents/")["results"]}


def merge(ids, **kwargs):
    operation = api(
        "/api/documents/merge/",
        json.dumps({"documents": ids, **kwargs}).encode(),
        "application/json",
    )
    return task_status(operation["task_id"])


def download(pk, original=False):
    return api(
        f"/api/documents/{pk}/download/?original={str(original).lower()}", raw=True
    )


token = None
try:
    assert (
        podman("image", "inspect", args.image, "--format", "{{.Os}}/{{.Architecture}}")
        == args.platform
    )
    podman("network", "create", "--internal", network)
    for volume in volumes.values():
        podman("volume", "create", volume)
    podman(
        "run",
        "-d",
        "--name",
        redis,
        "--network",
        network,
        "docker.io/library/redis:7-alpine",
    )
    fixtures = json.loads(
        podman(
            "run",
            "--rm",
            "--platform",
            args.platform,
            "--network",
            "none",
            "-i",
            "--entrypoint",
            "python3",
            args.image,
            "-",
            stdin=Path(__file__).with_name("release_fixtures.py").read_text(),
        )
    )
    url = start(args.image, True)
    token = authenticate()
    for name in ("signed.zip", "plain.pdf", "other.pdf"):
        assert upload(name) == "success", name
    signed, plain, other = [docs()[name] for name in ("signed", "plain", "other")]
    assert download(signed["id"], True) == base64.b64decode(fixtures["signed.zip"])
    assert download(signed["id"]) == base64.b64decode(fixtures["signed.pdf"])
    wait_for(
        lambda: any(
            row["id"] == signed["id"]
            for row in api("/api/documents/?query=synthetic")["results"]
        )
    )
    notes = api(f"/api/documents/{signed['id']}/notes/")
    report = json.loads(notes[0]["note"].split("\n--- JSON ---\n", 1)[1])
    assert report["summary"]["signature"] == "pass"
    assert len(signed["custom_fields"]) == 4 and len(signed["tags"]) == 1
    assert (
        merge([signed["id"], plain["id"]], archive_fallback=True, delete_originals=True)
        == "failure"
    )
    manage(
        "from documents.models import CustomFieldInstance, Document; "
        f"source = Document.objects.get(pk={signed['id']}); target = Document.objects.get(pk={plain['id']}); "
        "target.tags.add(*source.tags.all()); "
        "CustomFieldInstance.objects.bulk_create([CustomFieldInstance(document=target, field=row.field, "
        "value_text=row.value_text, value_date=row.value_date) for row in source.custom_fields.all()])"
    )
    assert (
        merge([plain["id"], other["id"]], metadata_document_id=plain["id"]) == "success"
    )
    wait_for(lambda: "plain (merged)" in docs())
    derived = docs()["plain (merged)"]
    assert not derived["tags"] and not derived["custom_fields"]
    assert download(signed["id"], True) == base64.b64decode(fixtures["signed.zip"])
    manage(
        "from pathlib import Path; from base64 import b64decode; from django.conf import settings; "
        f"(settings.CONSUMPTION_DIR / 'folder.zip').write_bytes(b64decode({fixtures['folder.zip']!r}))"
    )
    wait_for(lambda: "folder" in docs())
    wait_for(
        lambda: manage(
            "from django.conf import settings; print(any((settings.CONSUMPTION_DIR / '.paperless-esig').glob('*/complete')))"
        ).endswith("True")
    )
    assert download(docs()["folder"]["id"], True) == base64.b64decode(
        fixtures["folder.zip"]
    )
    manage(
        "from base64 import b64decode; from django.conf import settings; "
        f"(settings.CONSUMPTION_DIR / 'duplicate.zip').write_bytes(b64decode({fixtures['folder.zip']!r}))"
    )
    wait_for(
        lambda: manage(
            "from django.conf import settings; "
            "print(len(list((settings.CONSUMPTION_DIR / '.paperless-esig').glob('*/complete'))))"
        ).endswith("2")
    )
    assert len(docs()) == 5 and "duplicate" not in docs()
    print(
        "Installed image, GOST, originals, preview, worker merge and watched ZIP passed",
        flush=True,
    )

    rollback = Path(__file__).with_name("release_rollback.py").read_text()
    manage(f"payload = {fixtures['rollback.zip']!r}\n" + rollback)
    print("Failed SQLite commit retained the claimed original", flush=True)

    manage(
        "from documents.models import CustomField; "
        "CustomField.objects.filter(name='ЭП: подпись').update(data_type='integer')"
    )
    podman("rm", "-f", app)
    start(args.image, True)
    wait_for(
        lambda: podman("inspect", app, "--format", "{{.State.Status}}") == "exited",
        seconds=360,
    )
    assert "ЭП: подпись" in podman("logs", app)
    podman("rm", app)
    manage(
        "from documents.models import CustomField; "
        "CustomField.objects.filter(name='ЭП: подпись').update(data_type='string')",
        running=False,
    )
    token = None
    url = start(args.base, False)
    token = authenticate()
    assert download(signed["id"], True) == base64.b64decode(fixtures["signed.zip"])
    assert download(signed["id"]) == base64.b64decode(fixtures["signed.pdf"])
    assert api(f"/api/documents/{signed['id']}/notes/")
    print("Bootstrap conflict and stock-image rollback passed", flush=True)
finally:
    podman("rm", "-f", app, redis, check=False)
    podman("network", "rm", network, check=False)
    podman("volume", "rm", *volumes.values(), check=False)
