"""Start a release image with /init, a real worker and disposable volumes."""

import argparse
import base64
import json
import os
import secrets
import subprocess
import sys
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
trust = prefix + "-roots"
all_volumes = [*volumes.values(), trust]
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


def create_data_volume(name, folder):
    # Initialise the real mount path so Podman copies subdirectories before chown.
    target = f"/usr/src/paperless/{folder}"
    podman("volume", "create", name)
    podman(
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{name}:{target}",
        "--entrypoint",
        "chown",
        args.image,
        "-R",
        "1040:1040",
        target,
    )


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
        *(["-v", f"{trust}:{fixtures['roots_path']}:ro"] if extension else []),
        image,
    )
    # Rootful Linux can reach the internal bridge without host port forwarding.
    if sys.platform == "linux" and os.geteuid() == 0:
        settings = json.loads(
            podman("inspect", app, "--format", "{{json .NetworkSettings.Networks}}")
        )
        return f"http://{settings[network]['IPAddress']}:8000"
    port = podman("port", app, "8000/tcp").rsplit(":", 1)[1]
    return f"http://127.0.0.1:{port}"


def api(path, body=None, content_type=None, *, raw=False):
    headers = {"Authorization": f"Token {token}"} if token else {}
    headers["Host"] = "127.0.0.1"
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
    last_error = None

    def login():
        nonlocal last_error
        try:
            return api("/api/token/", urllib.parse.urlencode(credentials).encode())[
                "token"
            ]
        except urllib.error.HTTPError as exc:
            last_error = exc.code
            if exc.code < 500:
                raise
        except OSError as exc:
            last_error = str(exc)
            if podman("inspect", app, "--format", "{{.State.Status}}") == "exited":
                raise startup_error("Paperless exited before accepting requests")
            return None

    try:
        return wait_for(login, seconds=360)
    except TimeoutError as exc:
        raise startup_error(f"{exc} ({last_error})") from exc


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
    podman("volume", "create", trust)
    for name, volume in volumes.items():
        create_data_volume(volume, name)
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
            "-v",
            f"{trust}:/test-roots",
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
    assert report["version"] == "0.3.0"
    assert report["summary"]["signature"] == "pass"
    assert (
        "Отсутствует обязательная привязка к сертификату (ESS)"
        in notes[0]["note"].split("\n--- JSON ---")[0]
    )
    tags = {tag["name"]: tag for tag in api("/api/tags/?page_size=100")["results"]}
    assert tags["ЭП: проверена с замечаниями"]["color"].lower() == "#ffda44"
    assert signed["tags"] == [
        tags["ЭП: проверена с замечаниями"]["id"]
    ]  # Synthetic CMS has no ESS.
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
    folder_doc = docs()["folder"]
    assert folder_doc["tags"] == [tags["ЭП: проверена с замечаниями"]["id"]]
    assert len(folder_doc["custom_fields"]) == 4
    yellow_note = api(f"/api/documents/{folder_doc['id']}/notes/")[0]["note"]
    yellow = json.loads(yellow_note.split("\n--- JSON ---\n", 1)[1])
    assert yellow["tag"] == "ЭП: проверена с замечаниями"
    assert yellow["summary"] == {
        "signature": "pass",
        "binding": "pass",
        "attributes": "pass",
        "certificate": "unknown",
        "revocation": "unknown",
    }
    (signer,) = yellow["signers"]
    assert signer["profile"] == "CAdES-BES"
    assert signer["algorithm"] in ("1.2.643.7.1.1.1.1", "1.2.643.7.1.1.3.2")
    assert signer["current"]["root_source"] == "synthetic"
    print("GOST CAdES-BES, synthetic chain and yellow card passed", flush=True)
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

    # Quiesce SQLite and media together. Exercise a fresh volume for each.
    podman("stop", app)
    podman("rm", app)
    mounts.clear()
    for name, old in volumes.items():
        new = old + "-restored"
        all_volumes.append(new)
        create_data_volume(new, name)
        podman(
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "1040:1040",
            "-v",
            f"{old}:/old:ro",
            "-v",
            f"{new}:/new:U",
            "--entrypoint",
            "cp",
            args.image,
            "-a",
            "/old/.",
            "/new/",
        )
        mounts.extend(["-v", f"{new}:/usr/src/paperless/{name}:U"])
    token = None
    url = start(args.image, True)
    token = authenticate()
    assert download(signed["id"], True) == base64.b64decode(fixtures["signed.zip"])
    assert download(signed["id"]) == base64.b64decode(fixtures["signed.pdf"])
    assert docs()["signed"]["custom_fields"] == signed["custom_fields"]
    assert docs()["signed"]["tags"] == signed["tags"]
    assert docs()["folder"]["tags"] == folder_doc["tags"]
    assert api(f"/api/documents/{folder_doc['id']}/notes/")[0]["note"] == yellow_note
    assert api(f"/api/documents/{signed['id']}/notes/")[0]["note"] == notes[0]["note"]
    assert any(
        row["id"] == signed["id"]
        for row in api("/api/documents/?query=synthetic")["results"]
    )
    manage("""
import os
from documents.models import Document
from documents.parsers import ParseError
from paperless_esig.integration import verify_evidence,check_duplicate,reconcile,evidence_root
assert os.geteuid()==1040
doc=Document.objects.get(title='signed')
key=verify_evidence(doc)
folder=evidence_root()/key
assert any(len(p.name)==64 for p in folder.iterdir())
assert key not in reconcile()
original=doc.source_path.read_bytes()
note=doc.notes.get().note
for replacement in (b'changed',None):
    try:
        if replacement is None:
            doc.source_path.unlink()
        else:
            doc.source_path.write_bytes(replacement)
        for fn,arg in ((verify_evidence,doc),(check_duplicate,doc.checksum)):
            try:
                fn(arg)
            except ParseError:
                pass
            else:
                raise AssertionError('damaged ZIP accepted')
        assert doc.notes.get().note==note
    finally:
        doc.source_path.write_bytes(original)
    assert verify_evidence(doc)==key
""")
    regressions = Path(__file__).with_name("paperless_regressions.py").read_text()
    manage(
        "scope={'__name__':'release'}; exec("
        + repr(regressions)
        + ",scope); scope['recheck_lifecycle']()"
    )
    history = api(f"/api/documents/{signed['id']}/notes/")
    assert len(history) == 6
    assert sum(n["note"] == "manual note" for n in history) == 1
    assert sum(n["note"].startswith("Архив ЭП / ") for n in history) == 4
    assert any(n["note"] == "Архив ЭП / " + notes[0]["note"] for n in history)
    current = docs()["signed"]
    tags = {t["name"]: t["id"] for t in api("/api/tags/?page_size=100")["results"]}
    (latest,) = [
        json.loads(n["note"].split("\n--- JSON ---\n", 1)[1])
        for n in history
        if n["note"].startswith("Paperless ESig RU /")
    ]
    assert latest["tag"] == "ЭП: проверена с замечаниями"
    assert set(current["tags"]) == {tags["manual"], tags[latest["tag"]]}
    fields = {
        f["id"]: f["name"] for f in api("/api/custom_fields/?page_size=100")["results"]
    }
    assert len(current["custom_fields"]) == 4
    assert latest["summary"]["signature"] == "pass"
    assert (
        latest["summary"]["certificate"] == latest["summary"]["revocation"] == "unknown"
    )
    assert {fields[f["field"]]: f["value"] for f in current["custom_fields"]} == {
        "ЭП: подпись": "проверена",
        "ЭП: сертификат": "не удалось проверить",
        "ЭП: отзыв": "не удалось проверить",
        "ЭП: дата проверки": latest["checked_at"][:10],
    }
    assert download(signed["id"], True) == base64.b64decode(fixtures["signed.zip"])
    print("Restored UID 1040, SQLite, media, search and evidence passed", flush=True)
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
    podman("volume", "rm", *all_volumes, check=False)
