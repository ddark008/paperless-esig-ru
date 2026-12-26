import subprocess
from pathlib import Path
from zipfile import ZipFile

import pytest

from paperless_esig.bundle import BundleError, open_bundle
from paperless_esig.network import public_address
from paperless_esig.verify import check

PDF = b"%PDF-1.7\nexample bytes"


def pack(tmp_path, entries):
    bundle = tmp_path / "input.zip"
    with ZipFile(bundle, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    directory = tmp_path / "work"
    directory.mkdir()
    return bundle, directory


def test_renamed_pdf_and_signed_xml(tmp_path):
    path, work = pack(
        tmp_path,
        {
            "case/renamed.pdf": PDF,
            "case/issued.pdf.sig": b"pdf signature",
            "case/data.xml": b"<sample/>",
            "case/data.xml.sig": b"xml signature",
            "__MACOSX/case/._renamed.pdf": b"resource fork",
        },
    )
    bundle = open_bundle(path, work)
    assert bundle.pdf.read_bytes() == PDF
    assert {p.content.read_bytes() for p in bundle.pairs} == {PDF, b"<sample/>"}
    assert bundle.unsigned == ()


@pytest.mark.parametrize(
    "entries",
    [
        {"../a.pdf": PDF, "a.pdf.sig": b"signature"},
        {"a.pdf": PDF, "b.pdf": PDF, "issued.pdf.sig": b"signature"},
        {"a.pdf": PDF, "a.pdf.sig": b"signature", "A.PDF": PDF},
        {"a.pdf": PDF, "data.xml": b"x", "data.xml.sig": b"signature"},
    ],
)
def test_rejects_unsafe_or_ambiguous_archive(tmp_path, entries):
    path, work = pack(tmp_path, entries)
    with pytest.raises(BundleError):
        open_bundle(path, work)


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "169.254.169.254",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "fec0::1",
    ],
)
def test_rejects_nonpublic_connections(host):
    assert not public_address(host)


def test_actual_detached_cms_passes_and_tamper_fails(tmp_path, monkeypatch):
    from paperless_esig import cms
    from paperless_esig.openssl import CryptoError, OpenSSL

    def openssl(*args):
        subprocess.run(
            ["openssl", *args], cwd=tmp_path, check=True, capture_output=True
        )

    (tmp_path / "signed.pdf").write_bytes(PDF)
    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=Fixture",
        "-keyout",
        "key.pem",
        "-out",
        "cert.pem",
        "-days",
        "1",
    )
    openssl(
        "cms",
        "-sign",
        "-binary",
        "-in",
        "signed.pdf",
        "-signer",
        "cert.pem",
        "-inkey",
        "key.pem",
        "-outform",
        "DER",
        "-out",
        "signature.der",
    )
    expected_cert = cms.certificate((tmp_path / "cert.pem").read_bytes())
    original_run = OpenSSL.run

    def assert_selected_cert(self, args):
        if args[0] == "cms":
            assert "-nointern" in args
            isolated = Path(args[args.index("-in") + 1]).read_bytes()
            assert not cms.parse(isolated)[2]
            cert_path = Path(args[args.index("-certfile") + 1])
            actual = cms.certificate(cert_path.read_bytes())
            assert cms.fingerprint(actual) == cms.fingerprint(expected_cert)
        return original_run(self, args)

    monkeypatch.setattr(OpenSSL, "run", assert_selected_cert)
    signature = (tmp_path / "signature.der").read_bytes()
    for expected, payload in [("pass", PDF), ("fail", PDF + b"!")]:
        case = tmp_path / expected
        case.mkdir()
        path, work = pack(case, {"signed.pdf": payload, "signed.pdf.sig": signature})
        result = check(path, work, roots=[])
        assert result["summary"]["signature"] == expected, result["signers"]
        assert result["summary"]["certificate"] == "unknown"

    def unavailable_ess(*args):
        raise CryptoError("ALGORITHM_UNSUPPORTED")

    monkeypatch.setattr(cms, "ess_status", unavailable_ess)
    case = tmp_path / "ess-error"
    case.mkdir()
    path, work = pack(case, {"signed.pdf": PDF, "signed.pdf.sig": signature})
    result = check(path, work, roots=[])
    assert result["signers"][0]["signature"]["status"] == "pass"
    assert result["signers"][0]["binding"] == {
        "status": "unknown",
        "reason": "ALGORITHM_UNSUPPORTED",
    }


def test_multiple_signers_report_independently(tmp_path, monkeypatch):
    from asn1crypto import cms

    def openssl(*args):
        subprocess.run(
            ["openssl", *args], cwd=tmp_path, check=True, capture_output=True
        )

    (tmp_path / "signed.pdf").write_bytes(PDF)
    signers = []
    for signer in ("first", "second"):
        key, cert = f"{signer}.key", f"{signer}.pem"
        openssl(
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            f"/CN={signer}",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "1" if signer == "first" else "2",
        )
        signers.extend(("-signer", cert, "-inkey", key))
    openssl(
        "cms",
        "-sign",
        "-binary",
        "-in",
        "signed.pdf",
        *signers,
        "-outform",
        "DER",
        "-out",
        "signature.der",
    )
    from datetime import timedelta

    from paperless_esig import verify

    openssl(
        "cms",
        "-sign",
        "-binary",
        "-cades",
        "-in",
        "signed.pdf",
        *signers,
        "-outform",
        "DER",
        "-out",
        "both.der",
    )
    both = cms.ContentInfo.load((tmp_path / "both.der").read_bytes())
    first = verify.cms.certificate((tmp_path / "first.pem").read_bytes())
    expiry = first["tbs_certificate"]["validity"]["not_after"].native

    def evaluate(case, data, content=PDF):
        root = tmp_path / case
        root.mkdir()
        path, work = pack(root, {"signed.pdf": content, "signed.pdf.sig": data})
        return check(path, work, roots=[])

    from types import SimpleNamespace

    malformed = both.copy()
    target = next(
        s
        for s in malformed["content"]["signer_infos"]
        if s["sid"].chosen["serial_number"].native == first.serial_number
    )
    target["signature_algorithm"]["algorithm"] = "1.2.3.4.5"
    declared = next(
        a for a in target["signed_attrs"] if a["type"].native == "signing_time"
    )
    raw = declared["values"][0].contents
    bad_date = declared.dump().replace(raw, raw[:2] + b"13" + raw[4:])
    invalid = malformed.dump().replace(
        target.dump(), target.dump().replace(declared.dump(), bad_date)
    )
    with monkeypatch.context() as ctx:
        ctx.setattr(verify, "datetime", SimpleNamespace(now=lambda tz: expiry))
        report = evaluate("bad-month", invalid)
    row = next(
        r
        for r in report["signers"]
        if r["certificate_sha256"] == verify.cms.fingerprint(first)
    )
    assert row["time_basis"] == "current"
    assert row["declared_time"] is None
    (other,) = [r for r in report["signers"] if r is not row]
    assert other["declared_time"] and other["signature"]["status"] == "pass"
    assert row["signature"]["reason"] == "ALGORITHM_UNSUPPORTED"
    assert row["current"]["checks"]["validity"] == verify.state(
        "fail", "CERTIFICATE_TIME_INVALID"
    )
    assert row["certificate"]["status"] == "fail"
    assert report["tag"] == "ЭП: не удалось проверить"

    with monkeypatch.context() as ctx:

        def stamp(self, signer, certs):
            self.now = expiry
            if signer["sid"].chosen["serial_number"].native == first.serial_number:
                return expiry - timedelta(hours=1), verify.state("pass", "TEST")
            return None, None

        def chain(self, cert, certs, when):
            self.roots[verify.cms.fingerprint(cert)] = (cert, "synthetic")
            return verify.state("pass", "TEST"), (cert,)

        ctx.setattr(verify.Verifier, "timestamp", stamp)
        ctx.setattr(verify.Verifier, "chain", chain)
        ctx.setattr(
            verify.Verifier,
            "revocation",
            lambda *args: (verify.state("pass", "TEST"), []),
        )
        ctx.setattr(
            verify,
            "qualification",
            lambda c, t: dict.fromkeys(
                ["accreditation", "key_period"], verify.state("pass", "TEST")
            ),
        )
        result = evaluate("two", both.dump())
        assert result["tag"] == "ЭП: проверена"
        assert {r["time_basis"] for r in result["signers"]} == {
            "current",
            "trusted_timestamp",
        }
        historical = next(
            r for r in result["signers"] if r["time_basis"] == "trusted_timestamp"
        )
        assert historical["current"]["certificate"]["status"] == "fail"
        assert historical["historical"]["certificate"]["status"] == "pass"
        for offset, expected in [(-1, "pass"), (0, "fail"), (1, "fail")]:
            directory = tmp_path / ("boundary" + str(offset))
            directory.mkdir()
            v = verify.Verifier(directory, expiry, [])
            assert (
                v.assessment(first, [], expiry + timedelta(seconds=offset))[
                    "certificate"
                ]["status"]
                == expected
            )
        assert evaluate("tampered", both.dump(), PDF + b"!")["tag"] == "ЭП: ошибка"
        ctx.setattr(
            verify,
            "qualification",
            lambda c, t: {
                "accreditation": verify.state("pass", "TEST"),
                "key_period": verify.state(
                    "pass" if c.serial_number == first.serial_number else "unknown",
                    "TEST",
                ),
            },
        )
        assert evaluate("key", both.dump())["tag"] == "ЭП: проверена с замечаниями"
        ctx.setattr(
            verify,
            "qualification",
            lambda c, t: dict.fromkeys(
                ["accreditation", "key_period"], verify.state("pass", "TEST")
            ),
        )
        ctx.setattr(
            verify.Verifier,
            "revocation",
            lambda self, path, t: (
                verify.state(
                    "pass"
                    if path[0].serial_number == first.serial_number
                    else "unknown",
                    "REVOCATION_UNAVAILABLE",
                ),
                [],
            ),
        )
        assert evaluate("status", both.dump())["tag"] == "ЭП: проверена с замечаниями"
    for i in range(2):
        changed = both.copy()
        changed["content"]["signer_infos"][i]["signature_algorithm"]["algorithm"] = (
            "1.2.3.4.5"
        )
        result = evaluate(f"unknown-{i}", changed.dump())
        assert sorted(r["signature"]["status"] for r in result["signers"]) == [
            "pass",
            "unknown",
        ]
        assert result["tag"] == "ЭП: не удалось проверить"
    # Damage only the outer tag, leaving both element boundaries intact.
    for i in range(2):
        encoded = both["content"]["signer_infos"][i].dump()
        damaged = both.dump().replace(encoded, b"\x31" + encoded[1:])
        for changed in (False, True):
            report = evaluate(
                f"broken-{i}-{changed}", damaged, PDF + (b"!" if changed else b"")
            )
            rows = report["signers"]
            assert [r["index"] for r in rows] == [1, 2]
            assert rows[i]["signature"] == verify.state(
                "unknown", "SIGNER_INFO_UNREADABLE"
            )
            assert rows[1 - i]["signature"]["status"] == ("fail" if changed else "pass")
            assert rows[1 - i]["binding"]["status"] == "pass"
            if changed:
                assert rows[1 - i]["signature"]["reason"] == "DIGEST_MISMATCH"
            assert report["partial"]
            assert report["tag"] == (
                "ЭП: ошибка" if changed else "ЭП: не удалось проверить"
            )

    many = both.copy()
    many["content"]["signer_infos"] = list(both["content"]["signer_infos"]) * 8
    assert len(verify.cms.parse(many.dump())[1]) == 16
    many["content"]["signer_infos"].append(both["content"]["signer_infos"][0])
    with pytest.raises(ValueError, match="CMS_LIMIT"):
        verify.cms.parse(many.dump())

    with monkeypatch.context() as ctx:
        original = verify.Verifier.assessment

        def stop(self, *args):
            answer = original(self, *args)
            self.deadline = 0
            return answer

        ctx.setattr(verify.Verifier, "assessment", stop)
        timed = evaluate("expired-budget", both.dump())
        assert timed["partial"] and len(timed["signers"]) == 2
        assert timed["signers"][0]["signature"]["status"] == "pass"
        assert timed["signers"][1]["signature"]["reason"] == "CHECK_TIMEOUT"
        assert timed["tag"] == "ЭП: не удалось проверить"
    info = cms.ContentInfo.load((tmp_path / "signature.der").read_bytes())
    signer = info["content"]["signer_infos"][0]
    signature = signer["signature"].native
    signer["signature"] = signature[:-1] + bytes([signature[-1] ^ 1])
    path, work = pack(tmp_path, {"signed.pdf": PDF, "signed.pdf.sig": info.dump()})
    result = check(path, work, roots=[])
    assert sorted(row["signature"]["status"] for row in result["signers"]) == [
        "fail",
        "pass",
    ]
    assert result["summary"]["signature"] == "fail"


def assert_verifier_requests(tmp_path, path, root, monkeypatch):
    """Run real CMS verification and capture HTTP requests before any socket I/O."""
    import base64
    import json
    import os
    from unittest.mock import Mock

    from paperless_esig import network, verify

    run = subprocess.run
    endpoint = "http://synthetic.invalid/"
    sent = []

    def intercept(args, **kwargs):
        if args[-1] != "paperless_esig.network":
            return run(args, **kwargs)
        payload = json.loads(kwargs["input"])
        assert payload["url"] in {endpoint + name for name in ("issuer", "crl", "ocsp")}
        http = Mock()
        http.getresponse.return_value.status = 404
        sock = Mock()
        sock.getpeername.return_value = ("8.8.8.8", 80)
        with monkeypatch.context() as ctx:
            ctx.setattr(
                network, "resolve", lambda host, port: (2, 1, 6, "", sock.getpeername())
            )
            ctx.setattr(network.socket, "socket", lambda *args: sock)
            ctx.setattr(network.http.client, "HTTPConnection", lambda *args, **kw: http)
            assert kwargs["pass_fds"] == (payload["fd"],)
            with os.fdopen(payload["fd"], "wb", closefd=False) as output:
                result = network.request(
                    payload["url"],
                    payload["method"],
                    base64.b64decode(payload["body"]),
                    output,
                    payload["limit"],
                    payload["allowance"],
                )
        http.request.assert_called_once()
        sent.append(http.request.call_args)
        return subprocess.CompletedProcess(args, 0, json.dumps(result).encode())

    with monkeypatch.context() as ctx:
        ctx.setenv("PAPERLESS_ESIG_NETWORK", "1")
        ctx.setattr(subprocess, "run", intercept)
        ctx.setattr(verify, "_aia", lambda c: [endpoint + "issuer"])
        ctx.setattr(verify, "_crl_urls", lambda c: [endpoint + "crl"])
        ctx.setattr(type(root), "ocsp_urls", property(lambda c: [endpoint + "ocsp"]))
        for name, roots, expected in (
            ("missing-root", [], "ЭП: проверена с замечаниями"),
            ("offline-fallback", [(root, "synthetic")], "ЭП: проверена с замечаниями"),
        ):
            work = tmp_path / name
            work.mkdir()
            assert check(path, work, roots=roots)["tag"] == expected
    assert [call.args for call in sent] == [
        ("GET", "/issuer"),
        ("GET", "/crl"),
        ("POST", "/ocsp"),
    ]
    # Only the certificate identifier may be sent, never document or signature bytes.
    request = subprocess.run(
        [
            "openssl",
            "ocsp",
            "-issuer",
            "root.pem",
            "-cert",
            "leaf.pem",
            "-no_nonce",
            "-reqout",
            "-",
        ],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    ).stdout
    assert request
    for call in sent:
        headers = {
            "Host": "synthetic.invalid",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        post = call.args[0] == "POST"
        if post:
            headers["Content-Type"] = "application/ocsp-request"
        assert call.kwargs == {"headers": headers, "body": request if post else None}


def test_pinned_certificate_chain_without_revocation_evidence(tmp_path, monkeypatch):
    from datetime import UTC, datetime

    from asn1crypto import cms as asn1_cms

    from paperless_esig.cms import certificate, fingerprint
    from paperless_esig.verify import Verifier

    def openssl(*args):
        subprocess.run(
            ["openssl", *args], cwd=tmp_path, check=True, capture_output=True
        )

    (tmp_path / "signed.pdf").write_bytes(PDF)
    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=Root",
        "-keyout",
        "root.key",
        "-out",
        "root.pem",
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
    )
    openssl(
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=Signer",
        "-keyout",
        "leaf.key",
        "-out",
        "leaf.csr",
    )
    (tmp_path / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=1.3.6.1.5.5.7.3.36\n"
    )
    openssl(
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        "-CA",
        "root.pem",
        "-CAkey",
        "root.key",
        "-set_serial",
        "2",
        "-days",
        "1",
        "-extfile",
        "leaf.ext",
        "-out",
        "leaf.pem",
    )
    openssl(
        "cms",
        "-sign",
        "-binary",
        "-in",
        "signed.pdf",
        "-signer",
        "leaf.pem",
        "-inkey",
        "leaf.key",
        "-outform",
        "DER",
        "-out",
        "signature.der",
    )
    path, work = pack(
        tmp_path,
        {
            "signed.pdf": PDF,
            "signed.pdf.sig": (tmp_path / "signature.der").read_bytes(),
        },
    )
    root = certificate((tmp_path / "root.pem").read_bytes())
    result = check(path, work, roots=[(root, "synthetic fixture")])
    assert result["summary"] == {
        "signature": "pass",
        "certificate": "unknown",
        "binding": "unknown",
        "attributes": "fail",
        "revocation": "unknown",
    }
    assert result["signers"][0]["current"]["checks"]["trust"]["status"] == "pass"
    assert result["tag"] == "ЭП: проверена с замечаниями"

    openssl(
        "cms",
        "-sign",
        "-cades",
        "-binary",
        "-in",
        "signed.pdf",
        "-signer",
        "leaf.pem",
        "-inkey",
        "leaf.key",
        "-outform",
        "DER",
        "-out",
        "cades.der",
    )
    cades = tmp_path / "cades"
    cades.mkdir()
    path, work = pack(
        cades,
        {"signed.pdf": PDF, "signed.pdf.sig": (tmp_path / "cades.der").read_bytes()},
    )
    from paperless_esig.verify import classify, render_note, state

    monkeypatch.delenv("PAPERLESS_ESIG_NETWORK", raising=False)
    local = check(path, work, roots=[(root, "synthetic fixture")])
    row = local["signers"][0]
    assert row["profile"] == "CAdES-BES"
    assert local["tag"] == "ЭП: проверена с замечаниями"
    assert_verifier_requests(tmp_path, path, root, monkeypatch)
    assert (
        local["summary"]["certificate"] == local["summary"]["revocation"] == "unknown"
    )
    assert "Полное доверие не подтверждено" in render_note(local, "\n")
    assert "Метка времени — отсутствует" in render_note(local, "\n")
    for reason in ("REVOCATION_CONFLICT", "CHECK_TIMEOUT", "NO_TRUSTED_CHAIN"):
        assert (
            classify([{**row, "revocation": state("unknown", reason)}], False)
            == "ЭП: проверена с замечаниями"
        )

    conflicting = {
        **row,
        "current": {**row["current"], "evidence": [state("fail", "REVOKED")]},
    }
    assert classify([conflicting], False) == "ЭП: проверена с замечаниями"
    for stage in ("trust", "purpose", "validity"):
        checks = {**row["current"]["checks"], stage: state("unknown", "UNAVAILABLE")}
        assert (
            classify([{**row, "current": {**row["current"], "checks": checks}}], False)
            == "ЭП: проверена с замечаниями"
        )

    from types import SimpleNamespace

    from paperless_esig import verify

    expires = datetime.fromisoformat(row["not_after"])

    def timeout(*args):
        raise verify.CryptoError("CHECK_TIMEOUT")

    with monkeypatch.context() as ctx:
        ctx.setattr(verify, "datetime", SimpleNamespace(now=lambda tz: expires))
        ctx.setattr(Verifier, "chain", timeout)
        scratch = tmp_path / "expired"
        scratch.mkdir()
        expired = check(path, scratch, roots=[(root, "synthetic")])
        assert expired["tag"] == "ЭП: проверена с замечаниями"
        assert "вне срока действия сертификата" in render_note(expired, "\n")
        assert expired["partial"]
        assert expired["signers"][0]["certificate"] == state(
            "fail", "CERTIFICATE_TIME_INVALID"
        )
        assert expired["signers"][0]["current"]["checks"]["trust"] == state(
            "unknown", "CHECK_TIMEOUT"
        )

    signed = asn1_cms.ContentInfo.load((tmp_path / "cades.der").read_bytes())
    # The extra certificate is readable up to its malformed subject.
    extra = signed.copy()
    extra["content"]["certificates"].append(
        asn1_cms.CertificateChoices(name="certificate", value=root)
    )
    name = root.subject.dump()
    offset = root.dump().rindex(name)
    broken = root.dump()[:offset] + b"\x04" + root.dump()[offset + 1 :]
    case = tmp_path / "broken-chain"
    case.mkdir()
    archive, scratch = pack(
        case,
        {
            "signed.pdf": PDF,
            "signed.pdf.sig": extra.dump().replace(root.dump(), broken),
        },
    )
    current = tmp_path / "broken-chain-current"
    current.mkdir()
    untrusted = check(archive, current, roots=[(root, "synthetic")])
    assert untrusted["partial"] and untrusted["tag"] == "ЭП: проверена с замечаниями"
    assert untrusted["signers"][0]["current"]["checks"]["validity"]["status"] == "pass"
    with monkeypatch.context() as ctx:
        ctx.setattr(verify, "datetime", SimpleNamespace(now=lambda tz: expires))
        report = check(archive, scratch, roots=[(root, "synthetic")])
    result = report["signers"][0]
    assert result["signature"]["status"] == "pass"
    assert result["certificate"] == state("fail", "CERTIFICATE_TIME_INVALID")
    assert result["current"]["checks"]["trust"] == state("unknown", "CHAIN_UNREADABLE")
    assert report["partial"] and report["tag"] == "ЭП: проверена с замечаниями"

    signer = signed["content"]["signer_infos"][0]
    openssl(
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=Timestamp",
        "-keyout",
        "tsa.key",
        "-out",
        "tsa.csr",
    )
    openssl(
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=Intermediate",
        "-keyout",
        "intermediate.key",
        "-out",
        "intermediate.csr",
    )
    (tmp_path / "intermediate.ext").write_text(
        "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
    )
    openssl(
        "x509",
        "-req",
        "-in",
        "intermediate.csr",
        "-CA",
        "root.pem",
        "-CAkey",
        "root.key",
        "-set_serial",
        "4",
        "-days",
        "2",
        "-extfile",
        "intermediate.ext",
        "-out",
        "intermediate.pem",
    )
    (tmp_path / "tsa.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=critical,timeStamping\n"
    )
    openssl(
        "x509",
        "-req",
        "-in",
        "tsa.csr",
        "-CA",
        "intermediate.pem",
        "-CAkey",
        "intermediate.key",
        "-set_serial",
        "3",
        "-days",
        "2",
        "-extfile",
        "tsa.ext",
        "-out",
        "tsa.pem",
    )
    from asn1crypto import crl, pem

    def make_crl(ca, revoked=None):
        (tmp_path / "index").write_text("")
        (tmp_path / "ca.cnf").write_text(
            "[ca]\ndefault_ca=local\n[local]\ndatabase=index\n"
            f"certificate={ca}.pem\nprivate_key={ca}.key\n"
            "default_md=sha256\ndefault_crl_days=2\n"
        )
        if revoked:
            openssl("ca", "-config", "ca.cnf", "-revoke", revoked + ".pem")
        openssl("ca", "-config", "ca.cnf", "-gencrl", "-out", "list.pem")
        return crl.CertificateList.load(
            pem.unarmor((tmp_path / "list.pem").read_bytes())[2]
        )

    leaf_crl = make_crl("intermediate")
    root_crl = make_crl("root")
    revoked_crl = make_crl("root", "intermediate")
    signer_revoked = make_crl("root", "leaf")
    # DER SET ordering is canonical. Control source order after parsing.
    import time

    from asn1crypto.cms import RevocationInfoChoice

    openssl(
        "cms",
        "-sign",
        "-binary",
        "-cades",
        "-in",
        "signed.pdf",
        "-signer",
        "leaf.pem",
        "-inkey",
        "leaf.key",
        "-signer",
        "tsa.pem",
        "-inkey",
        "tsa.key",
        "-outform",
        "DER",
        "-out",
        "two.der",
    )
    oversized_cms = asn1_cms.ContentInfo.load((tmp_path / "two.der").read_bytes())
    lists = [RevocationInfoChoice(name="crl", value=root_crl)] * 65
    oversized_cms["content"]["crls"] = lists[:64]
    assert len(verify.cms.embedded_crls(oversized_cms["content"])) == 64
    oversized_cms["content"]["crls"] = lists
    for changed in (False, True):
        case = tmp_path / f"cms-crls-{changed}"
        case.mkdir()
        archive, scratch = pack(
            case,
            {
                "signed.pdf": PDF + (b"!" if changed else b""),
                "signed.pdf.sig": oversized_cms.dump(),
            },
        )
        report = check(archive, scratch, roots=[])
        assert [r["index"] for r in report["signers"]] == [1, 2]
        assert report["partial"]
        for item in report["signers"]:
            assert "CMS_CRLS_UNREADABLE" in item["warnings"]
            assert item["signature"]["status"] == ("fail" if changed else "pass")
        assert report["tag"] == (
            "ЭП: ошибка" if changed else "ЭП: проверена с замечаниями"
        )

    trusted = signed.copy()
    trusted["content"]["crls"] = lists
    case = tmp_path / "cms-crls-local"
    case.mkdir()
    archive, scratch = pack(case, {"signed.pdf": PDF, "signed.pdf.sig": trusted.dump()})
    partial = check(archive, scratch, roots=[(root, "synthetic")])
    assert partial["signers"][0]["signature"]["status"] == "pass"
    assert partial["partial"] and partial["tag"] == "ЭП: проверена с замечаниями"

    real_crl = Verifier._crl

    def check_timeout(first, second, status, changed):
        case = tmp_path / f"timeout-{status}-{changed}"
        case.mkdir()
        pair = signed.copy()
        pair["content"]["crls"] = [
            RevocationInfoChoice(name="crl", value=x) for x in (first, second)
        ]
        archive, scratch = pack(
            case,
            {
                "signed.pdf": PDF + (b"!" if changed else b""),
                "signed.pdf.sig": pair.dump(),
            },
        )
        clock = [time.monotonic()]

        def stop_after_one(*args):
            result = real_crl(*args)
            clock[0] += 90
            return result

        with monkeypatch.context() as ctx:
            ctx.setattr(verify, "time", SimpleNamespace(monotonic=lambda: clock[0]))
            read_lists = verify.cms.embedded_crls

            def ordered_lists(container):
                lists = read_lists(container)
                assert sorted(lists) == sorted([first.dump(), second.dump()])
                return sorted(lists, key=lambda data: data != first.dump())

            ctx.setattr(verify.cms, "embedded_crls", ordered_lists)
            ctx.setattr(Verifier, "_crl", stop_after_one)
            report = check(archive, scratch, roots=[(root, "synthetic")])
        assert report["partial"]
        item = report["signers"][0]["current"]
        assert item["revocation"] == state("unknown", "CHECK_TIMEOUT")
        (evidence,) = item["evidence"]
        assert evidence["status"] == status
        assert evidence["sha256"] in report["objects"]
        assert (scratch / "objects" / evidence["sha256"]).read_bytes() == first.dump()
        assert ("Есть сведения об отзыве" in render_note(report, "\n")) == (
            status == "fail"
        )
        assert report["summary"]["signature"] == ("fail" if changed else "pass")
        assert report["tag"] == (
            "ЭП: ошибка" if changed else "ЭП: проверена с замечаниями"
        )

    for first, second, status in [
        (root_crl, signer_revoked, "pass"),
        (signer_revoked, root_crl, "fail"),
    ]:
        for changed in (False, True):
            check_timeout(first, second, status, changed)

    (tmp_path / "tsa.serial").write_text("01\n")
    (tmp_path / "tsa.cnf").write_text(
        "[tsa]\ndefault_tsa=study\n[study]\nserial=tsa.serial\n"
        "signer_cert=tsa.pem\nsigner_key=tsa.key\ncerts=intermediate.pem\n"
        "signer_digest=sha256\ndefault_policy=1.2.3.4.5\ndigests=sha256\n"
        "ordering=no\ntsa_name=no\ness_cert_id_chain=no\n"
    )

    def issue_token(value):
        (tmp_path / "signature-value").write_bytes(value)
        openssl(
            "ts",
            "-query",
            "-data",
            "signature-value",
            "-sha256",
            "-cert",
            "-out",
            "request.tsq",
        )
        openssl(
            "ts",
            "-reply",
            "-config",
            "tsa.cnf",
            "-queryfile",
            "request.tsq",
            "-token_out",
            "-out",
            "token.tst",
        )
        return asn1_cms.ContentInfo.load(
            (tmp_path / "token.tst").read_bytes(), strict=True
        )

    token = issue_token(signer["signature"].native)
    assert len(token["content"]["certificates"]) == 2
    signer["unsigned_attrs"] = [
        {"type": "signature_time_stamp_token", "values": [token]},
    ]
    stamp_work = tmp_path / "timestamp"
    stamp_work.mkdir()
    verifier = Verifier(stamp_work, datetime.now(UTC), [(root, "synthetic fixture")])
    tsa = certificate((tmp_path / "tsa.pem").read_bytes())

    intermediate = certificate((tmp_path / "intermediate.pem").read_bytes())

    def with_crls(*lists):
        token["content"]["crls"] = [
            RevocationInfoChoice(name="crl", value=x) for x in lists
        ]
        signer["unsigned_attrs"] = [
            {"type": "signature_time_stamp_token", "values": [token]}
        ]
        return verifier.timestamp(signer, [])

    def check_token(name, value):
        case = tmp_path / name
        case.mkdir()
        signer["unsigned_attrs"] = [
            {"type": "signature_time_stamp_token", "values": [value]}
        ]
        archive, scratch = pack(
            case,
            {
                "signed.pdf": PDF,
                "signed.pdf.sig": signed.dump(),
                "signed.pdf.p7s": (tmp_path / "cades.der").read_bytes(),
            },
        )
        return check(archive, scratch, roots=[(root, "synthetic fixture")])

    assert with_crls(leaf_crl, signer_revoked)[0] is not None
    without_cert = signed.copy()
    without_cert["content"]["certificates"] = None
    case = tmp_path / "timestamp-no-cert"
    case.mkdir()
    archive, scratch = pack(
        case, {"signed.pdf": PDF, "signed.pdf.sig": without_cert.dump()}
    )
    no_cert = check(archive, scratch, roots=[(root, "synthetic")])
    assert no_cert["signers"][0]["time_basis"] == "trusted_timestamp"
    assert no_cert["summary"]["certificate"] == "unknown"
    assert no_cert["tag"] == "ЭП: не удалось проверить"
    revoked_result = check_token("revoked-by-token", token)
    revoked_row = revoked_result["signers"][0]
    assert revoked_row["time_basis"] == "trusted_timestamp"
    assert revoked_row["attributes"]["status"] == "pass"
    assert revoked_row["historical"]["revocation"]["status"] == "fail"
    assert revoked_row["current"]["revocation"]["status"] == "fail"
    assert revoked_result["tag"] == "ЭП: ошибка"
    assert "Сертификат подписанта или УЦ отозван" in render_note(revoked_result, "\n")
    # The other signature has no token. Its evidence must stay independent.
    other = revoked_result["signers"][1]
    assert other["signature_file"] == "signed.pdf.p7s"
    assert other["time_basis"] == "current"
    assert other["revocation"]["reason"] == "REVOCATION_UNAVAILABLE"
    assert not other["current"]["evidence"]

    oversized = token.copy()
    oversized["content"]["crls"] = [
        RevocationInfoChoice(name="crl", value=root_crl)
    ] * 65
    incomplete = check_token("oversized-crls", oversized)
    assert incomplete["partial"]
    assert incomplete["tag"] == "ЭП: проверена с замечаниями"
    assert incomplete["signers"][0]["warnings"] == ["TIMESTAMP_CRLS_UNREADABLE"]

    invalid = token.copy()
    tsa_signer = invalid["content"]["signer_infos"][0]
    tsa_signer["signature"] = bytes(len(tsa_signer["signature"].native))
    rejected = check_token("invalid-tsa", invalid)
    assert rejected["signers"][0]["time_basis"] == "current"
    assert rejected["signers"][0]["revocation"]["status"] == "fail"
    assert rejected["tag"] == "ЭП: ошибка"
    assert "Метка времени — отклонена" in render_note(rejected, "\n")

    missing = token.copy()
    missing["content"]["encap_content_info"]["content"] = None
    wrong = asn1_cms.ContentInfo(
        {"content_type": "data", "content": b"not signed data"}
    )
    for name, value in (("missing-content", missing), ("wrong-type", wrong)):
        fallback = check_token(name, value)["signers"][0]
        assert fallback["timestamp"]["status"] == "unknown"
        assert fallback["time_basis"] == "current"
        assert fallback["current"]["checks"]["trust"]["status"] == "pass"
        if name == "missing-content":
            assert fallback["revocation"]["status"] == "fail"
    signer["unsigned_attrs"] = [
        {
            "type": "signature_time_stamp_token",
            "values": [
                asn1_cms.ContentInfo.load((tmp_path / "token.tst").read_bytes())
            ],
        }
    ]
    assert verifier.timestamp(signer, [])[0] is None
    bad = root_crl.copy()
    bad["signature"] = bytes(len(bad["signature"].native))
    for lists, expected in [
        ([leaf_crl], "unknown"),
        ([leaf_crl, bad], "unknown"),
        ([leaf_crl, revoked_crl], "fail"),
        ([leaf_crl, root_crl], "pass"),
    ]:
        stamp, detail = with_crls(*lists)
        assert detail["revocation"]["status"] == expected, detail
        assert (stamp is not None) == (expected == "pass")
        assert {i["certificate"] for i in detail["evidence"]} == {
            fingerprint(tsa),
            fingerprint(intermediate),
        }
    from datetime import timedelta

    real_now = verifier.now
    verifier.now = stamp - timedelta(minutes=5)
    assert with_crls(leaf_crl, root_crl)[0] == stamp
    verifier.now -= timedelta(seconds=1)
    assert with_crls(leaf_crl, root_crl)[0] is None
    verifier.now = real_now
    for next_update in (None, crl.Time({"utc_time": stamp - timedelta(seconds=1)})):
        stale = root_crl.copy()
        stale["tbs_cert_list"]["next_update"] = next_update
        assert with_crls(leaf_crl, stale)[0] is None
    with_crls(leaf_crl, root_crl)
    later_time = expires + timedelta(minutes=1)
    assert stamp < expires < later_time
    info = token["content"]["encap_content_info"]["content"].parsed.copy()
    info["gen_time"] = later_time
    (tmp_path / "later.info").write_bytes(info.dump())
    openssl(
        "cms",
        "-sign",
        "-binary",
        "-nodetach",
        "-cades",
        "-econtent_type",
        "1.2.840.113549.1.9.16.1.4",
        "-in",
        "later.info",
        "-signer",
        "tsa.pem",
        "-inkey",
        "tsa.key",
        "-certfile",
        "intermediate.pem",
        "-outform",
        "DER",
        "-out",
        "later.tst",
    )
    later = asn1_cms.ContentInfo.load((tmp_path / "later.tst").read_bytes())
    later["content"]["crls"] = token["content"]["crls"]
    with monkeypatch.context() as ctx:
        ctx.setattr(verify, "datetime", SimpleNamespace(now=lambda tz: later_time))
        assert (
            check_token("later-alone", later)["signers"][0]["time_basis"]
            == "trusted_timestamp"
        )
        for i, values in enumerate(([token, later], [later, token])):
            signer["unsigned_attrs"] = [
                {"type": "signature_time_stamp_token", "values": values}
            ]
            assert (
                verifier.timestamp(signer, [])[1]["reason"] == "TIMESTAMP_UNSUPPORTED"
            )
            case = tmp_path / f"two-stamps-{i}"
            case.mkdir()
            archive, scratch = pack(
                case, {"signed.pdf": PDF, "signed.pdf.sig": signed.dump()}
            )
            result = check(archive, scratch, roots=[(root, "synthetic")])
            row = result["signers"][0]
            assert row["historical"]["status"] == "unknown"
            assert row["time_basis"] == "current"
            assert row["certificate"]["status"] == "fail"
            assert result["tag"] == "ЭП: проверена с замечаниями"
    with_crls(leaf_crl, root_crl)

    # A separate root keeps document CA revocation independent of TSA trust.
    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=DocRoot",
        "-keyout",
        "docs.key",
        "-out",
        "docs.pem",
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
    )
    openssl(
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=DocCA",
        "-keyout",
        "sub.key",
        "-out",
        "sub.csr",
    )
    for csr, issuer, name, ext in (
        ("sub", "docs", "sub", "intermediate"),
        ("leaf", "sub", "doc", "leaf"),
    ):
        openssl(
            "x509",
            "-req",
            "-in",
            csr + ".csr",
            "-CA",
            issuer + ".pem",
            "-CAkey",
            issuer + ".key",
            "-set_serial",
            "7",
            "-days",
            "1",
            "-extfile",
            ext + ".ext",
            "-out",
            name + ".pem",
        )
    openssl(
        "cms",
        "-sign",
        "-cades",
        "-binary",
        "-in",
        "signed.pdf",
        "-signer",
        "doc.pem",
        "-inkey",
        "leaf.key",
        "-certfile",
        "sub.pem",
        "-outform",
        "DER",
        "-out",
        "doc.der",
    )
    document = asn1_cms.ContentInfo.load((tmp_path / "doc.der").read_bytes())
    doc_signer = document["content"]["signer_infos"][0]
    doc_leaf, good_ca, bad_ca = (
        make_crl("sub"),
        make_crl("docs"),
        make_crl("docs", "sub"),
    )
    doc_token = issue_token(doc_signer["signature"].native)
    doc_token["content"]["crls"] = token["content"]["crls"]
    doc_signer["unsigned_attrs"] = [
        {"type": "signature_time_stamp_token", "values": [doc_token]}
    ]
    docs = certificate((tmp_path / "docs.pem").read_bytes())
    for ca_list, expected in [(None, "unknown"), (bad_ca, "fail"), (good_ca, "pass")]:
        document["content"]["crls"] = [
            RevocationInfoChoice(name="crl", value=x)
            for x in (doc_leaf, ca_list)
            if x is not None
        ]
        case = tmp_path / ("doc-" + expected)
        case.mkdir()
        archive, scratch = pack(
            case, {"signed.pdf": PDF, "signed.pdf.sig": document.dump()}
        )
        report = check(archive, scratch, roots=[(root, "tsa"), (docs, "documents")])
        result = report["signers"][0]
        assert result["time_basis"] == "trusted_timestamp"
        assert result["timestamp"]["revocation"]["status"] == "pass"
        assert result["historical"]["revocation"]["status"] == expected
        assert result["revocation"]["status"] == expected
        assert report["tag"] == (
            "ЭП: ошибка" if expected == "fail" else "ЭП: проверена с замечаниями"
        )

    def check_tsa_delegate(no_check):
        endpoint = "https://tsa.invalid/ocsp"
        distribution = "https://tsa.invalid/responder.crl"
        (tmp_path / "delegate.ext").write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=OCSPSigning\n"
            f"authorityInfoAccess=OCSP;URI:{endpoint}\ncrlDistributionPoints=URI:{distribution}\n"
            + ("noCheck=ignored\n" if no_check else "")
        )
        openssl(
            "x509",
            "-req",
            "-in",
            "sub.csr",
            "-CA",
            "intermediate.pem",
            "-CAkey",
            "intermediate.key",
            "-set_serial",
            "55" if no_check else "54",
            "-days",
            "1",
            "-extfile",
            "delegate.ext",
            "-out",
            "delegate.pem",
        )
        revoked = make_crl("intermediate", "delegate")
        openssl("ca", "-config", "ca.cnf", "-valid", "tsa.pem")
        openssl(
            "ocsp",
            "-issuer",
            "intermediate.pem",
            "-cert",
            "tsa.pem",
            "-no_nonce",
            "-reqout",
            "tsa.req",
        )
        openssl(
            "ocsp",
            "-index",
            "index",
            "-rsigner",
            "delegate.pem",
            "-rkey",
            "sub.key",
            "-CA",
            "intermediate.pem",
            "-reqin",
            "tsa.req",
            "-respout",
            "tsa.reply",
            "-ndays",
            "1",
        )
        stamped = issue_token(signer["signature"].native)
        stamped["content"]["crls"] = [RevocationInfoChoice(name="crl", value=root_crl)]
        original_urls = type(tsa).ocsp_urls

        def urls(cert):
            return (
                [endpoint]
                if fingerprint(cert) == fingerprint(tsa)
                else original_urls.__get__(cert)
            )

        calls = []

        def fetch(network, url, limit, body=None):
            assert url not in calls
            calls.append(url)
            if url == endpoint:
                assert body
                return tmp_path / "tsa.reply", {"url": url}
            assert url == distribution and body is None
            return tmp_path / "delegate.crl", {"url": url}

        with monkeypatch.context() as ctx:
            ctx.setattr(type(tsa), "ocsp_urls", property(urls))
            ctx.setattr(verify.Network, "fetch", fetch)
            for source, accepted in (
                [(revoked, True)] if no_check else [(leaf_crl, True), (revoked, False)]
            ):
                calls.clear()
                (tmp_path / "delegate.crl").write_bytes(source.dump())
                row = check_token(f"tsa-ocsp-{no_check}-{accepted}", stamped)[
                    "signers"
                ][0]
                assert calls == ([endpoint] if no_check else [endpoint, distribution])
                stamp_result = row["timestamp"]
                (answer,) = [a for a in stamp_result["evidence"] if a["kind"] == "OCSP"]
                assert answer["status"] == ("pass" if accepted else "unknown"), answer
                if no_check:
                    assert answer["no_check"]
                elif not accepted:
                    assert any(
                        a["reason"] == "REVOKED"
                        and a["certificate"] == answer["responder"]
                        for a in answer["responder_evidence"]
                    )
                    assert row["historical"]["status"] == "unknown"
                    assert row["current"]["checks"]["trust"]["status"] == "pass"
                assert row["time_basis"] == (
                    "trusted_timestamp" if accepted else "current"
                )

    check_tsa_delegate(False)
    check_tsa_delegate(True)
    with_crls(leaf_crl, root_crl)

    def assert_revocation_path(path, when):
        assert [fingerprint(c) for c in path] == [
            fingerprint(tsa),
            fingerprint(intermediate),
            fingerprint(root),
        ]
        return {"status": "pass"}, []

    original_run = verifier.crypto.run

    def assert_timestamp_cert(args):
        if args[0] == "ts":
            restricted = asn1_cms.ContentInfo.load(
                Path(args[args.index("-in") + 1]).read_bytes()
            )
            assert [
                fingerprint(c.chosen) for c in restricted["content"]["certificates"]
            ] == [fingerprint(tsa)]
        return original_run(args)

    monkeypatch.setattr(verifier.crypto, "run", assert_timestamp_cert)
    monkeypatch.setattr(verifier, "revocation", assert_revocation_path)
    timestamp, details = verifier.timestamp(signer, [])
    assert timestamp is not None, details
    assert details["status"] == "pass"
    signer["signature"] = b"changed signature value"
    timestamp, details = verifier.timestamp(signer, [])
    assert timestamp is None and details["status"] == "unknown"

    ambiguous_path = [tsa, SimpleNamespace(serial_number=tsa.serial_number), root]
    monkeypatch.setattr(
        verifier, "chain", lambda *args, **kwargs: ({"status": "pass"}, ambiguous_path)
    )
    timestamp, details = verifier.timestamp(signer, [])
    assert timestamp is None and details["reason"] == "TIMESTAMP_SIGNER_AMBIGUOUS"


def test_download_timeout_keeps_remaining_sources_available(tmp_path):
    import json
    import time
    from unittest.mock import patch

    from paperless_esig.network import FetchError, Network

    successful = subprocess.CompletedProcess(
        [],
        0,
        json.dumps(
            {"url": "https://second.invalid", "requests": 1, "bytes": 7}
        ).encode(),
        b"",
    )
    network = Network(tmp_path, time.monotonic() + 60)
    with patch(
        "paperless_esig.network.subprocess.run",
        side_effect=[subprocess.TimeoutExpired("test", 10), successful],
    ):
        with pytest.raises(FetchError):
            network.fetch("https://first.invalid", 100)
        assert network.fetch("https://second.invalid", 100)[1]["bytes"] == 7


def test_attribute_matrix_with_real_signatures(tmp_path, monkeypatch):
    import hashlib

    from asn1crypto import cms, tsp

    from paperless_esig.cms import certificate

    def openssl(*args):
        subprocess.run(
            ["openssl", *args], cwd=tmp_path, check=True, capture_output=True
        )

    (tmp_path / "pdf").write_bytes(PDF)
    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-noenc",
        "-subj",
        "/CN=Matrix",
        "-days",
        "2",
        "-keyout",
        "key",
        "-out",
        "cert",
    )
    openssl(
        "cms",
        "-sign",
        "-binary",
        "-cades",
        "-in",
        "pdf",
        "-signer",
        "cert",
        "-inkey",
        "key",
        "-outform",
        "DER",
        "-out",
        "cms",
    )
    cert = certificate((tmp_path / "cert").read_bytes())

    def evaluate(label, data, pdf=PDF):
        case = tmp_path / label
        case.mkdir()
        path, work = pack(case, {"doc.pdf": pdf, "doc.sig": data})
        return check(path, work, roots=[])

    from types import SimpleNamespace

    from paperless_esig import verify

    def malformed_ess(missing):
        data = cms.ContentInfo.load((tmp_path / "cms").read_bytes())
        signer = data["content"]["signer_infos"][0]
        if missing:
            signer["signed_attrs"] = [
                a
                for a in signer["signed_attrs"]
                if a["type"].native != "message_digest"
            ]
        ref = next(
            a
            for a in signer["signed_attrs"]
            if a["type"].native == "signing_certificate_v2"
        )
        # Sign the exact malformed attribute, including its unexpected OCTET STRING tag.
        value = ref["values"][0].dump()
        bad = ref.dump().replace(value, b"\x04" + value[1:])
        payload = signer["signed_attrs"].untag().dump().replace(ref.dump(), bad)
        (tmp_path / "input").write_bytes(payload)
        openssl("dgst", "-sha256", "-sign", "key", "-out", "value", "input")
        signer["signature"] = (tmp_path / "value").read_bytes()
        return data.dump().replace(ref.dump(), bad)

    expiry = cert["tbs_certificate"]["validity"]["not_after"].native
    for missing in (False, True):
        encoded = malformed_ess(missing)
        report = evaluate(f"bad-ess-{missing}", encoded)
        row = report["signers"][0]
        assert row["binding"]["reason"] == "ESS_UNREADABLE"
        assert row["current"]["checks"]["validity"]["status"] == "pass"
        assert row["attributes"]["status"] == ("fail" if missing else "unknown")
        assert row["signature"]["status"] == ("unknown" if missing else "pass")
        assert report["tag"] == (
            "ЭП: не удалось проверить" if missing else "ЭП: проверена с замечаниями"
        )
        if not missing:
            assert (
                evaluate("bad-ess-changed", encoded, PDF + b"!")["summary"]["signature"]
                == "fail"
            )
            with monkeypatch.context() as ctx:
                ctx.setattr(verify, "datetime", SimpleNamespace(now=lambda tz: expiry))
                assert (
                    evaluate("bad-ess-expired", encoded)["summary"]["certificate"]
                    == "fail"
                )

    original = (tmp_path / "cms").read_bytes()
    unsupported = cms.ContentInfo.load(original)
    unsupported["content"]["signer_infos"][0]["signature_algorithm"]["algorithm"] = (
        "1.2.3.4.99"
    )
    mismatch = evaluate("unsupported-changed", unsupported.dump(), PDF + b"!")
    assert mismatch["signers"][0]["signature"]["reason"] == "DIGEST_MISMATCH"
    assert mismatch["summary"]["binding"] == "pass"

    def unreadable(*args):
        raise ValueError("synthetic malformed field")

    for component in ("clean", "attributes", "one_signer"):
        with monkeypatch.context() as ctx:
            ctx.setattr(
                verify if component == "clean" else verify.cms, component, unreadable
            )
            ctx.setattr(verify, "datetime", SimpleNamespace(now=lambda tz: expiry))
            isolated = evaluate("failure-" + component, original)
        assert isolated["summary"]["certificate"] == "fail"
        assert isolated["summary"]["binding"] == "pass"
        assert isolated["summary"]["signature"] == (
            "unknown" if component == "one_signer" else "pass"
        )
        assert isolated["summary"]["attributes"] == (
            "unknown" if component == "attributes" else "pass"
        )
        assert isolated["tag"] == (
            "ЭП: не удалось проверить"
            if component == "one_signer"
            else "ЭП: проверена с замечаниями"
        )

    # Fail just one OpenSSL operation and keep all independent evidence.
    run = verify.OpenSSL.run
    for command in ("dgst", "cms"):

        def unavailable(engine, args, command=command):
            if args[0] == command and (
                command == "cms" or Path(args[-1]).read_bytes() == PDF
            ):
                raise verify.CryptoError("CHECK_OUTPUT_LIMIT")
            return run(engine, args)

        with monkeypatch.context() as ctx:
            ctx.setattr(verify.OpenSSL, "run", unavailable)
            ctx.setattr(verify, "datetime", SimpleNamespace(now=lambda tz: expiry))
            failed = evaluate("failure-" + command, original)
        assert failed["summary"]["certificate"] == "fail"
        assert failed["summary"]["binding"] == "pass"
        assert failed["summary"]["signature"] == (
            "unknown" if command == "cms" else "pass"
        )
        assert failed["summary"]["attributes"] == (
            "unknown" if command == "dgst" else "pass"
        )
        assert failed["tag"] == (
            "ЭП: не удалось проверить"
            if command == "cms"
            else "ЭП: проверена с замечаниями"
        )

    for name in ("content_type", "message_digest"):
        attrs = cms.ContentInfo.load(original)["content"]["signer_infos"][0][
            "signed_attrs"
        ]
        field = next(a for a in attrs if a["type"].native == name)
        value = field["values"][0].dump()
        malformed = field.dump().replace(value, b"\x0c" + value[1:])
        damaged = evaluate(
            "bad-" + name, original.replace(field.dump(), malformed), PDF + b"!"
        )
        assert damaged["summary"]["attributes"] == "fail"
        assert damaged["summary"]["binding"] == "pass"
        assert (
            damaged["signers"][0]["current"]["checks"]["validity"]["status"] == "pass"
        )
        if name == "content_type":
            assert damaged["summary"]["signature"] == "fail"

    for mode, expected in {
        "ok": ("pass", "pass", "pass"),
        "missing": ("unknown", "pass", "fail"),
        # OpenSSL rejects duplicate ESS before it can prove the signature.
        "duplicate": ("unknown", "unknown", "fail"),
        "wrong": ("pass", "fail", "fail"),
        "v1": ("pass", "pass", "fail"),
        "unsupported": ("pass", "unknown", "unknown"),
        "direct": ("pass", "unknown", "fail"),
        "noess": ("pass", "unknown", "fail"),
        "future": ("pass", "pass", "pass"),
    }.items():
        data = cms.ContentInfo.load((tmp_path / "cms").read_bytes())
        signer = data["content"]["signer_infos"][0]
        attrs = signer["signed_attrs"]
        ref = next(a for a in attrs if a["type"].native == "signing_certificate_v2")
        if mode == "missing":
            signer["signed_attrs"] = [
                a for a in attrs if a["type"].native != "message_digest"
            ]
        if mode == "duplicate":
            attrs.append(ref.copy())
        if mode == "wrong":
            ref["values"][0]["certs"][0]["cert_hash"] = bytes(32)
        if mode == "unsupported":
            ref["values"][0]["certs"][0]["hash_algorithm"] = {"algorithm": "1.2.3.4.99"}
        if mode in ("v1", "noess"):
            signer["signed_attrs"] = [
                a for a in attrs if a["type"].native != "signing_certificate_v2"
            ]
            if mode == "v1":
                signer["signed_attrs"].append(
                    cms.CMSAttribute(
                        {
                            "type": "signing_certificate",
                            "values": [
                                tsp.SigningCertificate(
                                    {
                                        "certs": [
                                            {
                                                "cert_hash": hashlib.sha1(
                                                    cert.dump()
                                                ).digest()
                                            }
                                        ]
                                    }
                                )
                            ],
                        }
                    )
                )
        if mode == "direct":
            signer["signed_attrs"] = None
        if mode == "future":
            from datetime import UTC, datetime, timedelta

            for attr in attrs:
                if attr["type"].native == "signing_time":
                    attr["values"] = [
                        cms.Time({"utc_time": datetime.now(UTC) + timedelta(days=7)})
                    ]
        signed = (
            PDF if mode == "direct" else signer["signed_attrs"].untag().dump(force=True)
        )
        (tmp_path / "input").write_bytes(signed)
        openssl("dgst", "-sha256", "-sign", "key", "-out", "value", "input")
        signer["signature"] = (tmp_path / "value").read_bytes()
        result = evaluate(mode, data.dump())
        assert (
            tuple(result["summary"][k] for k in ("signature", "binding", "attributes"))
            == expected
        ), (mode, result["signers"])
        assert result["tag"] == (
            "ЭП: ошибка"
            if mode == "wrong"
            else "ЭП: не удалось проверить"
            if expected[0] == "unknown"
            else "ЭП: проверена с замечаниями"
        )
        assert result["signers"][0]["time_basis"] == "current"
        if mode in ("wrong", "noess", "missing"):
            text = verify.render_note(result, "\n--- JSON ---\n").split(
                "\n--- JSON ---\n"
            )[0]
            assert {
                "wrong": "другой сертификат",
                "noess": "(ESS)",
                "missing": "обязательным атрибутам",
            }[mode] in text
        if mode in ("ok", "missing", "direct", "noess"):
            detached = data.copy()
            detached["content"]["certificates"] = None
            absent = evaluate(mode + "-no-cert", detached.dump())
            assert (
                absent["summary"]["signature"]
                == absent["summary"]["binding"]
                == "unknown"
            )
            assert absent["summary"]["attributes"] == (
                "unknown" if mode == "ok" else "fail"
            )
            assert absent["tag"] == ("ЭП: не удалось проверить")
            if mode == "ok":
                altered = evaluate("altered-no-cert", detached.dump(), PDF + b"!")
                assert altered["summary"]["binding"] == "unknown"
                assert (
                    altered["summary"]["attributes"]
                    == altered["summary"]["signature"]
                    == "fail"
                )
                assert altered["tag"] == "ЭП: ошибка"
        if mode in ("missing", "direct"):
            changed = evaluate(mode + "-changed", data.dump(), PDF + b"other")
            assert changed["summary"]["signature"] == (
                "unknown" if mode == "missing" else "fail"
            )
            assert changed["tag"] == (
                "ЭП: ошибка" if mode == "direct" else "ЭП: не удалось проверить"
            )
    data["content"]["signer_infos"] = []
    assert evaluate("empty", data.dump())["tag"] == "ЭП: не удалось проверить"


def test_download_uses_pinned_ip_and_tls(monkeypatch):
    import io
    import ssl
    from unittest.mock import Mock

    from paperless_esig import network

    ip = "8.8.8.8"
    sock = Mock()
    sock.getpeername.return_value = (ip, 443)
    monkeypatch.setattr(
        network.socket, "getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", (ip, 443))]
    )
    monkeypatch.setattr(network.socket, "socket", lambda *a: sock)
    context = Mock()
    monkeypatch.setattr(ssl, "create_default_context", lambda: context)
    client = Mock()
    monkeypatch.setattr(network.http.client, "HTTPConnection", client)
    response = client.return_value.getresponse.return_value
    response.status = 200
    response.getheader.side_effect = lambda name, default=None: default
    response.read.side_effect = [b"ok", b""]
    output = io.BytesIO()
    url = "https://synthetic.invalid/list%20а?q=1&b=%2B"
    assert network.request(url, "GET", b"", output, 2, 1)["bytes"] == 2
    assert output.getvalue() == b"ok"
    client.assert_called_once_with(ip, 443, timeout=3)
    sock.connect.assert_called_once_with((ip, 443))
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    context.wrap_socket.assert_called_once_with(
        sock, server_hostname="synthetic.invalid"
    )
    assert client.return_value.request.call_args.args == (
        "GET",
        "/list%20%D0%B0?q=1&b=%2B",
    )
    sock.getpeername.return_value = ("1.1.1.1", 443)
    assert (
        network.request(url, "GET", b"", output, 2, 1)["error"] == "ADDRESS_FORBIDDEN"
    )
    client.return_value.request.assert_called_once()


@pytest.mark.parametrize(
    "path", ["//ambiguous", "/%2e%2e/list", "/a%2fb", "/a%5cb", "/a%0", "/?q=%xy"]
)
def test_child_rejects_ambiguous_path_and_cleans_up(tmp_path, path):
    from paperless_esig.network import FetchError, Network

    network = Network(tmp_path, float("inf"))
    with pytest.raises(FetchError, match="URL_FORBIDDEN"):
        network.fetch("https://synthetic.invalid" + path, 100)
    assert not list(tmp_path.iterdir())


def test_private_key_period():
    from datetime import UTC, datetime, timedelta

    from asn1crypto import x509

    from paperless_esig.verify import key_period

    start = datetime(2026, 1, 1, tzinfo=UTC)
    second = timedelta(seconds=1)
    end = start + timedelta(days=7)

    def check_period(bounds, at=start):
        ext = x509.Extension(
            {"extn_id": "private_key_usage_period", "extn_value": bounds}
        )
        cert = {
            "tbs_certificate": {
                "extensions": x509.Extensions.load(x509.Extensions([ext]).dump())
            }
        }
        return key_period(cert, at)["status"]

    both = {"not_before": start, "not_after": end}
    assert [
        check_period(both, t)
        for t in (
            start - second,
            start,
            start + second,
            end - second,
            end,
            end + second,
        )
    ] == ["fail", "pass", "pass", "pass", "fail", "fail"]
    assert check_period({"not_before": start}, end) == "pass"
    assert check_period({"not_after": end}, start - second) == "pass"
    assert check_period({"not_after": start, "not_before": end}) == "unknown"
    assert (
        key_period({"tbs_certificate": {"extensions": []}}, start)["status"]
        == "unknown"
    )


def test_archive_policy():
    from paperless_esig.verify import STAGES, classify, state

    ok = state("pass", "TEST")
    unknown = state("unknown", "TEST")
    fail = state("fail", "TEST")
    checks = dict.fromkeys(("trust", "purpose", "validity", "key_period"), ok)
    checks["accreditation"] = unknown
    row = {
        **dict.fromkeys(STAGES, ok),
        "time_basis": "current",
        "current": {"checks": checks},
    }
    assert classify([row], False) == "ЭП: проверена"
    for key in ("timestamp", "attributes", "binding", "revocation"):
        assert classify([{**row, key: unknown}], False) == "ЭП: проверена с замечаниями"
    for key in ("validity", "key_period"):
        assessment = {"checks": {**checks, key: fail}}
        expired = {**row, "certificate": fail, "current": assessment}
        assert classify([expired], False) == "ЭП: проверена с замечаниями"
        assert (
            classify(
                [
                    {
                        **expired,
                        "historical": assessment,
                        "time_basis": "trusted_timestamp",
                    }
                ],
                False,
            )
            == "ЭП: ошибка"
        )
    assert (
        classify(
            [{**row, "current": {"checks": {**checks, "accreditation": fail}}}], False
        )
        == "ЭП: ошибка"
    )
    usage = state("fail", "CERTIFICATE_USAGE_INVALID")
    wrong_usage = {
        **row,
        "time_basis": "trusted_timestamp",
        "certificate": usage,
        "historical": {"checks": {**checks, "trust": usage}},
    }
    assert classify([wrong_usage], False) == "ЭП: проверена с замечаниями"
    incomplete = {**row, "signature": unknown}
    revoked = {**row, "revocation": fail}
    assert classify([row, incomplete], True) == "ЭП: не удалось проверить"
    for rows in ([revoked, incomplete], [incomplete, revoked]):
        assert classify(rows, True) == "ЭП: ошибка"
