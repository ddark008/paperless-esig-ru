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
    assert result["signers"][0]["signature"] == {
        "status": "unknown",
        "reason": "ALGORITHM_UNSUPPORTED",
    }


def test_multiple_signers_report_independently(tmp_path):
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
            "1",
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
        "certificate": "pass",
        "revocation": "unknown",
    }
    assert result["tag"] == "ЭП: не удалось проверить"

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
    assert (
        check(path, work, roots=[(root, "synthetic fixture")])["signers"][0]["profile"]
        == "CAdES-BES"
    )

    signed = asn1_cms.ContentInfo.load((tmp_path / "signature.der").read_bytes())
    signer = signed["content"]["signer_infos"][0]
    (tmp_path / "signature-value").write_bytes(signer["signature"].native)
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
        "1",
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
        "1",
        "-extfile",
        "tsa.ext",
        "-out",
        "tsa.pem",
    )
    (tmp_path / "tsa.serial").write_text("01\n")
    (tmp_path / "tsa.cnf").write_text(
        "[tsa]\ndefault_tsa=study\n[study]\nserial=tsa.serial\n"
        "signer_cert=tsa.pem\nsigner_key=tsa.key\ncerts=intermediate.pem\n"
        "signer_digest=sha256\ndefault_policy=1.2.3.4.5\ndigests=sha256\n"
        "ordering=no\ntsa_name=no\ness_cert_id_chain=no\n"
    )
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
    token = asn1_cms.ContentInfo.load(
        (tmp_path / "token.tst").read_bytes(), strict=True
    )
    assert len(token["content"]["certificates"]) == 2
    signer["unsigned_attrs"] = [
        {"type": "signature_time_stamp_token", "values": [token]},
    ]
    stamp_work = tmp_path / "timestamp"
    stamp_work.mkdir()
    verifier = Verifier(stamp_work, datetime.now(UTC), [(root, "synthetic fixture")])
    tsa = certificate((tmp_path / "tsa.pem").read_bytes())

    intermediate = certificate((tmp_path / "intermediate.pem").read_bytes())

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

    from types import SimpleNamespace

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
