import subprocess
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
    ],
)
def test_rejects_nonpublic_connections(host):
    assert not public_address(host)


def test_actual_detached_cms_passes_and_tamper_fails(tmp_path):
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
    signature = (tmp_path / "signature.der").read_bytes()
    for expected, payload in [("pass", PDF), ("fail", PDF + b"!")]:
        case = tmp_path / expected
        case.mkdir()
        path, work = pack(case, {"signed.pdf": payload, "signed.pdf.sig": signature})
        result = check(path, work, roots=[])
        assert result["summary"]["signature"] == expected, result["signers"]
        assert result["summary"]["certificate"] == "unknown"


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


def test_pinned_certificate_chain_without_revocation_evidence(tmp_path):
    from paperless_esig.cms import certificate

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
