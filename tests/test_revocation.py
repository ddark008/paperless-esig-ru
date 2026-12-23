"""Exercise signed synthetic OCSP and CRL evidence without network access."""

import subprocess
from datetime import UTC, datetime, timedelta

from asn1crypto import ocsp

from paperless_esig.cms import certificate
from paperless_esig.verify import Verifier


def test_revocation_evidence_uses_its_own_time_and_scope(tmp_path, monkeypatch):
    def openssl(*args):
        subprocess.run(
            ["openssl", *args], cwd=tmp_path, check=True, capture_output=True
        )

    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-noenc",
        "-subj",
        "/CN=Synthetic CA",
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    )
    openssl(
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-noenc",
        "-subj",
        "/CN=Synthetic leaf",
        "-keyout",
        "leaf.key",
        "-out",
        "leaf.csr",
    )
    (tmp_path / "newcerts").mkdir()
    (tmp_path / "index").touch()
    (tmp_path / "serial").write_text("01\n")
    (tmp_path / "ca.cnf").write_text(
        "[ca]\ndefault_ca=local\n[local]\ndatabase=index\nnew_certs_dir=newcerts\n"
        "certificate=ca.pem\nprivate_key=ca.key\nserial=serial\ndefault_md=sha256\n"
        "default_days=1\ndefault_crl_days=1\npolicy=policy\n[policy]\ncommonName=supplied\n"
    )
    openssl(
        "ca",
        "-config",
        "ca.cnf",
        "-batch",
        "-in",
        "leaf.csr",
        "-out",
        "leaf.pem",
        "-notext",
    )
    openssl(
        "ocsp",
        "-issuer",
        "ca.pem",
        "-cert",
        "leaf.pem",
        "-no_nonce",
        "-reqout",
        "request.der",
    )
    openssl(
        "ocsp",
        "-index",
        "index",
        "-rsigner",
        "ca.pem",
        "-rkey",
        "ca.key",
        "-CA",
        "ca.pem",
        "-reqin",
        "request.der",
        "-respout",
        "reply.der",
        "-ndays",
        "1",
    )

    ca = certificate((tmp_path / "ca.pem").read_bytes())
    leaf = certificate((tmp_path / "leaf.pem").read_bytes())
    work = tmp_path / "work"
    work.mkdir()
    verifier = Verifier(work, datetime.now(UTC), [(ca, "synthetic fixture")])
    now = verifier.now
    url = "https://synthetic.invalid"
    reply = tmp_path / "reply.der"
    response = ocsp.OCSPResponse.load(reply.read_bytes())
    produced_at = (
        response["response_bytes"]["response"]
        .parsed["tbs_response_data"]["produced_at"]
        .native
    )
    monkeypatch.setattr(verifier.network, "fetch", lambda *args: (reply, {"url": url}))
    assert verifier._ocsp(leaf, ca, [leaf, ca], url, now)["status"] == "pass"
    assert (
        verifier._ocsp(leaf, ca, [leaf, ca], url, produced_at - timedelta(seconds=2))[
            "status"
        ]
        == "unknown"
    )
    verifier.now = produced_at - timedelta(minutes=6)
    assert verifier._ocsp(leaf, ca, [leaf, ca], url, produced_at)["status"] == "unknown"
    verifier.now = now

    openssl(
        "ca", "-config", "ca.cnf", "-revoke", "leaf.pem", "-crl_reason", "removeFromCRL"
    )
    openssl("ca", "-config", "ca.cnf", "-gencrl", "-out", "list.pem")
    reply = tmp_path / "list.pem"
    assert verifier._crl(leaf, ca, url, datetime.now(UTC))["status"] == "unknown"


def test_offline_mode_never_invokes_downloader(tmp_path, monkeypatch):
    from paperless_esig.network import FetchError, Network

    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: None)
    network = Network(tmp_path, float("inf"), enabled=False)
    try:
        network.fetch("https://synthetic.invalid", 1024)
    except FetchError as error:
        assert str(error) == "NETWORK_DISABLED"
    else:
        raise AssertionError("Offline verifier accepted a network request")
