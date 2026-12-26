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
    from asn1crypto import crl, pem

    from paperless_esig.verify import source_id

    openssl("ca", "-config", "ca.cnf", "-gencrl", "-out", "good.pem")
    good = pem.unarmor((tmp_path / "good.pem").read_bytes())[2]
    window = crl.CertificateList.load(good)["tbs_cert_list"]
    start, end = window["this_update"].native, window["next_update"].native
    second = timedelta(seconds=1)
    for t, expected in [
        (start - second, "unknown"),
        (start, "pass"),
        (end, "pass"),
        (end + second, "unknown"),
    ]:
        assert verifier._crl(leaf, ca, None, t, good)["status"] == expected
    for offset, expected in [(300, "pass"), (301, "unknown")]:
        verifier.now = start - timedelta(seconds=offset)
        assert verifier._crl(leaf, ca, None, start, good)["status"] == expected
        verifier.now = produced_at - timedelta(seconds=offset)
        assert (
            verifier._ocsp(leaf, ca, [leaf, ca], url, produced_at)["status"] == expected
        )
    verifier.now = datetime.now(UTC)
    # Re-sign synthetic responses so that only the time or status changes.
    basic = response["response_bytes"]["response"].parsed
    body = basic["tbs_response_data"]
    entry = body["responses"][0]

    def signed_response(when):
        (tmp_path / "tbs").write_bytes(body.dump(force=True))
        openssl("dgst", "-sha256", "-sign", "ca.key", "-out", "value", "tbs")
        basic["signature"] = (tmp_path / "value").read_bytes()
        response["response_bytes"]["response"] = basic
        reply.write_bytes(response.dump(force=True))
        return verifier._ocsp(leaf, ca, [leaf, ca], url, when)

    lower, upper = entry["this_update"].native, entry["next_update"].native
    for t, expected in [
        (lower - second, "unknown"),
        (lower, "pass"),
        (upper, "pass"),
        (upper + second, "unknown"),
    ]:
        assert signed_response(t)["status"] == expected
    verifier.now = upper
    for t, expected in [
        (lower - second, "unknown"),
        (lower, "pass"),
        (upper, "pass"),
        (upper + second, "unknown"),
    ]:
        body["produced_at"] = t
        assert signed_response(lower)["status"] == expected
    body["produced_at"] = produced_at
    entry["next_update"] = None
    assert signed_response(lower)["status"] == "unknown"
    entry["next_update"] = upper
    entry["cert_status"] = ocsp.CertStatus(
        name="revoked", value={"revocation_time": lower + second}
    )
    for t, expected in [
        (lower, "pass"),
        (lower + second, "fail"),
        (lower + second * 2, "fail"),
    ]:
        assert signed_response(t)["status"] == expected
    entry["cert_status"] = ocsp.CertStatus(name="unknown", value=None)
    assert signed_response(lower)["reason"] == "OCSP_UNKNOWN"
    verifier.now = datetime.now(UTC)
    with monkeypatch.context() as ctx:
        ctx.setattr(type(leaf), "ocsp_urls", property(lambda cert: [url]))
        verifier.crls = []
        assert verifier.revocation([leaf, ca], verifier.now)[0]["status"] == "unknown"
        verifier.crls = [good]
        assert verifier.revocation([leaf, ca], verifier.now)[0]["status"] == "pass"
        verifier.crls = []
    old_index = (tmp_path / "index").read_bytes()
    openssl("ca", "-config", "ca.cnf", "-revoke", "leaf.pem")
    openssl("ca", "-config", "ca.cnf", "-gencrl", "-out", "revoked.pem")
    revoked = pem.unarmor((tmp_path / "revoked.pem").read_bytes())[2]
    (tmp_path / "index").write_bytes(old_index)
    verifier.now = datetime.now(UTC)
    with monkeypatch.context() as ctx:
        ctx.setattr(type(leaf), "ocsp_urls", property(lambda cert: [url]))
        verifier.crls = [revoked]
        decision, answers = verifier.revocation([leaf, ca], verifier.now)
        assert decision["status"] == "fail"
        assert answers[1]["reason"] == "OCSP_UNKNOWN"
        assert url not in str(answers)
        verifier.crls = [revoked, good]
        assert (
            verifier.revocation([leaf, ca], verifier.now)[0]["reason"]
            == "REVOCATION_CONFLICT"
        )
        verifier.crls = []

    def assert_delegate_timeout():
        from paperless_esig import verify

        original_crl = verifier._crl
        clock = [0]

        def delayed_crl(cert, *args):
            if cert.serial_number == 45:
                clock[0] = verifier.deadline
                return verify.state("unknown", "CHECK_TIMEOUT")
            return original_crl(cert, *args)

        with monkeypatch.context() as ctx:
            ctx.setattr(type(leaf), "ocsp_urls", property(lambda cert: [url]))
            ctx.setattr(verify.time, "monotonic", lambda: clock[0])
            ctx.setattr(verifier, "_crl", delayed_crl)
            for first, expected_status in [(good, "pass"), (revoked, "fail")]:
                clock[0] = verifier.deadline - 1
                verifier.crls = [first]
                decision, answers = verifier.revocation([leaf, ca], verifier.now)
                assert answers[0]["status"] == expected_status
                assert answers[1]["reason"] == "CHECK_TIMEOUT"
                assert decision == verify.state("unknown", "CHECK_TIMEOUT")

    for name, extensions, expected in [
        ("no-check", "extendedKeyUsage=OCSPSigning\nnoCheck=ignored", "pass"),
        ("delegate", "extendedKeyUsage=OCSPSigning", "unknown"),
        ("unauthorized", "extendedKeyUsage=serverAuth", "unknown"),
    ]:
        openssl(
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-subj",
            f"/CN={name}",
            "-keyout",
            "responder.key",
            "-out",
            "responder.csr",
        )
        (tmp_path / "ext").write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n" + extensions + "\n"
        )
        openssl(
            "x509",
            "-req",
            "-in",
            "responder.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "45",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-out",
            "responder.pem",
        )
        if name == "delegate":
            openssl("ca", "-config", "ca.cnf", "-revoke", "responder.pem")
            openssl("ca", "-config", "ca.cnf", "-gencrl", "-out", "delegate-crl.pem")
            revoked_delegate = pem.unarmor(
                (tmp_path / "delegate-crl.pem").read_bytes()
            )[2]
            (tmp_path / "index").write_bytes(old_index)
        openssl(
            "ocsp",
            "-index",
            "index",
            "-rsigner",
            "responder.pem",
            "-rkey",
            "responder.key",
            "-CA",
            "ca.pem",
            "-reqin",
            "request.der",
            "-respout",
            "reply.der",
            "-ndays",
            "1",
            "-resp_key_id",
        )
        verifier.now = datetime.now(UTC)
        answer = verifier._ocsp(leaf, ca, [leaf, ca], url, verifier.now)
        assert answer["status"] == expected, (name, answer)
        assert answer["source"] == source_id(url)
        verifier.crls = [good]
        answer = verifier._ocsp(leaf, ca, [leaf, ca], url, verifier.now)
        assert answer["status"] == ("unknown" if name == "unauthorized" else "pass"), (
            answer
        )
        if name == "delegate":
            assert_delegate_timeout()
            verifier.crls = [revoked_delegate]
            from unittest.mock import patch

            response_time = datetime.fromisoformat(answer["produced_at"])
            with patch.object(
                verifier, "revocation", wraps=verifier.revocation
            ) as status_check:
                rejected = verifier._ocsp(
                    leaf, ca, [leaf, ca], url, response_time + timedelta(hours=1)
                )
            assert status_check.call_count == 1
            assert status_check.call_args.args[1] == response_time
            assert rejected["status"] == "unknown"
            (reason,) = rejected["responder_evidence"]
            assert reason["reason"] == "REVOKED"
            assert reason["certificate"] == rejected["responder"]
            verifier.crls = []
            with monkeypatch.context() as ctx:
                calls = []

                def fetch(endpoint, *args, calls=calls):
                    calls.append(endpoint)
                    assert calls == [url]
                    return reply, {"url": url}

                ctx.setattr(verifier.network, "fetch", fetch)
                ctx.setattr(type(leaf), "ocsp_urls", property(lambda cert: [url]))
                decision, sources = verifier.revocation([leaf, ca], verifier.now)
                assert calls == [url]
                assert decision["status"] == "unknown"
                assert sources[0]["responder_evidence"] == []
        verifier.crls = []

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


def test_conflict_and_budget_are_order_independent(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from paperless_esig import verify

    cert = SimpleNamespace(
        crl_distribution_points=[],
        ocsp_urls=["https://example.invalid"],
        contents=b"fake",
    )
    verifier = Verifier(tmp_path, datetime.now(UTC), [])
    monkeypatch.setattr(
        verifier, "_ocsp", lambda *args: verify.state("unknown", "OCSP_UNKNOWN")
    )
    clock = [0]
    monkeypatch.setattr(verify.time, "monotonic", lambda: clock[0])

    def answer(*args):
        clock[0] += 1
        return verify.state(args[-1], "SYNTHETIC")

    monkeypatch.setattr(verifier, "_crl", answer)

    def decide(sources, limit):
        clock[0] = 0
        verifier.crls = sources
        verifier.deadline = limit
        return verifier.revocation([cert, object()], verifier.now)

    for first, second in [("pass", "fail"), ("fail", "pass")]:
        assert decide([], 90)[0]["status"] == "unknown"
        assert decide([first], 90)[0]["status"] == first
        conflict, _ = decide([first, second], 90)
        assert conflict == verify.state("unknown", "REVOCATION_CONFLICT")
        ok = verify.state("pass", "TEST")
        checks = dict.fromkeys(("validity", "trust", "purpose", "key_period"), ok)
        row = {
            **dict.fromkeys(verify.STAGES, ok),
            "current": {"checks": checks},
            "time_basis": "current",
            "revocation": conflict,
        }
        assert verify.classify([row], False) == "ЭП: проверена с замечаниями"
        result, answers = decide([first, second], 1)
        assert result == verify.state("unknown", "CHECK_TIMEOUT")
        assert [a["status"] for a in answers] == [first]

    intermediate = SimpleNamespace(
        crl_distribution_points=[], ocsp_urls=[], contents=b"intermediate"
    )
    cert.ocsp_urls = []
    verifier.crls = ["first", "second"]
    verifier.deadline = 3
    for leaf_status in ("unknown", "fail"):
        clock[0] = 0

        def chain_answer(subject, *args, leaf_status=leaf_status):
            clock[0] += 1
            return verify.state(leaf_status if subject is cert else "fail", "SYNTHETIC")

        monkeypatch.setattr(verifier, "_crl", chain_answer)
        decision, evidence = verifier.revocation(
            [cert, intermediate, object()], verifier.now
        )
        assert len(evidence) == 3 and evidence[-1]["status"] == "fail"
        assert decision == (
            verify.state("unknown", "CHECK_TIMEOUT")
            if leaf_status == "unknown"
            else verify.state("fail", "REVOKED")
        )


def test_network_request_and_byte_limits(tmp_path, monkeypatch):
    import json

    import pytest

    from paperless_esig.network import FetchError, Network

    calls = []

    def download(args, **kwargs):
        payload = json.loads(kwargs["input"])
        calls.append((payload["allowance"], payload["limit"]))
        return subprocess.CompletedProcess(
            args,
            0,
            json.dumps(
                {"requests": 1, "bytes": payload["limit"], "url": payload["url"]}
            ).encode(),
        )

    monkeypatch.setattr(subprocess, "run", download)
    for count, size in [(16, 1), (2, 32 * 1024 * 1024)]:
        calls.clear()
        network = Network(tmp_path, float("inf"))
        for i in range(count):
            network.fetch(f"https://synthetic.invalid/{i}", size)
        assert calls == [(16 - i, size) for i in range(count)]
        assert network.bytes == count * size
        assert network.requests == count
        with pytest.raises(FetchError, match="NETWORK_BUDGET"):
            network.fetch("https://synthetic.invalid/over", 1)
        assert len(calls) == count
