"""Independent signature, chain and revocation results for original bytes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path

from asn1crypto import cms as asn1_cms
from asn1crypto import crl, ocsp, pem, tsp

from paperless_esig import __version__, cms
from paperless_esig.bundle import MIB, BundleError, open_bundle
from paperless_esig.network import FetchError, Network
from paperless_esig.openssl import CryptoError, OpenSSL, signature_status

POLICY = "ru-cms-v1"
REPORT_PREFIX = "Paperless ESig RU / schema=1"
FUTURE_SKEW = timedelta(minutes=5)
DOCUMENT_SIGNING = "1.3.6.1.5.5.7.3.36"
ANY_EKU = "2.5.29.37.0"
SIGNATURE_DIGESTS = {
    "1.2.643.7.1.1.1.1": "1.2.643.7.1.1.2.2",
    "1.2.643.7.1.1.3.2": "1.2.643.7.1.1.2.2",
    "1.2.643.7.1.1.1.2": "1.2.643.7.1.1.2.3",
    "1.2.643.7.1.1.3.3": "1.2.643.7.1.1.2.3",
    "1.2.840.113549.1.1.1": "2.16.840.1.101.3.4.2.1",
    "1.2.840.113549.1.1.11": "2.16.840.1.101.3.4.2.1",
}


def state(status: str, reason: str):
    return {"status": status, "reason": reason}


def aggregate(values):
    values = list(values)
    return (
        "fail"
        if "fail" in values
        else "unknown"
        if not values or "unknown" in values
        else "pass"
    )


def load_roots():
    directory = files("paperless_esig") / "roots"
    manifest = json.loads((directory / "manifest.json").read_text())
    roots = []
    for entry in manifest:
        data = (directory / entry["file"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise RuntimeError("TRUST_BUNDLE_CHECKSUM")
        roots.append((cms.certificate(data), entry["source"]))
    if len(roots) != 5:
        raise RuntimeError("TRUST_BUNDLE_INCOMPLETE")
    return roots


def clean(value: str) -> str:
    return "".join(c if c.isprintable() else " " for c in value)[:256]


def _der(data: bytes) -> bytes:
    return pem.unarmor(data)[2] if pem.detect(data) else data


def _aia(cert):
    aia = cert.authority_information_access_value
    return [
        x["access_location"].native
        for x in aia or []
        if x["access_method"].native == "ca_issuers"
        and x["access_location"].name == "uniform_resource_identifier"
    ]


def _crl_urls(cert):
    urls = []
    for point in cert.crl_distribution_points or []:
        name = point["distribution_point"]
        if (
            name.name == "full_name"
            and point["reasons"].native is None
            and point["crl_issuer"].native is None
        ):
            urls.extend(
                n.native for n in name.chosen if n.name == "uniform_resource_identifier"
            )
    return urls


class Verifier:
    def __init__(self, directory: Path, now: datetime, roots=None):
        self.directory = directory
        self.now = now
        self.deadline = time.monotonic() + 90
        self.crypto = OpenSSL(directory, self.deadline)
        self.network = Network(
            directory,
            self.deadline,
            enabled=os.environ.get("PAPERLESS_ESIG_NETWORK") == "1",
        )
        self.roots = {
            cms.fingerprint(c): (c, source)
            for c, source in (load_roots() if roots is None else roots)
        }
        self.pem_cache = {}
        self.chain_cache = {}

    def cert_file(self, cert):
        key = cms.fingerprint(cert)
        if key not in self.pem_cache:
            self.pem_cache[key] = self.crypto.write(cms.cert_pem(cert), ".pem")
        return self.pem_cache[key]

    def chain(self, leaf, provided, when, *, purpose="any"):
        candidates = {
            cms.fingerprint(c): c
            for c in [leaf, *provided, *(r[0] for r in self.roots.values())]
        }
        failed = None
        for _ in range(8):
            queue = [(leaf,)]
            visited = set()
            attempts = 0
            while queue and attempts < 64:
                path = queue.pop(0)
                ids = tuple(cms.fingerprint(c) for c in path)
                if ids in visited:
                    continue
                visited.add(ids)
                attempts += 1
                if ids[-1] in self.roots:
                    validity = path[-1]["tbs_certificate"]["validity"]
                    if (
                        not validity["not_before"].native
                        <= when
                        < validity["not_after"].native
                    ):
                        failed = failed or state("unknown", "ROOT_OUTSIDE_VALIDITY")
                        continue
                    key = ids, when.isoformat(), purpose
                    if key not in self.chain_cache:
                        arguments = [
                            "verify",
                            "-CAfile",
                            str(self.cert_file(path[-1])),
                            "-no-CApath",
                            "-no-CAstore",
                            "-purpose",
                            purpose,
                            "-show_chain",
                            "-attime",
                            str(int(when.timestamp())),
                        ]
                        if len(path) > 2:
                            arguments.extend(
                                [
                                    "-untrusted",
                                    str(
                                        self.crypto.write(
                                            b"".join(
                                                cms.cert_pem(c) for c in path[1:-1]
                                            ),
                                            ".pem",
                                        )
                                    ),
                                ]
                            )
                        arguments.append(str(self.cert_file(leaf)))
                        self.chain_cache[key] = self.crypto.run(arguments)
                    result = self.chain_cache[key]
                    if result.ok:
                        # Only the certificates in path were available to OpenSSL.
                        if len(re.findall(rb"(?m)^depth=\d+:", result.out)) != len(
                            path
                        ):
                            failed = failed or state(
                                "unknown", "CHAIN_PATH_UNCONFIRMED"
                            )
                            continue
                        usage = leaf.key_usage_value
                        if leaf.ca or (
                            usage is not None
                            and not {
                                "digital_signature",
                                "non_repudiation",
                            }.intersection(usage.native)
                        ):
                            return state("fail", "CERTIFICATE_USAGE_INVALID"), path
                        return state("pass", "CHAIN_TRUSTED"), path
                    code = re.search(rb"error (\d+) at \d+ depth", result.err)
                    if code and int(code[1]) in {9, 10}:
                        failed = state("fail", "CERTIFICATE_TIME_INVALID")
                    elif code and int(code[1]) in {
                        7,
                        24,
                        25,
                        26,
                        32,
                        34,
                        37,
                        38,
                        79,
                    }:
                        failed = state("fail", "CERTIFICATE_INVALID")
                    elif failed is None:
                        failed = state("unknown", "CHAIN_CHECK_UNAVAILABLE")
                    continue
                if len(path) < 8:
                    queue.extend(
                        (*path, c)
                        for key, c in candidates.items()
                        if key not in ids and c.subject.dump() == path[-1].issuer.dump()
                    )
            added = False
            for cert in list(candidates.values()):
                key = cms.fingerprint(cert)
                if key in self.roots:
                    continue
                for url in _aia(cert)[:4]:
                    try:
                        path, _ = self.network.fetch(url, MIB)
                        data = path.read_bytes()
                        try:
                            fetched = [cms.certificate(data)]
                        except ValueError:
                            container = asn1_cms.ContentInfo.load(
                                _der(data), strict=True
                            )
                            fetched = [
                                x.chosen
                                for x in container["content"]["certificates"]
                                if x.name == "certificate"
                            ]
                        for candidate in fetched[:64]:
                            fingerprint = cms.fingerprint(candidate)
                            if fingerprint not in candidates and len(candidates) < 64:
                                candidates[fingerprint] = candidate
                                added = True
                    except (ValueError, TypeError, KeyError, FetchError):
                        continue
            if not added:
                break
        return failed or state("unknown", "CHAIN_INCOMPLETE"), ()

    def _crl(self, cert, issuer, url, when):
        evidence = {"kind": "CRL", "source": url}
        try:
            path, provenance = self.network.fetch(url, 32 * MIB)
            data = _der(path.read_bytes())
            parsed = crl.CertificateList.load(data, strict=True)
            body = parsed["tbs_cert_list"]
            if body["issuer"].dump() != issuer.subject.dump():
                raise ValueError("WRONG_ISSUER")
            key_usage = issuer.key_usage_value
            if key_usage is not None and "crl_sign" not in key_usage.native:
                raise ValueError("CRL_ISSUER_USAGE")
            extensions = body["crl_extensions"]
            if any(
                x["extn_id"].native
                in {"delta_crl_indicator", "issuing_distribution_point"}
                or (
                    x["critical"].native
                    and x["extn_id"].native
                    not in {"authority_key_identifier", "crl_number"}
                )
                for x in extensions
            ):
                raise ValueError("CRL_SCOPE_UNSUPPORTED")
            this_update, next_update = (
                body["this_update"].native,
                body["next_update"].native,
            )
            evidence.update(
                {
                    "this_update": this_update.isoformat(),
                    "next_update": next_update.isoformat() if next_update else None,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "source": provenance["url"],
                }
            )
            if (
                next_update is None
                or not this_update <= when <= next_update
                or this_update > self.now + FUTURE_SKEW
            ):
                raise ValueError("CRL_TIME_UNAVAILABLE")
            verified = self.crypto.run(
                [
                    "crl",
                    "-inform",
                    "DER",
                    "-in",
                    str(self.crypto.write(data)),
                    "-CAfile",
                    str(self.cert_file(issuer)),
                    "-verify",
                    "-noout",
                ]
            )
            if not verified.ok or b"verify OK" not in verified.err + verified.out:
                raise ValueError("CRL_UNTRUSTED")
            status = "pass"
            for revoked in body["revoked_certificates"]:
                if revoked["user_certificate"].native != cert.serial_number:
                    continue
                for extension in revoked["crl_entry_extensions"]:
                    name = extension["extn_id"].native
                    if (
                        name == "certificate_issuer"
                        or (
                            extension["critical"].native
                            and name not in {"crl_reason", "invalidity_date"}
                        )
                        or (
                            name == "crl_reason"
                            and extension["extn_value"].parsed.native
                            == "remove_from_crl"
                        )
                    ):
                        raise ValueError("CRL_ENTRY_UNSUPPORTED")
                if revoked["revocation_date"].native <= when:
                    status = "fail"
            evidence.update(
                state(status, "REVOKED" if status == "fail" else "NOT_REVOKED")
            )
        except (ValueError, TypeError, KeyError, FetchError, CryptoError) as error:
            evidence.update(
                state(
                    "unknown",
                    str(error)
                    if isinstance(error, (FetchError, CryptoError))
                    else "CRL_UNAVAILABLE",
                )
            )
        return evidence

    def _ocsp(self, cert, issuer, path, url, when):
        evidence = {"kind": "OCSP", "source": url}
        try:
            request_path = self.crypto.write(b"", ".ocsp-request")
            generated = self.crypto.run(
                [
                    "ocsp",
                    "-issuer",
                    str(self.cert_file(issuer)),
                    "-cert",
                    str(self.cert_file(cert)),
                    "-no_nonce",
                    "-reqout",
                    str(request_path),
                ]
            )
            if not generated.ok:
                raise ValueError("OCSP_REQUEST_ERROR")
            request_data = request_path.read_bytes()
            request_id = ocsp.OCSPRequest.load(request_data)["tbs_request"][
                "request_list"
            ][0]["req_cert"].native
            reply_path, provenance = self.network.fetch(url, MIB, request_data)
            parsed = ocsp.OCSPResponse.load(reply_path.read_bytes(), strict=True)
            if parsed["response_status"].native != "successful":
                raise ValueError("OCSP_UNSUCCESSFUL")
            basic = parsed["response_bytes"]["response"].parsed
            response = basic["tbs_response_data"]
            matches = [
                r for r in response["responses"] if r["cert_id"].native == request_id
            ]
            if len(matches) != 1:
                raise ValueError("OCSP_CERTID_MISMATCH")
            answer = matches[0]
            this_update, next_update = (
                answer["this_update"].native,
                answer["next_update"].native,
            )
            produced_at = response["produced_at"].native
            if (
                next_update is None
                or not this_update <= when <= next_update
                or not this_update <= produced_at <= next_update
                or produced_at > self.now + FUTURE_SKEW
            ):
                raise ValueError("OCSP_TIME_UNAVAILABLE")
            if any(
                x["critical"].native
                for x in (
                    *response["response_extensions"],
                    *answer["single_extensions"],
                )
            ):
                raise ValueError("OCSP_EXTENSION_UNSUPPORTED")
            untrusted = self.crypto.write(
                b"".join(cms.cert_pem(c) for c in path[:-1]), ".pem"
            )
            checked = self.crypto.run(
                [
                    "ocsp",
                    "-respin",
                    str(reply_path),
                    "-issuer",
                    str(self.cert_file(issuer)),
                    "-cert",
                    str(self.cert_file(cert)),
                    "-CAfile",
                    str(self.cert_file(path[-1])),
                    "-no-CApath",
                    "-no-CAstore",
                    "-verify_other",
                    str(untrusted),
                    "-no_nonce",
                    "-attime",
                    str(int(produced_at.timestamp())),
                ]
            )
            if not checked.ok or b"Response verify OK" not in checked.err:
                raise ValueError("OCSP_UNTRUSTED")
            value = answer["cert_status"]
            status = "pass" if value.name == "good" else "unknown"
            if value.name == "revoked":
                status = (
                    "fail" if value.chosen["revocation_time"].native <= when else "pass"
                )
            evidence.update(
                {
                    "source": provenance["url"],
                    "this_update": this_update.isoformat(),
                    "next_update": next_update.isoformat(),
                    "produced_at": produced_at.isoformat(),
                    "sha256": hashlib.sha256(reply_path.read_bytes()).hexdigest(),
                    **state(
                        status,
                        "REVOKED"
                        if status == "fail"
                        else "NOT_REVOKED"
                        if status == "pass"
                        else "OCSP_UNKNOWN",
                    ),
                }
            )
        except (ValueError, TypeError, KeyError, FetchError, CryptoError) as error:
            evidence.update(
                state(
                    "unknown",
                    str(error)
                    if isinstance(error, (FetchError, CryptoError))
                    else "OCSP_UNAVAILABLE",
                )
            )
        return evidence

    def revocation(self, path, when):
        evidence = []
        statuses = []
        for index, cert in enumerate(path[:-1]):
            issuer = path[index + 1]
            answers = [
                self._crl(cert, issuer, url, when) for url in _crl_urls(cert)[:4]
            ]
            answers.extend(
                self._ocsp(cert, issuer, path, url, when) for url in cert.ocsp_urls[:4]
            )
            evidence.extend(answers)
            values = {a["status"] for a in answers}
            if "pass" in values and "fail" in values:
                statuses.append(state("unknown", "REVOCATION_CONFLICT"))
            elif "fail" in values:
                statuses.append(state("fail", "REVOKED"))
            elif "pass" in values:
                statuses.append(state("pass", "NOT_REVOKED"))
            else:
                statuses.append(state("unknown", "REVOCATION_UNAVAILABLE"))
        status = aggregate(s["status"] for s in statuses)
        reason = next(
            (s["reason"] for s in statuses if s["status"] == status),
            "REVOCATION_UNAVAILABLE",
        )
        return state(status, reason), evidence

    def timestamp(self, signer, certs):
        attributes = [
            a
            for a in signer["unsigned_attrs"]
            if a["type"].dotted == "1.2.840.113549.1.9.16.2.14"
        ]
        if not attributes:
            return None, None
        try:
            if len(attributes) != 1 or len(attributes[0]["values"]) != 1:
                raise TypeError("TIMESTAMP_UNSUPPORTED")
            token = asn1_cms.ContentInfo.load(attributes[0]["values"][0].dump())
            data = token["content"]["encap_content_info"]["content"].parsed
            if not isinstance(data, tsp.TSTInfo):
                raise TypeError("TIMESTAMP_UNSUPPORTED")
            when = data["gen_time"].native
            if when > self.now + FUTURE_SKEW:
                raise ValueError("TIMESTAMP_IN_FUTURE")
            signers = list(token["content"]["signer_infos"])
            embedded = [
                c.chosen
                for c in token["content"]["certificates"]
                if c.name == "certificate"
            ]
            if len(signers) != 1:
                raise TypeError("TIMESTAMP_UNSUPPORTED")
            timestamp_signer = signers[0]
            if timestamp_signer["sid"].name != "issuer_and_serial_number":
                raise ValueError("TIMESTAMP_SIGNER_UNSUPPORTED")
            tsa = cms.signer_certificate(timestamp_signer, embedded)
            if tsa is None:
                raise ValueError("TIMESTAMP_CERTIFICATE_MISSING")
            trusted, path = self.chain(
                tsa, embedded + certs, when, purpose="timestampsign"
            )
            if trusted["status"] != "pass":
                raise ValueError("TIMESTAMP_UNTRUSTED")
            intermediates = path[1:-1]
            # OpenSSL searches -untrusted first. A different serial excludes a match.
            if any(cert.serial_number == tsa.serial_number for cert in intermediates):
                return None, state("unknown", "TIMESTAMP_SIGNER_AMBIGUOUS")
            ess, _ = cms.ess_status(timestamp_signer, tsa, self.crypto)
            if ess != "pass":
                raise ValueError("TIMESTAMP_ESS_UNCONFIRMED")
            signed = token["content"]
            before = (
                signed["encap_content_info"]["content"].contents,
                timestamp_signer.dump(),
            )
            signed["certificates"] = [tsa]
            restricted = token.dump()
            encoded = asn1_cms.ContentInfo.load(restricted, strict=True)["content"]
            after = (
                encoded["encap_content_info"]["content"].contents,
                encoded["signer_infos"][0].dump(),
            )
            if before != after:
                raise ValueError("TIMESTAMP_SIGNED_CONTENT_CHANGED")
            args = [
                "ts",
                "-verify",
                "-token_in",
                "-in",
                str(self.crypto.write(restricted)),
                "-data",
                str(self.crypto.write(signer["signature"].native)),
                "-CAfile",
                str(self.cert_file(path[-1])),
                "-attime",
                str(int(when.timestamp())),
            ]
            if intermediates:
                args.extend(
                    [
                        "-untrusted",
                        str(
                            self.crypto.write(
                                b"".join(cms.cert_pem(c) for c in intermediates), ".pem"
                            )
                        ),
                    ]
                )
            checked = self.crypto.run(args)
            if not checked.ok:
                raise ValueError("TIMESTAMP_NOT_CONFIRMED")
            revoked, evidence = self.revocation(path, when)
            if revoked["status"] != "pass":
                raise ValueError("TIMESTAMP_NOT_CONFIRMED")
            return when, {
                "status": "pass",
                "time": when.isoformat(),
                "chain": [cms.fingerprint(c) for c in path],
                "evidence": evidence,
            }
        except (ValueError, TypeError, KeyError, CryptoError):
            return None, state("unknown", "TIMESTAMP_NOT_CONFIRMED")

    def pair(self, pair):
        try:
            info, signers, certs = cms.parse(pair.signature.read_bytes())
        except (ValueError, TypeError, KeyError, IndexError, RecursionError):
            return [
                {
                    "file": pair.name,
                    "signature_file": pair.signature_name,
                    "index": 0,
                    "signature": state("unknown", "CMS_UNREADABLE"),
                    "certificate": state("unknown", "CERTIFICATE_UNAVAILABLE"),
                    "revocation": state("unknown", "REVOCATION_UNAVAILABLE"),
                    "time_basis": "unknown",
                }
            ]
        if not signers:
            return [
                {
                    "file": pair.name,
                    "signature_file": pair.signature_name,
                    "index": 0,
                    "signature": state("fail", "NO_SIGNERS"),
                    "certificate": state("unknown", "NO_SIGNERS"),
                    "revocation": state("unknown", "NO_SIGNERS"),
                    "time_basis": "unknown",
                }
            ]
        results = []
        for index, signer in enumerate(signers):
            row = {
                "file": pair.name,
                "signature_file": pair.signature_name,
                "index": index + 1,
                "signature": state("unknown", "CERTIFICATE_MISSING"),
                "certificate": state("unknown", "CERTIFICATE_MISSING"),
                "revocation": state("unknown", "REVOCATION_UNAVAILABLE"),
                "time_basis": "unknown",
            }
            try:
                cert = cms.signer_certificate(signer, certs)
                if cert is None:
                    results.append(row)
                    continue
                validity = cert["tbs_certificate"]["validity"]
                row.update(
                    {
                        "certificate_sha256": cms.fingerprint(cert),
                        "subject": clean(cert.subject.human_friendly),
                        "issuer": clean(cert.issuer.human_friendly),
                        "not_before": validity["not_before"].native.isoformat(),
                        "not_after": validity["not_after"].native.isoformat(),
                        "sid_sha256": hashlib.sha256(signer["sid"].dump()).hexdigest(),
                        "algorithm": signer["signature_algorithm"]["algorithm"].dotted,
                    }
                )
                digest_oid = signer["digest_algorithm"]["algorithm"].dotted
                if SIGNATURE_DIGESTS.get(row["algorithm"]) != digest_oid:
                    row["signature"] = state("unknown", "ALGORITHM_UNSUPPORTED")
                else:
                    checked = self.crypto.run(
                        [
                            "cms",
                            "-verify",
                            "-binary",
                            "-noverify",
                            "-nointern",
                            "-certfile",
                            str(self.cert_file(cert)),
                            "-inform",
                            "DER",
                            "-in",
                            str(self.crypto.write(cms.one_signer(info, signer))),
                            "-content",
                            str(pair.content),
                            "-out",
                            os.devnull,
                        ]
                    )
                    status, reason = signature_status(checked)
                    if status == "pass":
                        try:
                            ess, profile = cms.ess_status(signer, cert, self.crypto)
                        except CryptoError as error:
                            status, reason = "unknown", str(error)
                        except (
                            ValueError,
                            TypeError,
                            KeyError,
                            IndexError,
                            RecursionError,
                        ):
                            status, reason = "unknown", "ESS_UNREADABLE"
                        else:
                            row["profile"] = profile
                            if ess != "pass":
                                status, reason = ess, profile
                    row["signature"] = state(status, reason)
                timestamp, timestamp_info = self.timestamp(signer, certs)
                declared = cms.signing_time(signer)
                when = timestamp or (
                    declared
                    if declared
                    and declared <= self.now + FUTURE_SKEW
                    and row["signature"]["status"] == "pass"
                    else self.now
                )
                row.update(
                    {
                        "declared_time": declared.isoformat() if declared else None,
                        "evaluation_time": when.isoformat(),
                        "time_basis": "trusted_timestamp"
                        if timestamp
                        else "claimed"
                        if when != self.now
                        else "current",
                        "timestamp": timestamp_info,
                    }
                )
                trusted, path = self.chain(cert, certs, when)
                if trusted["status"] == "pass":
                    for depth, candidate in enumerate(path):
                        usage = candidate.extended_key_usage_value
                        allowed = (
                            {DOCUMENT_SIGNING, ANY_EKU} if depth else {DOCUMENT_SIGNING}
                        )
                        if usage is not None and not allowed.intersection(
                            oid.dotted for oid in usage
                        ):
                            trusted = state("unknown", "PURPOSE_UNSUPPORTED")
                            break
                if (
                    row["time_basis"] == "claimed"
                    and trusted["reason"] == "CERTIFICATE_TIME_INVALID"
                ):
                    trusted = state("unknown", "CERTIFICATE_TIME_UNCONFIRMED")
                row["certificate"] = trusted
                row["extended_key_usage"] = (
                    cert.extended_key_usage_value.native
                    if cert.extended_key_usage_value
                    else None
                )
                if path:
                    root_fp = cms.fingerprint(path[-1])
                    row.update(
                        {
                            "chain": [cms.fingerprint(c) for c in path],
                            "root": root_fp,
                            "root_source": self.roots[root_fp][1],
                        }
                    )
                    row["revocation"], row["evidence"] = self.revocation(path, when)
            except (CryptoError, FetchError) as error:
                for stage in ["signature", "certificate", "revocation"]:
                    if row[stage]["status"] == "unknown":
                        row[stage] = state("unknown", str(error))
            except (ValueError, TypeError, KeyError, IndexError, RecursionError):
                row.setdefault("warnings", []).append("PROFILE_UNSUPPORTED")
            results.append(row)
        return results


def check(path: Path, directory: Path, roots=None):
    now = datetime.now(UTC)
    bundle = open_bundle(path, directory)
    verifier = Verifier(directory, now, roots)
    openssl_version = verifier.crypto.run(["version"]).out.decode().strip()
    signers = [s for pair in bundle.pairs for s in verifier.pair(pair)]
    summary = {
        stage: aggregate(s[stage]["status"] for s in signers)
        for stage in ["signature", "certificate", "revocation"]
    }
    tag = (
        "ЭП: ошибка"
        if "fail" in summary.values()
        else "ЭП: не удалось проверить"
        if "unknown" in summary.values()
        or any(
            s["time_basis"] != "trusted_timestamp" or s.get("warnings") for s in signers
        )
        else "ЭП: проверена"
    )
    return {
        "schema": 1,
        "policy": POLICY,
        "checked_at": now.isoformat(),
        "version": __version__,
        "openssl": openssl_version,
        "zip_sha256": bundle.original_hash,
        "pdf": bundle.pdf_name,
        "files": [
            {
                "name": p.name,
                "sha256": p.content_hash,
                "signature": p.signature_name,
                "signature_sha256": p.signature_hash,
            }
            for p in bundle.pairs
        ],
        "unsigned": list(bundle.unsigned),
        "summary": summary,
        "tag": tag,
        "signers": signers,
    }


class ReportTooLarge(ValueError):
    pass


def render_note(result, separator):
    labels = {
        "pass": "подтверждено",
        "fail": "ошибка",
        "unknown": "не удалось проверить",
    }
    heading = (
        f"{REPORT_PREFIX}\nПроверка: {result['checked_at']}\nПроверен PDF: {result['pdf']}\n"
        f"Подпись: {labels[result['summary']['signature']]}; цепочка: {labels[result['summary']['certificate']]}; "
        f"отзыв: {labels[result['summary']['revocation']]}\n"
        "Результат относится к исходным байтам на указанные даты. signingTime — заявление подписанта, не доверенная дата. "
        "Доверие к цепочке не устанавливает квалификацию, юридическую силу или разрешённое назначение подписи.\n"
        "Ниже сохранены хеши, основания времени, корни и источники проверок.\n"
    )
    text = heading + separator + json.dumps(result, ensure_ascii=False, indent=2)
    if len(text.encode()) > 256 * 1024:
        raise ReportTooLarge("REPORT_TOO_LARGE")
    return text


def main():
    directory, original, output = map(Path, sys.argv[1:])
    if sys.platform == "linux":
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (1024**3, 1024**3))
        resource.setrlimit(resource.RLIMIT_CPU, (70, 70))
    try:
        result = check(original, directory)
    except BundleError as error:
        result = {"bundle_error": str(error)}
    with os.fdopen(
        os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
    ) as stream:
        json.dump(result, stream, ensure_ascii=False)


if __name__ == "__main__":
    main()
