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
from asn1crypto import core, crl, ocsp, pem, tsp

from paperless_esig import __version__, cms
from paperless_esig.bundle import MIB, BundleError, open_bundle
from paperless_esig.network import FetchError, Network
from paperless_esig.openssl import CryptoError, OpenSSL, signature_status

POLICY = "ru-cms-v2.2"
LOCAL_TAG = "ЭП: проверена с замечаниями"
REPORT_PREFIX = "Paperless ESig RU / schema=2"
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


def source_id(url):
    # Certificate URLs may contain credentials even in path segments.
    return "url-sha256:" + hashlib.sha256(url.encode()).hexdigest()


def key_period(cert, when):
    try:
        periods = [
            e["extn_value"].parsed
            for e in cert["tbs_certificate"]["extensions"]
            if e["extn_id"].dotted == "2.5.29.16"
        ]
        if not periods:
            return state("unknown", "KEY_PERIOD_UNPROVEN")
        (period,) = periods
        start, end = (period[k].native for k in ("not_before", "not_after"))
        if (not start and not end) or (start and end and start >= end):
            return state("unknown", "KEY_PERIOD_INVALID")
        valid = (not start or start <= when) and (not end or when < end)
        return {
            **(
                state("pass", "IN_PERIOD")
                if valid
                else state("fail", "KEY_TIME_INVALID")
            ),
            "not_before": start.isoformat() if start else None,
            "not_after": end.isoformat() if end else None,
        }
    except MALFORMED:
        return state("unknown", "KEY_PERIOD_INVALID")


def qualification(cert, when):
    return {
        "key_period": key_period(cert, when),
        "accreditation": state("unknown", "ACCREDITATION_UNPROVEN"),
    }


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
        self.objects = directory / "objects"
        self.objects.mkdir(mode=0o700)
        self.sources = {}
        self.crls = []
        self.token_crls = []
        self.pem_cache = {}
        self.chain_cache = {}

    def retain(self, data, kind, source):
        key = hashlib.sha256(data).hexdigest()
        if key not in self.sources:
            with (self.objects / key).open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
            self.sources[key] = {"kind": kind, "source": source}
        return key

    def remember_chain(self, path):
        return [
            self.retain(
                cms.cert_der(c),
                "certificate",
                "root" if cms.fingerprint(c) in self.roots else "CMS",
            )
            for c in path
        ]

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
                                self.retain(
                                    cms.cert_der(candidate),
                                    "certificate",
                                    source_id(url),
                                )
                                candidates[fingerprint] = candidate
                                added = True
                    except (ValueError, TypeError, KeyError, FetchError):
                        continue
            if not added:
                break
        return failed or state("unknown", "CHAIN_INCOMPLETE"), ()

    def _crl(self, cert, issuer, url, when, data=None):
        evidence = {"kind": "CRL", "source": source_id(url) if url else "CMS"}
        try:
            if data is None:
                path, provenance = self.network.fetch(url, 32 * MIB)
                data = _der(path.read_bytes())
                evidence["source"] = source_id(provenance["url"])
            evidence["sha256"] = self.retain(data, "CRL", evidence["source"])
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
                    str(self.objects / evidence["sha256"]),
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
                evidence["revoked_at"] = revoked["revocation_date"].native.isoformat()
                if revoked["revocation_date"].native <= when:
                    status = "fail"
            evidence.update(
                state(status, "REVOKED" if status == "fail" else "NOT_REVOKED")
            )
        except MALFORMED as error:
            evidence.update(
                state(
                    "unknown",
                    str(error)
                    if isinstance(error, (FetchError, CryptoError))
                    else "CRL_UNAVAILABLE",
                )
            )
        return evidence

    def responder(self, basic, issuer, path, produced_at, evidence):
        rid = basic["tbs_response_data"]["responder_id"]
        if len(basic["certs"] or []) > 64:
            raise ValueError("OCSP_CERT_LIMIT")
        candidates = {cms.fingerprint(c): c for c in [*basic["certs"], *path]}
        matches = [
            c
            for c in candidates.values()
            if (
                c.subject.dump() == rid.chosen.untag().dump()
                if rid.name == "by_name"
                else c.public_key.sha1 == rid.chosen.native
            )
        ]
        if len(matches) != 1:
            raise ValueError("OCSP_RESPONDER_AMBIGUOUS")
        responder = matches[0]
        evidence["responder"] = self.retain(
            cms.cert_der(responder), "certificate", "OCSP"
        )
        if cms.fingerprint(responder) == cms.fingerprint(issuer):
            return responder
        usage = responder.extended_key_usage_value
        if (
            responder.issuer.dump() != issuer.subject.dump()
            or not usage
            or "ocsp_signing" not in usage.native
        ):
            raise ValueError("OCSP_UNAUTHORIZED")
        trusted, chain = self.chain(responder, path, produced_at, purpose="ocsphelper")
        if (
            trusted["status"] != "pass"
            or len(chain) < 2
            or cms.fingerprint(chain[1]) != cms.fingerprint(issuer)
        ):
            raise ValueError("OCSP_RESPONDER_UNTRUSTED")
        evidence["responder_chain"] = self.remember_chain(chain)
        no_check = [
            e
            for e in responder["tbs_certificate"]["extensions"]
            if e["extn_id"].native == "ocsp_no_check"
        ]
        if len(no_check) == 1 and no_check[0]["extn_value"].contents == bytes.fromhex(
            "0500"
        ):
            evidence["no_check"] = True
        else:
            # Only independent CRLs here: never recurse into the same responder.
            decision, answers = self.revocation(chain, produced_at, crl_only=True)
            evidence["responder_evidence"] = answers
            if decision["reason"] == "CHECK_TIMEOUT":
                raise CryptoError("CHECK_TIMEOUT")
            if decision["status"] != "pass":
                raise ValueError("OCSP_RESPONDER_STATUS")
        return responder

    def _ocsp(self, cert, issuer, path, url, when):
        evidence = {"kind": "OCSP", "source": source_id(url)}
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
            data = reply_path.read_bytes()
            evidence["source"] = source_id(provenance["url"])
            evidence["sha256"] = self.retain(data, "OCSP", evidence["source"])
            parsed = ocsp.OCSPResponse.load(data, strict=True)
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
            responder = self.responder(basic, issuer, path, produced_at, evidence)
            others = {cms.fingerprint(c): c for c in [responder, *path[1:-1]]}
            untrusted = self.crypto.write(
                b"".join(cms.cert_pem(c) for c in others.values()), ".pem"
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
                    "-no_intern",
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
                evidence["revoked_at"] = value.chosen[
                    "revocation_time"
                ].native.isoformat()
                status = (
                    "fail" if value.chosen["revocation_time"].native <= when else "pass"
                )
            evidence.update(
                {
                    "this_update": this_update.isoformat(),
                    "next_update": next_update.isoformat(),
                    "produced_at": produced_at.isoformat(),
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
        except MALFORMED as error:
            evidence.update(
                state(
                    "unknown",
                    str(error)
                    if isinstance(error, (FetchError, CryptoError))
                    else "OCSP_UNAVAILABLE",
                )
            )
        return evidence

    def revocation(self, path, when, *, crl_only=False):
        evidence = []
        statuses = []
        for index, cert in enumerate(path[:-1]):
            issuer = path[index + 1]
            answers = []
            sources = [("CRL", None, data) for data in self.crls + self.token_crls]
            sources.extend(("CRL", url, None) for url in _crl_urls(cert)[:4])
            if not crl_only:
                sources.extend(("OCSP", url, None) for url in cert.ocsp_urls[:4])
            for kind, url, data in sources:
                if time.monotonic() >= self.deadline:
                    break
                item = (
                    self._crl(cert, issuer, url, when, data)
                    if kind == "CRL"
                    else self._ocsp(cert, issuer, path, url, when)
                )
                item["certificate"] = cms.fingerprint(cert)
                answers.append(item)
            evidence.extend(answers)
            values = {a["status"] for a in answers}
            if (
                len(answers) != len(sources)
                or any(
                    a["reason"] in {"CHECK_TIMEOUT", "REQUEST_TIMEOUT"} for a in answers
                )
                and time.monotonic() >= self.deadline
            ):
                statuses.append(state("unknown", "CHECK_TIMEOUT"))
                continue
            if "pass" in values and "fail" in values:
                statuses.append(state("unknown", "REVOCATION_CONFLICT"))
            elif "fail" in values:
                statuses.append(state("fail", "REVOKED"))
            elif "pass" in values:
                statuses.append(state("pass", "NOT_REVOKED"))
            else:
                statuses.append(state("unknown", "REVOCATION_UNAVAILABLE"))
        status = aggregate(s["status"] for s in statuses)
        if (crl_only or status == "unknown") and any(
            s["reason"] == "CHECK_TIMEOUT" for s in statuses
        ):
            # A timeout outranks missing data. Only a completed signer or TSA failure takes precedence.
            return state("unknown", "CHECK_TIMEOUT"), evidence
        reason = next(
            (s["reason"] for s in statuses if s["status"] == status),
            "REVOCATION_UNAVAILABLE",
        )
        return state(status, reason), evidence

    def timestamp(self, signer, certs):
        # Token evidence belongs only to this SignerInfo and its two assessments.
        self.token_crls = []
        try:
            attributes = [
                a
                for a in signer["unsigned_attrs"]
                if a["type"].dotted == "1.2.840.113549.1.9.16.2.14"
            ]
            if not attributes:
                return None, None
            # Each CRL authenticates itself independently of the time assertion.
            for attribute in attributes:
                for candidate in attribute["values"]:
                    if isinstance(candidate["content"], asn1_cms.SignedData):
                        lists = cms.embedded_crls(candidate["content"])
                        if len(self.token_crls) + len(lists) > 64:
                            raise ValueError("CMS_LIMIT")
                        self.token_crls.extend(lists)
        except MALFORMED:
            self.token_crls = []
            return None, state("unknown", "TIMESTAMP_CRLS_UNREADABLE")
        try:
            if len(attributes) != 1 or len(attributes[0]["values"]) != 1:
                return None, state("unknown", "TIMESTAMP_UNSUPPORTED")
            raw = attributes[0]["values"][0].dump()
            token_id = self.retain(raw, "timestamp", "CMS")
            token = asn1_cms.ContentInfo.load(raw, strict=True)
            if token["content_type"].native != "signed_data" or not isinstance(
                token["content"], asn1_cms.SignedData
            ):
                return None, state("unknown", "TIMESTAMP_UNSUPPORTED")
            encapsulated = token["content"]["encap_content_info"]
            if encapsulated["content_type"].native != "tst_info" or not isinstance(
                encapsulated["content"], core.ParsableOctetString
            ):
                return None, state("unknown", "TIMESTAMP_UNSUPPORTED")
            data = encapsulated["content"].parsed
            if not isinstance(data, tsp.TSTInfo):
                return None, state("unknown", "TIMESTAMP_UNSUPPORTED")
            when = data["gen_time"].native
            if when > self.now + FUTURE_SKEW:
                raise ValueError("TIMESTAMP_IN_FUTURE")
            signers = list(token["content"]["signer_infos"])
            embedded = [
                c.chosen
                for c in token["content"]["certificates"]
                if c.name == "certificate"
            ]
            if len(signers) != 1 or len(embedded) > 64:
                return None, state("unknown", "TIMESTAMP_UNSUPPORTED")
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
            confirmed = revoked["status"] == "pass"
            return when if confirmed else None, {
                "status": "pass" if confirmed else "unknown",
                "reason": revoked.get("reason", "TIMESTAMP_CHECKED"),
                "sha256": token_id,
                "revocation": revoked,
                "time": when.isoformat(),
                "chain": self.remember_chain(path),
                "evidence": evidence,
            }
        except MALFORMED:
            return None, state("unknown", "TIMESTAMP_NOT_CONFIRMED")

    def assessment(self, cert, certs, when):
        validity = cert["tbs_certificate"]["validity"]
        warning = None
        valid = validity["not_before"].native <= when < validity["not_after"].native
        try:
            if time.monotonic() >= self.deadline:
                raise CryptoError("CHECK_TIMEOUT")
            trusted, path = self.chain(cert, certs, when)
        except (CryptoError, FetchError) as error:
            trusted, path = state("unknown", str(error)), []
            warning = str(error)
        except MALFORMED:
            warning = "CHAIN_UNREADABLE"
            trusted, path = state("unknown", warning), []
        purpose = state("unknown", "PURPOSE_UNCONFIRMED")
        if trusted["status"] == "pass":
            purpose = state("pass", "DOCUMENT_SIGNING")
            for depth, candidate in enumerate(path):
                usage = candidate.extended_key_usage_value
                allowed = {DOCUMENT_SIGNING, ANY_EKU} if depth else {DOCUMENT_SIGNING}
                if usage is not None and not allowed.intersection(
                    oid.dotted for oid in usage
                ):
                    purpose = state("unknown", "PURPOSE_UNSUPPORTED")
                    break
        checks = {
            "trust": trusted,
            "purpose": purpose,
            "validity": state("pass", "IN_PERIOD")
            if valid
            else state("fail", "CERTIFICATE_TIME_INVALID"),
            **qualification(cert, when),
        }
        status = aggregate(
            x["status"] for k, x in checks.items() if k != "accreditation"
        )
        reason = next(x["reason"] for x in checks.values() if x["status"] == status)
        result = {
            "time": when.isoformat(),
            "checks": checks,
            "certificate": state(status, reason),
            "revocation": state("unknown", "NO_TRUSTED_CHAIN"),
        }
        if warning:
            result["warning"] = warning
        if path:
            result["chain"] = self.remember_chain(path)
            result["root_source"] = self.roots[result["chain"][-1]][1]
            result["revocation"], result["evidence"] = self.revocation(path, when)
        return result

    def check_digest(self, row, pair, info, signer):
        try:
            digest, content_type, v2 = cms.attributes(info, signer)
        except MALFORMED:
            row["attributes"] = state("unknown", "ATTRIBUTES_UNREADABLE")
            return None
        if not digest or not content_type or not v2:
            row["attributes"] = state("fail", "REQUIRED_ATTRIBUTES_INVALID")
        else:
            row["attributes"] = state("unknown", "ATTRIBUTES_UNCONFIRMED")
        if not digest:
            return digest
        try:
            algorithm = cms.DIGESTS.get(signer["digest_algorithm"]["algorithm"].dotted)
            hashed = (
                self.crypto.run(["dgst", "-" + algorithm, "-binary", str(pair.content)])
                if algorithm
                else None
            )
        except CryptoError as error:
            row.setdefault("warnings", []).append(str(error))
            hashed = None
        except MALFORMED:
            hashed = None
        if hashed is None or not hashed.ok:
            if row["attributes"]["status"] != "fail":
                row["attributes"] = state("unknown", "DIGEST_UNAVAILABLE")
        elif hashed.out != digest:
            row["signature"] = row["attributes"] = state("fail", "DIGEST_MISMATCH")
        return digest

    def signature(self, row, pair, info, signer, cert, digest):
        digest_oid = signer["digest_algorithm"]["algorithm"].dotted
        if SIGNATURE_DIGESTS.get(row["algorithm"]) != digest_oid:
            if row["attributes"]["status"] != "fail":
                row["attributes"] = state("unknown", "ALGORITHM_UNSUPPORTED")
            return state("unknown", "ALGORITHM_UNSUPPORTED")
        if digest == b"":
            return state("unknown", "DIGEST_MISSING_OR_AMBIGUOUS")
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
        return state(*signature_status(checked))

    def check_binding(self, row, signer, cert):
        try:
            ess, profile = cms.ess_status(signer, cert, self.crypto)
        except CryptoError as error:
            ess, profile = "unknown", str(error)
        except MALFORMED:
            ess, profile = "unknown", "ESS_UNREADABLE"
        row["binding"] = state(ess, profile)
        row["profile"] = profile
        if row["attributes"]["reason"] == "ATTRIBUTES_UNCONFIRMED" or (
            ess == "fail" and row["attributes"]["status"] != "fail"
        ):
            row["attributes"] = state(ess, profile)

    def check_signer(self, row, pair, info, signer, cert, digest):
        row["certificate_sha256"] = self.retain(
            cms.cert_der(cert), "certificate", "CMS"
        )
        try:
            validity = cert["tbs_certificate"]["validity"]
            row.update(
                subject=clean(cert.subject.human_friendly),
                issuer=clean(cert.issuer.human_friendly),
                not_before=validity["not_before"].native.isoformat(),
                not_after=validity["not_after"].native.isoformat(),
                sid_sha256=hashlib.sha256(signer["sid"].dump()).hexdigest(),
            )
        except MALFORMED:
            row.setdefault("warnings", []).append("CERTIFICATE_METADATA_UNREADABLE")
        try:
            row["algorithm"] = signer["signature_algorithm"]["algorithm"].dotted
            if row["signature"]["status"] != "fail":
                row["signature"] = self.signature(row, pair, info, signer, cert, digest)
        except CryptoError as error:
            row["signature"] = state("unknown", str(error))
            row.setdefault("warnings", []).append(str(error))
        except MALFORMED:
            if row["signature"]["status"] != "fail":
                row["signature"] = state("unknown", "SIGNATURE_UNREADABLE")
        self.check_binding(row, signer, cert)

    def pair(self, pair):
        def pending(index, reason):
            return {
                "file": pair.name,
                "signature_file": pair.signature_name,
                "index": index,
                **{k: state("unknown", reason) for k in STAGES},
                "current": state("unknown", reason),
                "historical": state("unknown", reason),
                "time_basis": "unknown",
            }

        try:
            info, signers, certs = cms.parse(pair.signature.read_bytes())
        except MALFORMED:
            return [pending(0, "CMS_UNREADABLE")]
        if not signers:
            return [pending(0, "NO_SIGNERS")]
        try:
            self.crls = cms.embedded_crls(info["content"])
            crls_readable = True
        except MALFORMED:
            self.crls = []
            crls_readable = False
        results = []
        # Decode one entry at a time so a bad tag cannot erase other results.
        for index in range(len(signers)):
            try:
                signer = signers[index]
            except MALFORMED:
                row = pending(index + 1, "SIGNER_INFO_UNREADABLE")
                row["warnings"] = ["SIGNER_INFO_UNREADABLE"]
                results.append(row)
                continue
            row = pending(index + 1, "CERTIFICATE_MISSING")
            if not crls_readable:
                row["warnings"] = ["CMS_CRLS_UNREADABLE"]
            results.append(row)
            try:
                if time.monotonic() >= self.deadline:
                    raise CryptoError("CHECK_TIMEOUT")
                digest = self.check_digest(row, pair, info, signer)
                cert = cms.signer_certificate(signer, certs)
                if cert is not None:
                    self.check_signer(row, pair, info, signer, cert, digest)
                try:
                    declared = cms.signing_time(signer)
                except MALFORMED:
                    declared = None
                row["declared_time"] = declared.isoformat() if declared else None
                timestamp, row["timestamp"] = self.timestamp(signer, certs)
                if (row["timestamp"] or {}).get(
                    "reason"
                ) == "TIMESTAMP_CRLS_UNREADABLE":
                    row.setdefault("warnings", []).append("TIMESTAMP_CRLS_UNREADABLE")
                row["time_basis"] = "trusted_timestamp" if timestamp else "current"
                row["evaluation_time"] = (timestamp or self.now).isoformat()
                if not timestamp:
                    row["historical"] = state("unknown", "NO_TRUSTED_TIMESTAMP")
                if cert is None:
                    continue
                selected = "historical" if timestamp else "current"
                for name, when in (
                    [("historical", timestamp), ("current", self.now)]
                    if timestamp
                    else [("current", self.now)]
                ):
                    result = self.assessment(cert, certs, when)
                    if "warning" in result:
                        row.setdefault("warnings", []).append(result.pop("warning"))
                    row[name] = result
                    if name == selected:
                        row["certificate"] = result["certificate"]
                        row["revocation"] = result["revocation"]
            except (CryptoError, FetchError) as error:
                for stage in (*STAGES, "current", "historical"):
                    if row[stage].get("reason") in (
                        "CERTIFICATE_MISSING",
                        "ATTRIBUTES_UNCONFIRMED",
                    ):
                        row[stage] = state("unknown", str(error))
                row.setdefault("warnings", []).append(str(error))
            except MALFORMED:
                row.setdefault("warnings", []).append("PROFILE_UNSUPPORTED")
            finally:
                self.token_crls = []
        return results


MALFORMED = (ValueError, TypeError, KeyError, IndexError, RecursionError, OverflowError)
STAGES = ("signature", "binding", "attributes", "certificate", "revocation")


def bundle_files(bundle):
    return [
        {
            "name": p.name,
            "sha256": p.content_hash,
            "signature": p.signature_name,
            "signature_sha256": p.signature_hash,
        }
        for p in bundle.pairs
    ]


def selected_checks(row):
    key = "historical" if row["time_basis"] == "trusted_timestamp" else "current"
    return row[key].get("checks", {})


def classify(signers, partial):
    unknown = not signers
    warning = partial
    for row in signers:
        checks = selected_checks(row)
        if (
            any(
                row[k]["status"] == "fail"
                for k in ("signature", "binding", "revocation")
            )
            or checks.get("accreditation", {}).get("status") == "fail"
            or (
                row["time_basis"] == "trusted_timestamp"
                and any(
                    checks.get(name, {}).get("status") == "fail"
                    for name in ("validity", "key_period")
                )
            )
        ):
            return "ЭП: ошибка"
        unknown |= row["signature"]["status"] != "pass"
        warning |= any(row[k]["status"] != "pass" for k in STAGES)
        warning |= any(
            checks.get(k, {}).get("status") != "pass"
            for k in ("validity", "purpose", "trust", "key_period")
        )
        if row.get("timestamp") and row["time_basis"] != "trusted_timestamp":
            warning = True
    if unknown:
        return "ЭП: не удалось проверить"
    return LOCAL_TAG if warning else "ЭП: проверена"


def check(path: Path, directory: Path, roots=None):
    now = datetime.now(UTC)
    bundle = open_bundle(path, directory)
    verifier = Verifier(directory, now, roots)
    openssl_version = verifier.crypto.run(["version"]).out.decode().strip()
    signers = [s for pair in bundle.pairs for s in verifier.pair(pair)]
    summary = {
        stage: aggregate(s[stage]["status"] for s in signers) for stage in STAGES
    }
    partial = time.monotonic() >= verifier.deadline or any(
        s.get("warnings") for s in signers
    )
    return {
        "schema": 2,
        "policy": POLICY,
        "objects": verifier.sources,
        "partial": partial,
        "checked_at": now.isoformat(),
        "version": __version__,
        "openssl": openssl_version,
        "zip_sha256": bundle.original_hash,
        "pdf": bundle.pdf_name,
        "files": bundle_files(bundle),
        "unsigned": list(bundle.unsigned),
        "summary": summary,
        "tag": classify(signers, partial),
        "signers": signers,
    }


class ReportTooLarge(ValueError):
    pass


def failure_reason(row):
    if row["signature"]["reason"] == "DIGEST_MISMATCH":
        return "Хеш файла не совпадает с указанным в подписи."
    if row["signature"]["status"] == "fail":
        return "Подпись не соответствует файлу."
    if row["binding"]["status"] == "fail":
        return "Подпись ссылается на другой сертификат."
    if row["attributes"]["status"] == "fail":
        if row["binding"]["reason"] == "ESS_MISSING":
            return "Отсутствует обязательная привязка к сертификату (ESS)."
        return "Нарушены требования к обязательным атрибутам подписи."
    if row["revocation"]["status"] == "fail":
        return "Сертификат подписанта или УЦ отозван."
    if row["certificate"]["status"] == "fail":
        if row["certificate"]["reason"] == "CERTIFICATE_TIME_INVALID":
            return "Дата проверки вне срока действия сертификата."
        return "Сертификат не прошёл проверку."
    return None


def render_note(result, separator):
    labels = {
        "pass": "подтверждено",
        "fail": "ошибка",
        "unknown": "не удалось проверить",
    }
    heading = REPORT_PREFIX + "\n" + result["tag"] + "\n"
    heading += (
        f"Проверка: {result['checked_at']}\nПроверен PDF: {result['pdf']}\n"
        f"Подпись: {labels[result['summary']['signature']]}; сертификат: {labels[result['summary']['certificate']]}; "
        f"отзыв: {labels[result['summary']['revocation']]}\n"
        "Результат относится к исходным байтам на указанные даты. signingTime — заявление подписанта, не доверенная дата. "
        "Доверие к цепочке не устанавливает квалификацию, юридическую силу или разрешённое назначение подписи.\n"
        "Поле подписи отражает только целостность байтов. Итог учитывает также привязку, атрибуты, сертификат и отзыв.\n"
        f"Набор доказательств {result.get('evidence_id', '—')}. Основание и обе оценки указаны для каждой подписи в JSON.\n"
    )
    if result["tag"] == LOCAL_TAG:
        heading += "Полное доверие не подтверждено.\n"
    for row in result.get("signers", []):
        heading += f"{row['file']} · {row['signature_file']} №{row['index']} — {row['time_basis']} {row.get('evaluation_time', '')}. "
        checks = selected_checks(row)
        period = checks.get("key_period", {})
        stamp = row.get("timestamp")
        if "timestamp" not in row:
            stamp_label = "не проверена"
        elif stamp is None:
            stamp_label = "отсутствует"
        elif row["time_basis"] == "trusted_timestamp":
            stamp_label = "подтверждена"
        else:
            stamp_label = "отклонена"
        heading += f"Метка времени — {stamp_label}. "
        if reason := failure_reason(row):
            heading += reason + " "
        if checks:
            heading += (
                f"Сертификат {row.get('not_before')} — {row.get('not_after')}. "
                f"Ключ {period.get('not_before') or '—'} — {period.get('not_after') or '—'} "
                f"({labels[period['status']]}). Аккредитация УЦ — {labels[checks['accreditation']['status']]}. "
            )
        reasons = [
            x["reason"]
            for x in [*(row[k] for k in STAGES), *checks.values()]
            if x["status"] != "pass"
        ]
        if reasons:
            heading += ", ".join(dict.fromkeys(reasons)) + ". "
        for key, label in (("current", "Сейчас"), ("historical", "На метку")):
            assessment = row[key]
            if "certificate" in assessment:
                heading += f"{label} — сертификат {labels[assessment['certificate']['status']]}, отзыв {labels[assessment['revocation']['status']]}. "
                if assessment["revocation"]["status"] == "unknown" and any(
                    e["status"] == "fail" for e in assessment.get("evidence", [])
                ):
                    heading += "Есть сведения об отзыве, итог не подтверждён. "
            else:
                heading += f"{label} — нет оценки. "
        heading += "\n"
    text = (
        heading
        + separator
        + json.dumps(result, ensure_ascii=False, separators=(",", ":"))
    )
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
