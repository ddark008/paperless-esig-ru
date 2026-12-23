"""CMS structure and ESS references; cryptography is delegated to OpenSSL.

Derived from Exerra's paperless-esig, GPL-3.0-or-later.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from asn1crypto import cms, pem, tsp, x509

DIGESTS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "1.2.643.7.1.1.2.2": "md_gost12_256",
    "1.2.643.7.1.1.2.3": "md_gost12_512",
    "1.2.643.2.2.9": "md_gost94",
}


def fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.dump()).hexdigest()


def certificate(data: bytes) -> x509.Certificate:
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    return x509.Certificate.load(data, strict=True)


def cert_pem(cert: x509.Certificate) -> bytes:
    return pem.armor("CERTIFICATE", cert.dump())


def parse(data: bytes):
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    info = cms.ContentInfo.load(data, strict=True)
    if info["content_type"].native != "signed_data":
        raise ValueError("CMS_UNREADABLE")
    signed = info["content"]
    if signed["encap_content_info"]["content"].native is not None:
        raise ValueError("ATTACHED_CONTENT_UNSUPPORTED")
    signers = list(signed["signer_infos"])
    certs = [c.chosen for c in signed["certificates"] if c.name == "certificate"]
    if len(signers) > 16 or len(certs) > 64:
        raise ValueError("CMS_LIMIT")
    return info, signers, list({fingerprint(c): c for c in certs}.values())


def signer_certificate(signer, certs):
    sid = signer["sid"]
    if sid.name == "issuer_and_serial_number":
        wanted = sid.chosen
        matches = [
            c
            for c in certs
            if c.serial_number == wanted["serial_number"].native
            and c.issuer.dump() == wanted["issuer"].dump()
        ]
    else:
        matches = [c for c in certs if c.key_identifier == sid.chosen.native]
    return matches[0] if len(matches) == 1 else None


def one_signer(info, signer) -> bytes:
    isolated = info.copy()
    isolated["content"]["signer_infos"] = cms.SignerInfos([signer])
    if (
        isolated["content"]["signer_infos"][0]["signed_attrs"].dump()
        != signer["signed_attrs"].dump()
    ):
        raise ValueError("SIGNED_ATTRIBUTES_CHANGED")
    return isolated.dump()


def signing_time(signer) -> datetime | None:
    times = [
        a["values"][0].native
        for a in signer["signed_attrs"]
        if a["type"].native == "signing_time" and len(a["values"]) == 1
    ]
    if len(times) == 1 and isinstance(times[0], datetime):
        return times[0].astimezone(UTC)
    return None


def ess_status(signer, cert, openssl) -> tuple[str, str]:
    refs = [
        a
        for a in signer["signed_attrs"]
        if a["type"].dotted
        in {"1.2.840.113549.1.9.16.2.12", "1.2.840.113549.1.9.16.2.47"}
    ]
    if not refs:
        return "pass", "CMS"
    if len(refs) != 1 or len(refs[0]["values"]) != 1:
        return "unknown", "ESS_UNSUPPORTED"
    attribute = refs[0]
    cls = (
        tsp.SigningCertificateV2
        if attribute["type"].dotted.endswith(".47")
        else tsp.SigningCertificate
    )
    parsed = cls.load(attribute["values"][0].dump())
    if len(parsed["certs"]) != 1 or parsed["policies"].native:
        return "unknown", "ESS_UNSUPPORTED"
    reference = parsed["certs"][0]
    algorithm = (
        DIGESTS.get(reference["hash_algorithm"]["algorithm"].dotted)
        if cls is tsp.SigningCertificateV2
        else "sha1"
    )
    if algorithm is None:
        return "unknown", "ESS_ALGORITHM_UNSUPPORTED"
    if openssl.digest(cert.dump(), algorithm) != reference["cert_hash"].native:
        return "fail", "ESS_CERTIFICATE_MISMATCH"
    issuer = reference["issuer_serial"]
    if issuer.native is not None:
        names = [
            n.chosen.untag().dump()
            for n in issuer["issuer"]
            if n.name == "directory_name"
        ]
        if (
            issuer["serial_number"].native != cert.serial_number
            or cert.issuer.dump() not in names
        ):
            return "fail", "ESS_CERTIFICATE_MISMATCH"
    return "pass", "CAdES-BES"
