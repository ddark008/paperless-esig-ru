"""CMS structure and ESS references; cryptography is delegated to OpenSSL.

Derived from Exerra's paperless-esig, GPL-3.0-or-later.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from asn1crypto import cms, core, parser, pem, tsp, x509

DIGESTS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "1.2.643.7.1.1.2.2": "md_gost12_256",
    "1.2.643.7.1.1.2.3": "md_gost12_512",
    "1.2.643.2.2.9": "md_gost94",
}


def cert_der(cert: x509.Certificate) -> bytes:
    # asn1crypto 1.5.1 mistakes DER lengths ending in 0x80 for indefinite
    # lengths and tries to re-encode the unsupported GOST public key.
    return parser.emit(0, 1, 16, cert.contents)


def fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert_der(cert)).hexdigest()


def certificate(data: bytes) -> x509.Certificate:
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    return x509.Certificate.load(data, strict=True)


def cert_pem(cert: x509.Certificate) -> bytes:
    return pem.armor("CERTIFICATE", cert_der(cert))


def parse(data: bytes):
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    info = cms.ContentInfo.load(data, strict=True)
    if info["content_type"].native != "signed_data":
        raise ValueError("CMS_UNREADABLE")
    signed = info["content"]
    if signed["encap_content_info"]["content"].native is not None:
        raise ValueError("ATTACHED_CONTENT_UNSUPPORTED")
    signers = signed["signer_infos"]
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
    # The selected certificate is supplied separately with -nointern -certfile.
    isolated["content"]["certificates"] = None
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
        return "unknown", "ESS_MISSING"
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
    if openssl.digest(cert_der(cert), algorithm) != reference["cert_hash"].native:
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


def embedded_crls(signed):
    choices = signed["crls"]
    if len(choices or []) > 64:
        raise ValueError("CMS_LIMIT")
    return [entry.chosen.dump() for entry in choices if entry.name == "crl"]


def attributes(info, signer):
    """Return digest, content type and ESS cardinality for this SignerInfo."""
    attrs = signer["signed_attrs"]
    if isinstance(attrs, core.Void):
        return None, False, False

    def single(name):
        found = [a for a in attrs if a["type"].dotted == name]
        if len(found) == 1 and len(found[0]["values"]) == 1:
            return found[0]["values"]
        return None

    # ESS decoding belongs to ess_status. Its structure cannot invalidate other checks.
    v2 = single("1.2.840.113549.1.9.16.2.47")
    try:
        kind = single("1.2.840.113549.1.9.3")
        matches = (
            kind is not None
            and kind[0].dotted
            == info["content"]["encap_content_info"]["content_type"].dotted
        )
    except (ValueError, TypeError, IndexError):
        matches = False
    try:
        digest = single("1.2.840.113549.1.9.4")
        value = digest[0].native if digest is not None else b""
    except (ValueError, TypeError, IndexError):
        value = b""
    return value, matches, v2 is not None
