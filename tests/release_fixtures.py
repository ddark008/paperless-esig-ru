"""Executed inside the release image. Only synthetic documents leave it."""

import base64
import hashlib
import json
import shutil
import subprocess
import sys
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from zipfile import ZipFile

import pikepdf

from paperless_esig.openssl import OpenSSL
from paperless_esig.verify import load_roots

with TemporaryDirectory() as directory:
    work = Path(directory)
    config = OpenSSL(work, monotonic() + 20)

    def openssl(*args):
        subprocess.run(
            ["openssl", *args],
            cwd=work,
            env=config.env,
            check=True,
            capture_output=True,
        )

    for name in ("signed", "folder", "plain", "other", "rollback"):
        with pikepdf.new() as pdf:
            page = pdf.add_blank_page()
            page.Resources = pikepdf.Dictionary(
                Font=pikepdf.Dictionary(
                    F1=pikepdf.Dictionary(
                        Type=pikepdf.Name.Font,
                        Subtype=pikepdf.Name.Type1,
                        BaseFont=pikepdf.Name.Helvetica,
                    )
                )
            )
            page.Contents = pdf.make_stream(
                f"BT /F1 18 Tf 30 730 Td (Synthetic fixture: {name}) Tj ET".encode()
            )
            pdf.save(work / f"{name}.pdf")

    openssl(
        "genpkey",
        "-algorithm",
        "gost2012_256",
        "-pkeyopt",
        "paramset:A",
        "-out",
        "synthetic.key",
    )
    openssl(
        "req",
        "-new",
        "-x509",
        "-key",
        "synthetic.key",
        "-subj",
        "/CN=Synthetic GOST",
        "-set_serial",
        "0x1234567890123456789012345678901234567890",
        "-md_gost12_256",
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-out",
        "synthetic.pem",
    )

    # Only the disposable test volume gets the synthetic CA. Never export its key.
    load_roots()
    installed = files("paperless_esig") / "roots"
    roots = Path(sys.argv[1])
    for cert in installed.glob("*.cer"):
        shutil.copyfile(cert, roots / cert.name)
    manifest = json.loads((installed / "manifest.json").read_text())
    openssl("x509", "-in", "synthetic.pem", "-outform", "DER", "-out", "test.cer")
    der = (work / "test.cer").read_bytes()
    (roots / manifest[0]["file"]).write_bytes(der)
    manifest[0].update(
        sha256=hashlib.sha256(der).hexdigest(),
        source="synthetic",
        provenance="test only",
    )
    (roots / "manifest.json").write_text(json.dumps(manifest))
    openssl(
        "genpkey",
        "-algorithm",
        "gost2012_256",
        "-pkeyopt",
        "paramset:A",
        "-out",
        "leaf.key",
    )
    openssl(
        "req",
        "-new",
        "-key",
        "leaf.key",
        "-subj",
        "/CN=Synthetic document signer",
        "-md_gost12_256",
        "-out",
        "leaf.csr",
    )
    (work / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=1.3.6.1.5.5.7.3.36\n"
    )
    openssl(
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        "-CA",
        "synthetic.pem",
        "-CAkey",
        "synthetic.key",
        "-set_serial",
        "2",
        "-days",
        "1",
        "-md_gost12_256",
        "-extfile",
        "leaf.ext",
        "-out",
        "leaf.pem",
    )

    for name in ("signed", "folder", "rollback"):
        openssl(
            "cms",
            "-sign",
            *(["-cades"] if name == "folder" else []),
            "-binary",
            "-in",
            f"{name}.pdf",
            "-signer",
            "leaf.pem",
            "-inkey",
            "leaf.key",
            "-md",
            "md_gost12_256",
            "-outform",
            "DER",
            "-out",
            f"{name}.sig",
        )
        with ZipFile(work / f"{name}.zip", "w") as archive:
            archive.write(work / f"{name}.pdf", "document.pdf")
            archive.write(work / f"{name}.sig", "document.pdf.sig")

    print(
        json.dumps(
            {"roots_path": str(installed)}
            | {
                name: base64.b64encode((work / name).read_bytes()).decode()
                for name in (
                    "plain.pdf",
                    "other.pdf",
                    "signed.pdf",
                    "signed.zip",
                    "folder.zip",
                    "rollback.zip",
                )
            }
        )
    )
