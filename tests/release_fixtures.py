"""Executed inside the release image. Only synthetic documents leave it."""

import base64
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from zipfile import ZipFile

import pikepdf

from paperless_esig.openssl import OpenSSL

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
        "-md_gost12_256",
        "-days",
        "1",
        "-out",
        "synthetic.pem",
    )

    for name in ("signed", "folder", "rollback"):
        openssl(
            "cms",
            "-sign",
            "-binary",
            "-in",
            f"{name}.pdf",
            "-signer",
            "synthetic.pem",
            "-inkey",
            "synthetic.key",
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
            {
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
