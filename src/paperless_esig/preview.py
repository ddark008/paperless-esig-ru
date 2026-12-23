"""Render a preview in an isolated process without rewriting the signed PDF."""

import resource
import subprocess
import sys
from pathlib import Path


def main():
    pdf, work = map(Path, sys.argv[1:])
    resource.setrlimit(resource.RLIMIT_AS, (1024**3, 1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2, 8 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
    pages = subprocess.check_output(
        ["qpdf", "--warning-exit-0", "--show-npages", str(pdf)],
        timeout=8,
    )
    if int(pages) < 1:
        raise ValueError("PDF has no pages")
    subprocess.run(
        ["pdftotext", "-enc", "UTF-8", str(pdf), str(work / "text.txt")],
        check=True,
        timeout=10,
    )
    subprocess.run(
        [
            "pdftoppm",
            "-f",
            "1",
            "-l",
            "1",
            "-singlefile",
            "-scale-to",
            "500",
            "-png",
            str(pdf),
            str(work / "page"),
        ],
        check=True,
        timeout=10,
    )
    (work / "pages.txt").write_bytes(pages)


if __name__ == "__main__":
    main()
