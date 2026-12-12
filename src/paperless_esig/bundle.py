"""Bounded ZIP reading; extracted filenames never come from the archive."""

from __future__ import annotations

import hashlib
import os
import stat
import struct
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MIB = 1024 * 1024
MAX_ZIP = 128 * MIB
MAX_FILES = 64
MAX_TOTAL = 256 * MIB
MAX_CONTENT = 64 * MIB
MAX_SIGNATURE = 8 * MIB


class BundleError(ValueError):
    """An unsafe or ambiguous archive, safe to explain to its uploader."""


@dataclass(frozen=True)
class Pair:
    name: str
    content: Path
    signature_name: str
    signature: Path
    content_hash: str
    signature_hash: str


@dataclass(frozen=True)
class Bundle:
    original_hash: str
    pdf: Path
    pdf_name: str
    pairs: tuple[Pair, ...]
    unsigned: tuple[str, ...]


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _key(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def _preflight(path: Path) -> None:
    size = path.stat().st_size
    if size > MAX_ZIP:
        raise BundleError("ZIP превышает 128 МиБ")
    with path.open("rb") as stream:
        if stream.read(4) != b"PK\x03\x04":
            raise BundleError("Ожидается обычный ZIP с PDF и откреплённой подписью")
        stream.seek(max(0, size - 65557))
        tail = stream.read(65557)
    offset = tail.rfind(b"PK\x05\x06")
    if offset < 0 or len(tail) - offset < 22:
        raise BundleError("Повреждён каталог ZIP")
    _, disk, cd_disk, count_disk, count, cd_size, cd_offset, comment = struct.unpack(
        "<4s4H2LH",
        tail[offset : offset + 22],
    )
    end = size - len(tail) + offset
    if (
        disk
        or cd_disk
        or count != count_disk
        or count > MAX_FILES
        or cd_size > 256 * 1024
        or cd_offset + cd_size > end
        or offset + 22 + comment != len(tail)
        or tail[max(0, offset - 20) : offset].startswith(b"PK\x06\x07")
    ):
        raise BundleError(
            "ZIP64, составной или слишком большой каталог ZIP не поддерживается"
        )


def _name(info: zipfile.ZipInfo) -> str:
    name = info.orig_filename
    # Some macOS archives store UTF-8 names without setting the UTF-8 flag.
    if not info.flag_bits & 0x800:
        try:
            return name.encode("cp437").decode("utf-8")
        except UnicodeError:
            return name
    return name


def _metadata(name: str) -> bool:
    parts = PurePosixPath(name).parts
    return any(p == "__MACOSX" or p.startswith("._") or p == ".DS_Store" for p in parts)


def _entries(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    entries = archive.infolist()
    if len(entries) > MAX_FILES:
        raise BundleError("В ZIP допускается не более 64 записей")
    names: set[str] = set()
    total = 0
    for info in entries:
        name = _name(info)
        parts = name.rstrip("/").split("/")
        mode = stat.S_IFMT(info.external_attr >> 16)
        if (
            not name
            or len(name.encode("utf-8")) > 1024
            or name.startswith("/")
            or "\\" in name
            or ":" in parts[0]
            or any(p in {"", ".", ".."} for p in parts)
            or any(unicodedata.category(c).startswith("C") for c in name)
            or mode not in {0, stat.S_IFREG, stat.S_IFDIR}
            or _key(name.rstrip("/")) in names
        ):
            raise BundleError("Недопустимый, повторяющийся путь или ссылка в ZIP")
        names.add(_key(name.rstrip("/")))
        if (
            info.flag_bits & 1
            or info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
            or info.extract_version >= 45
            or info.file_size > 200 * max(1, info.compress_size)
        ):
            raise BundleError("Недопустимое шифрование, ZIP64 или степень сжатия ZIP")
        total += info.file_size
        if total > MAX_TOTAL:
            raise BundleError("Распакованный ZIP превышает 256 МиБ")
    return entries


def open_bundle(path: Path, directory: Path) -> Bundle:
    """Validate every entry and retain the exact bytes of all signed files."""
    try:
        _preflight(path)
        with zipfile.ZipFile(path) as archive:
            entries = _entries(archive)
            regular = {
                _name(i): i
                for i in entries
                if not i.is_dir() and not _metadata(_name(i))
            }
            signatures = [n for n in regular if n.lower().endswith((".sig", ".p7s"))]
            if not signatures or len(signatures) > 16:
                raise BundleError(
                    "Добавьте в ZIP PDF и его откреплённую подпись .sig или .p7s"
                )
            documents = {n for n in regular if n not in signatures}
            by_key = {_key(n): n for n in documents}
            matches = []
            for name in signatures:
                stem = name.rsplit(".", 1)[0]
                target = by_key.get(_key(stem))
                if target is None:
                    same_stem = [
                        n
                        for n in documents
                        if "." in PurePosixPath(n).name
                        and _key(n.rsplit(".", 1)[0]) == _key(stem)
                    ]
                    if not same_stem and stem.lower().endswith(".pdf"):
                        folder = PurePosixPath(name).parent
                        same_stem = [
                            n
                            for n in documents
                            if n.lower().endswith(".pdf")
                            and PurePosixPath(n).parent == folder
                        ]
                    if len(same_stem) != 1:
                        raise BundleError(
                            "Назовите подпись как исходный файл с добавлением .sig или .p7s"
                        )
                    target = same_stem[0]
                matches.append((target, name))
            signed = {n for n, _ in matches}
            pdfs = [n for n in signed if n.lower().endswith(".pdf")]
            if len(pdfs) != 1:
                raise BundleError(
                    "В ZIP должен быть ровно один PDF, для которого есть подпись"
                )
            pdf = pdfs[0]
            wanted = signed | set(signatures)
            paths = {
                n: directory / ("document.pdf" if n == pdf else f"part-{i}")
                for i, n in enumerate(sorted(wanted))
            }
            for info in entries:
                if info.is_dir():
                    continue
                name = _name(info)
                limit = MAX_SIGNATURE if name in signatures else MAX_CONTENT
                if name not in wanted:
                    limit = MAX_TOTAL
                if info.file_size > limit:
                    raise BundleError("Файл в ZIP превышает допустимый размер")
                target_path = paths.get(name)
                output = (
                    os.fdopen(
                        os.open(
                            target_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                        ),
                        "wb",
                    )
                    if target_path is not None
                    else None
                )
                try:
                    with archive.open(info) as stream:
                        read = 0
                        while chunk := stream.read(65536):
                            read += len(chunk)
                            if read > limit or read > info.file_size:
                                raise BundleError(
                                    "Фактический размер записи ZIP превышает предел"
                                )
                            if output:
                                output.write(chunk)
                        if read != info.file_size:
                            raise BundleError(
                                "Размер записи ZIP не совпадает с каталогом"
                            )
                finally:
                    if output:
                        output.close()
            with paths[pdf].open("rb") as stream:
                if b"%PDF-" not in stream.read(1024):
                    raise BundleError("Подписанный файл не содержит заголовок PDF")
            return Bundle(
                digest(path),
                paths[pdf],
                pdf,
                tuple(
                    Pair(
                        n,
                        paths[n],
                        sig,
                        paths[sig],
                        digest(paths[n]),
                        digest(paths[sig]),
                    )
                    for n, sig in matches
                ),
                tuple(n for n in regular if n not in signed and n not in signatures),
            )
    except (
        zipfile.BadZipFile,
        EOFError,
        NotImplementedError,
        RuntimeError,
        struct.error,
        zlib.error,
    ) as error:
        raise BundleError("Повреждённый или неподдерживаемый ZIP") from error
