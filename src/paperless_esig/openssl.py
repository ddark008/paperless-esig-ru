"""Local OpenSSL operations with a private engine config and bounded output."""

from __future__ import annotations

import os
import re
import selectors
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


class CryptoError(ValueError):
    pass


@dataclass(frozen=True)
class Outcome:
    code: int
    out: bytes
    err: bytes

    @property
    def ok(self) -> bool:
        return self.code == 0


class OpenSSL:
    def __init__(self, directory: Path, deadline: float):
        self.directory = directory
        self.deadline = deadline
        self.counter = 0
        self.env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("OPENSSL_") and k not in {"LC_ALL", "LANG"}
        }
        self.env["LC_ALL"] = "C"
        empty_store = directory / "empty-ca"
        empty_store.mkdir()
        self.env["SSL_CERT_DIR"] = str(empty_store)
        self.env["SSL_CERT_FILE"] = str(empty_store / "none.pem")
        engine_info = subprocess.run(
            ["openssl", "version", "-e"],
            capture_output=True,
            timeout=5,
            check=True,
        ).stdout.decode()
        match = re.search(r'"([^"]+)"', engine_info)
        engine = Path(match[1]) / "gost.so" if match else Path("/nonexistent/gost.so")
        config = ""
        if engine.is_file():
            config = (
                "openssl_conf = init\n[init]\nengines = engines\n[engines]\n"
                f"gost = gost\n[gost]\nengine_id = gost\ndynamic_path = {engine}\ndefault_algorithms = ALL\n"
            )
        self.env["OPENSSL_CONF"] = str(self.write(config.encode(), ".cnf"))

    def write(self, data: bytes, suffix: str = "") -> Path:
        self.counter += 1
        path = self.directory / f"crypto-{self.counter}{suffix}"
        with os.fdopen(
            os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
        ) as stream:
            stream.write(data)
        return path

    def run(self, arguments: list[str]) -> Outcome:
        if not arguments or arguments[0] not in {
            "cms",
            "verify",
            "x509",
            "crl",
            "ocsp",
            "ts",
            "dgst",
            "version",
            "engine",
        }:
            raise ValueError("Unsupported OpenSSL operation")
        timeout = min(10, self.deadline - time.monotonic())
        if timeout <= 0:
            raise CryptoError("CHECK_TIMEOUT")
        process = subprocess.Popen(
            ["openssl", *map(str, arguments)],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        output = {"out": bytearray(), "err": bytearray()}
        end = time.monotonic() + timeout
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ, "out")
                selector.register(process.stderr, selectors.EVENT_READ, "err")
                while selector.get_map():
                    remaining = end - time.monotonic()
                    if remaining <= 0:
                        raise CryptoError("CHECK_TIMEOUT")
                    for key, _ in selector.select(min(remaining, 0.2)):
                        chunk = os.read(key.fileobj.fileno(), 16384)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        output[key.data].extend(chunk)
                        if sum(map(len, output.values())) > 1024 * 1024:
                            raise CryptoError("CHECK_OUTPUT_LIMIT")
            code = process.wait(timeout=max(0.01, end - time.monotonic()))
            return Outcome(code, bytes(output["out"]), bytes(output["err"]))
        except subprocess.TimeoutExpired as error:
            raise CryptoError("CHECK_TIMEOUT") from error
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            process.stdout.close()
            process.stderr.close()

    def digest(self, data: bytes, algorithm: str) -> bytes:
        if algorithm not in {
            "sha1",
            "sha256",
            "sha384",
            "sha512",
            "md_gost12_256",
            "md_gost12_512",
            "md_gost94",
        }:
            raise CryptoError("ALGORITHM_UNSUPPORTED")
        result = self.run(["dgst", f"-{algorithm}", "-binary", str(self.write(data))])
        if not result.ok:
            raise CryptoError("ALGORITHM_UNSUPPORTED")
        return result.out


def signature_status(result: Outcome) -> tuple[str, str]:
    if result.ok:
        return "pass", "SIGNATURE_VALID"
    error = result.err.lower()
    if any(
        s in error
        for s in [
            b"unsupported",
            b"unknown digest",
            b"decode error",
            b"no public key",
            b"not found",
            b"unable to",
            b"malloc",
            b"memory",
        ]
    ):
        return "unknown", "CHECK_UNAVAILABLE"
    if any(
        s in error
        for s in [
            b"bad signature",
            b"content verify error",
            b"signature failure",
            b"bad signature value",
            b"cms_signerinfo_verify:verification failure",
        ]
    ):
        return "fail", "SIGNATURE_INVALID"
    return "unknown", "CHECK_ERROR"
