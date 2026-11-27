"""Minimal client for the ClamAV daemon (clamd) INSTREAM command, standard library only.
The file is streamed over the internal Docker network to the `clamav` container; clamd needs
no access to the file store."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

from django.conf import settings

CHUNK = 64 * 1024


class ClamdUnavailable(Exception):
    """The scanner could not give an answer (down, timed out, or replied with an error)."""


@dataclass(frozen=True)
class ScanResult:
    infected: bool
    signature: str = ""


def parse_reply(reply: str) -> ScanResult:
    reply = reply.strip()
    if reply.endswith("OK") and "FOUND" not in reply:
        return ScanResult(False)
    if reply.endswith("FOUND"):
        # "stream: Win.Test.EICAR_HDB-1 FOUND"
        return ScanResult(True, reply.split(":", 1)[-1].removesuffix("FOUND").strip())
    raise ClamdUnavailable(f"clamd error: {reply[:200]}")


def scan_file(path) -> ScanResult:
    host, port = settings.SENTINEL_CLAMD_HOST, settings.SENTINEL_CLAMD_PORT
    try:
        with socket.create_connection((host, port), timeout=settings.SENTINEL_CLAMD_TIMEOUT) as sock:
            sock.sendall(b"zINSTREAM\0")
            with open(path, "rb") as fh:
                while chunk := fh.read(CHUNK):
                    sock.sendall(struct.pack(">I", len(chunk)) + chunk)
            sock.sendall(struct.pack(">I", 0))
            reply = b""
            while not reply.endswith(b"\0"):
                data = sock.recv(4096)
                if not data:
                    break
                reply += data
    except OSError as exc:
        raise ClamdUnavailable(f"clamd not reachable: {exc.__class__.__name__}") from exc
    return parse_reply(reply.rstrip(b"\0").decode("utf-8", "replace"))


def ping() -> bool:
    try:
        with socket.create_connection(
            (settings.SENTINEL_CLAMD_HOST, settings.SENTINEL_CLAMD_PORT), timeout=5
        ) as sock:
            sock.sendall(b"zPING\0")
            return sock.recv(16).rstrip(b"\0") == b"PONG"
    except OSError:
        return False
