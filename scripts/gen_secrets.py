#!/usr/bin/env python3
"""Generate SentinelLMS secrets into ./secrets (git-ignored). Standard library only.

    python scripts/gen_secrets.py            # create anything missing
    python scripts/gen_secrets.py --force    # regenerate everything (breaks existing DB passwords!)

Also creates a self-signed development TLS certificate for https://localhost:8443
(needs `openssl`, which ships with Git for Windows and Ubuntu).
"""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import shutil
import subprocess  # nosec B404 - fixed argument list, no user input
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "secrets"

PASSWORDS = [
    "pg_superuser_password",  # postgres superuser: init scripts only
    "db_migrate_password",    # lms_migrate: DDL, used by the one-off migrate job
    "db_app_password",        # lms_app: DML only, insert-only on audit_log
    "db_readonly_password",   # lms_readonly: reports
    "redis_password",         # Redis ACL user "lms"
    "grafana_admin_password", # Grafana admin (Phase 11; reached only through the SSH tunnel)
]


def write(name: str, value: str, force: bool) -> None:
    path = OUT / name
    if path.exists() and not force:
        print(f"  keep   {name}")
        return
    # newline="\n": in text mode Windows would write CRLF, and shell readers would keep the "\r".
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(value + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    print(f"  write  {name}")


def dev_tls(force: bool) -> None:
    tls = OUT / "tls"
    tls.mkdir(exist_ok=True)
    crt, key = tls / "dev.crt", tls / "dev.key"
    if crt.exists() and key.exists() and not force:
        print("  keep   tls/dev.crt, tls/dev.key")
        return
    openssl = shutil.which("openssl")
    if not openssl:
        sys.exit("openssl not found: install Git for Windows or run this script on Linux")
    subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell, no user input
        [openssl, "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "365", "-nodes",
         "-keyout", str(key), "-out", str(crt), "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True,
    )
    print("  write  tls/dev.crt, tls/dev.key (self-signed, development only)")


def origin_tls(force: bool) -> None:
    """Interim self-signed certificate for Nginx on the VM (cloudflared -> Nginx leg).
    Replaced by a Cloudflare Origin CA certificate for the real domain in Phase 10."""
    tls = OUT / "tls"
    tls.mkdir(exist_ok=True)
    crt, key = tls / "origin.crt", tls / "origin.key"
    if crt.exists() and key.exists() and not force:
        print("  keep   tls/origin.crt, tls/origin.key")
        return
    openssl = shutil.which("openssl")
    if not openssl:
        sys.exit("openssl not found")
    subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell, no user input
        [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-sha256",
         "-days", "90", "-nodes", "-keyout", str(key), "-out", str(crt), "-subj", "/CN=sentinel-origin",
         "-addext", "subjectAltName=DNS:sentinel-origin,IP:172.30.0.20"],
        check=True, capture_output=True,
    )
    os.chmod(key, 0o600)
    print("  write  tls/origin.crt, tls/origin.key (self-signed, interim origin certificate)")


INTERNAL = {  # server certificates for the data network, signed by the internal CA (Phase 10)
    "db": "DNS:postgres,IP:172.30.2.10",
    "redis": "DNS:redis,IP:172.30.2.20",
}


def internal_tls(force: bool) -> None:
    """A small private CA for TLS inside the data network: Django and Celery verify PostgreSQL and
    Redis against it (sslmode=verify-full, rediss://). The CA key never leaves ./secrets."""
    tls = OUT / "tls"
    tls.mkdir(exist_ok=True)
    openssl = shutil.which("openssl")
    if not openssl:
        sys.exit("openssl not found")
    ca_crt, ca_key = tls / "internal-ca.crt", tls / "internal-ca.key"
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-sha256", "-nodes"]
    if force or not (ca_crt.exists() and ca_key.exists()):
        subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell, no user input
            [openssl, "req", "-x509", *ec, "-days", "1825", "-keyout", str(ca_key), "-out", str(ca_crt),
             "-subj", "/CN=SentinelLMS internal CA",
             "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
            check=True, capture_output=True,
        )
        os.chmod(ca_key, 0o600)
        print("  write  tls/internal-ca.crt, tls/internal-ca.key")
        force = True  # a new CA means new server certificates
    for name, san in INTERNAL.items():
        crt, key = tls / f"{name}.crt", tls / f"{name}.key"
        if crt.exists() and key.exists() and not force:
            print(f"  keep   tls/{name}.crt, tls/{name}.key")
            continue
        subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell, no user input
            [openssl, "req", "-x509", *ec, "-days", "825", "-keyout", str(key), "-out", str(crt),
             "-CA", str(ca_crt), "-CAkey", str(ca_key), "-subj", f"/CN={san.split(',')[0][4:]}",
             "-addext", f"subjectAltName={san}", "-addext", "basicConstraints=critical,CA:FALSE",
             "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth"],
            check=True, capture_output=True,
        )
        os.chmod(key, 0o600)
        print(f"  write  tls/{name}.crt, tls/{name}.key (signed by the internal CA)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--origin", action="store_true", help="also create the VM's interim origin cert")
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    print(f"Secrets directory: {OUT}")
    write("django_secret_key", secrets.token_urlsafe(64), args.force)
    for name in PASSWORDS:
        write(name, secrets.token_urlsafe(32), args.force)
    # Fernet key list (newest first) for field-level encryption; supports rotation via MultiFernet.
    write("fernet_keys", base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(), args.force)
    # HMAC key for blind indexes (searchable hash of encrypted values such as national_id).
    write("blind_index_key", secrets.token_urlsafe(48), args.force)
    dev_tls(args.force)
    internal_tls(args.force)
    if args.origin:
        origin_tls(args.force)


if __name__ == "__main__":
    main()
