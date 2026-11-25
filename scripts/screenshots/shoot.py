"""Evidence screenshots, taken by a headless browser (Playwright) instead of by hand.

Runs inside the official Playwright image, on the stack's `app` network. A small forwarder makes
https://localhost:8443 inside the container reach Nginx, so pages are requested exactly as a
browser on the laptop would request them (same Host header, same TLS, same WAF).

    docker run --rm --network sentinellms_app \
      -v "$PWD/scripts/screenshots:/shots:ro" -v "$PWD/secrets/demo_accounts.json:/creds.json:ro" \
      -v "$PWD/docs/evidence:/out" mcr.microsoft.com/playwright/python:v1.65.2-noble \
      python /shots/shoot.py phase3

Sign-ins use the DEMO-* accounts from `manage.py seed_demo` (run it first: it resets their roles,
passwords and MFA secrets). MFA codes are computed here from the demo TOTP secrets; each account
uses each 30-second code only once, because SentinelLMS rejects replayed codes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = "https://localhost:8443"
AUTH_PAUSE = 6.5  # Nginx allows 10 requests/minute on /accounts/(login|password-reset|mfa)/
CREDS = json.loads(Path("/creds.json").read_text())
ACCOUNTS = {a["university_id"]: a for a in CREDS["accounts"]}
OFFERINGS = CREDS["offerings"]
OUT = Path("/out")


# --------------------------------------------------------------------------- localhost:8443 -> nginx:8443
def _pipe(src, dst):
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.close()
            except OSError:
                pass


def start_forwarder(target=("nginx", 8443), listen=("127.0.0.1", 8443)):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(listen)
    server.listen(32)

    def accept():
        while True:
            client, _ = server.accept()
            upstream = socket.create_connection(target)
            threading.Thread(target=_pipe, args=(client, upstream), daemon=True).start()
            threading.Thread(target=_pipe, args=(upstream, client), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


# --------------------------------------------------------------------------- TOTP (RFC 6238)
_last_step: dict[str, int] = {}


def totp(uid: str) -> str:
    """Current code for a demo account, waiting for a fresh time-step if this account already
    used the current one (SentinelLMS refuses replayed codes)."""
    step = int(time.time() // 30)
    if _last_step.get(uid, -1) >= step:
        time.sleep(30 - time.time() % 30 + 0.5)
        step = int(time.time() // 30)
    _last_step[uid] = step
    secret = ACCOUNTS[uid]["totp_secret"]
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


# --------------------------------------------------------------------------- browser helpers
class Shooter:
    def __init__(self, pw, phase: str):
        self.browser = pw.chromium.launch()
        self.dir = OUT / phase
        self.dir.mkdir(parents=True, exist_ok=True)
        self.taken: list[str] = []

    def session(self, uid: str):
        """A fresh browser (own cookies) signed in as `uid` with password + MFA."""
        ctx = self.browser.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 800})
        page = ctx.new_page()
        time.sleep(AUTH_PAUSE)
        page.goto(f"{BASE}/accounts/login/")
        page.fill("#id_username", uid)
        page.fill("#id_password", ACCOUNTS[uid]["password"])
        time.sleep(AUTH_PAUSE)
        page.click("button[type=submit]")
        page.wait_for_url("**/accounts/mfa/verify/")
        page.fill("#id_code", totp(uid))
        time.sleep(AUTH_PAUSE)
        page.click("button[type=submit]")
        page.wait_for_load_state("networkidle")
        if "/accounts/mfa/verify/" in page.url:
            raise RuntimeError(f"MFA step failed for {uid}")
        return page

    def shot(self, page, name: str, *, full_page=True, clip_selector: str | None = None, max_height: int = 0):
        path = self.dir / f"{name}.png"
        if clip_selector and max_height:
            # Long tables: keep the newest rows only, so the figure stays readable in the report.
            box = page.locator(clip_selector).first.bounding_box()  # relative to the current scroll position
            sx, sy = page.evaluate("[window.scrollX, window.scrollY]")
            page.screenshot(
                path=str(path),
                full_page=True,
                clip={
                    "x": box["x"] + sx,
                    "y": box["y"] + sy,
                    "width": box["width"],
                    "height": min(box["height"], max_height),
                },
            )
        elif clip_selector:
            page.locator(clip_selector).first.screenshot(path=str(path))
        else:
            page.screenshot(path=str(path), full_page=full_page)
        self.taken.append(path.name)
        print("saved", path.relative_to(OUT))


# --------------------------------------------------------------------------- phases
def phase3(s: Shooter):
    # 02 + 01: a new lecturer whose role is not active until the awareness page is read
    p = s.session("DEMO-NEW")
    p.goto(f"{BASE}/access/my-roles/")
    s.shot(p, "02-my-roles-inactive")
    p.goto(f"{BASE}/access/awareness/")
    s.shot(p, "01-awareness-page")

    # 03: a student opens a staff console -> generic 403 (and the refusal is logged)
    p = s.session("DEMO-STU1")
    p.goto(f"{BASE}/access/helpdesk/")
    s.shot(p, "03-access-denied")

    # 05: the System Administrator grants a scoped role, with a reason
    p = s.session("DEMO-ADMIN")
    p.goto(f"{BASE}/access/roles/")
    p.fill("#id_university_id", "DEMO-TA")
    p.select_option("#id_role", "lecturer")
    p.select_option("#id_scope_type", "offering")
    p.fill("#id_scope_ref", OFFERINGS["KH5000CMD"])
    p.fill("#id_reason", "Covering Computer Networks lectures this term")
    p.click("form[action$='/roles/grant/'] button[type=submit]")
    p.wait_for_load_state("networkidle")
    s.shot(p, "05-role-granted")

    # 06: the Head of Computer Science tries to assign a lecturer in Accounting -> refused
    p = s.session("DEMO-HOD")
    p.goto(f"{BASE}/access/roles/")
    p.fill("#id_university_id", "DEMO-TA")
    p.select_option("#id_role", "lecturer")
    p.select_option("#id_scope_type", "offering")
    p.fill("#id_scope_ref", OFFERINGS["AC1000"])
    p.fill("#id_reason", "Attempt outside my department")
    p.click("form[action$='/roles/grant/'] button[type=submit]")
    p.wait_for_load_state("networkidle")
    s.shot(p, "06-role-refused-out-of-scope")

    # 07: helpdesk console: an MFA reset needs a recorded identity check
    p = s.session("DEMO-HELP")
    p.goto(f"{BASE}/access/helpdesk/?university_id=DEMO-STU2")
    p.select_option("#id_action", "reset_mfa")
    s.shot(p, "07-helpdesk-identity-check")

    # 04 + 08: the Security Officer sees the refusals and the hash-chained audit log
    p = s.session("DEMO-SECOFF")
    p.goto(f"{BASE}/access/security/")
    s.shot(p, "04-security-events", clip_selector="table", max_height=620)
    p.locator("h2:has-text('Audit log')").scroll_into_view_if_needed()
    s.shot(p, "08-audit-log", clip_selector="h2:has-text('Audit log') + table", max_height=620)


PHASES = {"phase3": phase3}

if __name__ == "__main__":
    phase = sys.argv[1]
    start_forwarder()
    with sync_playwright() as pw:
        shooter = Shooter(pw, phase)
        PHASES[phase](shooter)
        shooter.browser.close()
    print(f"{len(shooter.taken)} screenshots in docs/evidence/{phase}/")
