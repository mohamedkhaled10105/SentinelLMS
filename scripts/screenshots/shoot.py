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


def _course_url(code: str) -> str:
    return f"{BASE}/courses/{OFFERINGS[code]}/"


def _add_module(p, title: str):
    p.goto(_course_url("KH6000CMD"))
    p.click("text=Add module")
    p.fill("#id_title", title)
    p.click("form.sentinel-form button[type=submit]")
    p.wait_for_load_state("networkidle")


def _add_material(p, module_title: str, **fields):
    p.goto(_course_url("KH6000CMD"))
    p.locator("section.card", has_text=module_title).get_by_role("link", name="Add material").click()
    p.select_option("#id_type", fields["type"])
    p.fill("#id_title", fields["title"])
    if "body" in fields:
        p.fill("#id_body", fields["body"])
    if "file" in fields:
        name, data, mime = fields["file"]
        p.set_input_files("#id_upload", files=[{"name": name, "mimeType": mime, "buffer": data}])


def phase4(s: Shooter):
    # 01 + 02: a student sees only their own courses, and not the module that is not released yet
    st = s.session("DEMO-STU1")
    st.goto(f"{BASE}/courses/")
    s.shot(st, "01-my-courses-student")
    st.goto(_course_url("KH6000CMD"))
    s.shot(st, "02-course-student-view")

    # 03: the lecturer sees the hidden module with its release date, and the editing controls
    lect = s.session("DEMO-LECT")
    _add_module(lect, "Secure coding workshop")
    lect.goto(_course_url("KH6000CMD"))
    s.shot(lect, "03-course-lecturer-view")

    # 04 + 05: a stored-XSS attempt in a text page is stopped by the WAF (ModSecurity CRS) before it
    # reaches Django; anything subtler that got past would still be removed by the nh3 allow-list
    # (proven by the automated tests).
    _add_material(
        lect,
        "Secure coding workshop",
        type="page",
        title="Input validation",
        body='<p onmouseover="alert(1)">Validate on the server.</p><script>alert(document.cookie)</script>'
        '<img src=x onerror="alert(2)"><a href="javascript:alert(3)">click me</a>',
    )
    s.shot(lect, "04-xss-attempt-input")
    lect.click("form.sentinel-form button[type=submit]")
    lect.wait_for_load_state("networkidle")
    s.shot(lect, "05-xss-attempt-blocked-by-waf", full_page=False)

    # 06 + 07: the Head of Department proposes a course; only the Dean can approve it
    code = f"KH6{int(time.time()) % 900 + 100}CMD"
    hod = s.session("DEMO-HOD")
    hod.goto(f"{BASE}/courses/admin/")
    hod.select_option("#id_department", index=1)  # the only department in this HoD's scope
    hod.fill("#id_code", code)
    hod.fill("#id_title", "Secure Software Development")
    hod.click("form:has(input[value=propose]) button[type=submit]")
    hod.wait_for_load_state("networkidle")
    s.shot(hod, "06-course-proposed-by-hod")
    dean = s.session("DEMO-DEAN")
    dean.goto(f"{BASE}/courses/admin/")
    s.shot(dean, "07-course-approval-dean")

    # 08: the Registrar manages enrolments (every change is audited)
    reg = s.session("DEMO-REG")
    reg.goto(_course_url("KH6000CMD") + "enrolments/")
    s.shot(reg, "08-enrolments-registrar")


PDF_SAMPLE = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"
EXE_SAMPLE = (
    b"MZ\x90\x00\x03" + b"\x00" * 59 + b"\x80\x00\x00\x00" + b"\x00" * 64 + b"PE\x00\x00L\x01" + b"\x00" * 64
)
EICAR_SAMPLE = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _wait_for_scan(p, title: str, timeout_s: int = 90):
    for _ in range(timeout_s // 3):
        p.goto(_course_url("KH6000CMD"))
        row = p.locator("li", has_text=title)
        if row.count() and "Waiting for malware scan" not in row.first.inner_text():
            return
        time.sleep(3)
    raise RuntimeError(f"scan of {title!r} did not finish")


def phase5(s: Shooter):
    lect = s.session("DEMO-LECT")
    _add_module(lect, "Malware analysis lab")

    # 01 + 02: a Windows program renamed to .pdf is refused by its content
    _add_material(
        lect,
        "Malware analysis lab",
        type="file",
        title="Lecture notes",
        file=("notes.pdf", EXE_SAMPLE, "application/pdf"),
    )
    s.shot(lect, "01-upload-form")
    lect.click("form.sentinel-form button[type=submit]")
    lect.wait_for_load_state("networkidle")
    s.shot(lect, "02-renamed-exe-refused")

    # 03: a real PDF is scanned by ClamAV and released
    _add_material(
        lect,
        "Malware analysis lab",
        type="file",
        title="Lab sheet",
        file=("lab-sheet.pdf", PDF_SAMPLE, "application/pdf"),
    )
    lect.click("form.sentinel-form button[type=submit]")
    lect.wait_for_load_state("networkidle")
    _wait_for_scan(lect, "Lab sheet")

    # 04: the EICAR test virus is detected, deleted and never downloadable
    _add_material(
        lect,
        "Malware analysis lab",
        type="file",
        title="Sample malware",
        file=("eicar.txt", EICAR_SAMPLE, "text/plain"),
    )
    lect.click("form.sentinel-form button[type=submit]")
    lect.wait_for_load_state("networkidle")
    _wait_for_scan(lect, "Sample malware")
    lect.locator("section.card", has_text="Malware analysis lab").scroll_into_view_if_needed()
    s.shot(lect, "03-scan-results", clip_selector="section.card:has-text('Malware analysis lab')")

    # 05: the student downloads the clean file (attachment, never rendered inline)
    st = s.session("DEMO-STU1")
    st.goto(_course_url("KH6000CMD"))
    with st.expect_download() as dl:
        st.click("text=Lab sheet")
    print("download:", dl.value.suggested_filename)

    # 04 + 05: the Security Officer sees the critical event; the alert e-mail reached Mailpit
    sec = s.session("DEMO-SECOFF")
    sec.goto(f"{BASE}/access/security/")
    s.shot(sec, "04-malware-security-event", clip_selector="table", max_height=420)
    sec.goto("http://mailpit:8025/")
    sec.wait_for_load_state("networkidle")
    sec.locator("text=SentinelLMS blocked an infected upload").first.click()
    sec.wait_for_load_state("networkidle")
    time.sleep(1)
    s.shot(sec, "05-malware-alert-email", full_page=False)


def _gradebook_row(p, uid: str):
    return p.locator("tr", has_text=uid)


def phase6(s: Shooter):
    title = f"Screenshot run {time.strftime('%H%M')}: security report"
    due = time.strftime("%Y-%m-%dT%H:%M", time.gmtime(time.time() + 2 * 86400))

    # Lecturer creates an assignment
    lect = s.session("DEMO-LECT")
    lect.goto(f"{BASE}/assess/{OFFERINGS['KH6000CMD']}/assignments/add/")
    lect.fill("#id_title", title)
    lect.fill("#id_max_score", "100")
    lect.fill("#id_weight", "40")
    lect.fill("#id_due_at", due)
    lect.click("form.sentinel-form button[type=submit]")
    lect.wait_for_load_state("networkidle")
    assignment_url = lect.url

    # 01: the student submits; the server records the time and gives a signed receipt
    st = s.session("DEMO-STU1")
    st.goto(assignment_url)
    st.set_input_files(
        "#id_upload",
        files=[{"name": "threat-model.pdf", "mimeType": "application/pdf", "buffer": PDF_SAMPLE}],
    )
    st.click("form.sentinel-form button[type=submit]")
    st.wait_for_load_state("networkidle")
    for _ in range(30):
        if "Scanned: clean" in st.content():
            break
        time.sleep(3)
        st.goto(assignment_url)
    s.shot(st, "01-submission-receipt")

    # 02 + 03: the receipt verifies; one changed character breaks it
    receipt = st.input_value("#receipt")
    st.goto(f"{BASE}/assess/receipts/verify/")
    st.fill("#id_token", receipt)
    st.click("form.sentinel-form button[type=submit]")
    st.wait_for_load_state("networkidle")
    s.shot(st, "02-receipt-valid", full_page=False)
    st.goto(f"{BASE}/assess/receipts/verify/")
    tampered = receipt[:-2] + ("A" if receipt[-2] != "A" else "B") + receipt[-1]
    st.fill("#id_token", tampered)
    st.click("form.sentinel-form button[type=submit]")
    st.wait_for_load_state("networkidle")
    s.shot(st, "03-receipt-tampered", full_page=False)

    # 04: the TA drafts a grade; there is no release button for a TA
    ta = s.session("DEMO-TA")
    ta.goto(assignment_url)
    ta.click("text=Submissions and grades")
    ta.wait_for_load_state("networkidle")
    gradebook_url = ta.url
    row = _gradebook_row(ta, "DEMO-STU1")
    row.locator("input[name=score]").fill("64")
    row.locator("input[name=feedback]").fill("Good STRIDE coverage; mitigations need more detail.")
    row.get_by_role("button", name="Save").click()
    ta.wait_for_load_state("networkidle")
    s.shot(ta, "04-ta-draft-no-release")

    # 05: the Lecturer releases; only now the student sees the grade
    lect.goto(gradebook_url)
    lect.click("text=Release draft grades to students")
    lect.wait_for_load_state("networkidle")
    st.goto(f"{BASE}/assess/my-grades/")
    s.shot(st, "05-student-sees-released-grade", full_page=False)

    # 06: the Head of Department approves; the Examinations Officer locks (counts only, no marks)
    hod = s.session("DEMO-HOD")
    hod.goto(gradebook_url)
    hod.click("text=Approve the final grade sheet")
    hod.wait_for_load_state("networkidle")
    exams = s.session("DEMO-EXAMS")
    exams.goto(f"{BASE}/assess/grade-sheets/")
    exams.locator("tr", has_text=title).get_by_role("button", name="Lock").click()
    exams.wait_for_load_state("networkidle")
    s.shot(exams, "06-grade-sheet-locked", full_page=False)

    # 07: change after lock: Lecturer requests, HoD endorses, the Registrar sees it for approval
    lect.goto(gradebook_url)
    row = _gradebook_row(lect, "DEMO-STU1")
    row.locator("input[name=new_score]").fill("68")
    row.locator("input[name=reason]").fill("Appeal upheld: section 3 was marked against the wrong brief")
    row.get_by_role("button", name="Request change").click()
    lect.wait_for_load_state("networkidle")
    hod.goto(f"{BASE}/assess/grade-changes/")
    hod.locator("tr", has_text=title[:20]).get_by_role("button", name="Endorse").first.click()
    hod.wait_for_load_state("networkidle")
    reg = s.session("DEMO-REG")
    reg.goto(f"{BASE}/assess/grade-changes/")
    s.shot(reg, "07-registrar-approves-change", full_page=False)
    reg.get_by_role("button", name="Approve").first.click()
    reg.wait_for_load_state("networkidle")

    # 08: every step is in the hash-chained audit log
    sec = s.session("DEMO-SECOFF")
    sec.goto(f"{BASE}/access/security/")
    sec.locator("h2:has-text('Audit log')").scroll_into_view_if_needed()
    s.shot(sec, "08-audit-grade-workflow", clip_selector="h2:has-text('Audit log') + table", max_height=520)

    # 09: a quiz attempt: questions only, no answers, server deadline shown
    st.goto(_course_url("KH6000CMD"))
    st.click("text=STRIDE quiz")
    st.wait_for_load_state("networkidle")
    st.get_by_role("button", name="Start or continue").click()
    st.wait_for_load_state("networkidle")
    s.shot(st, "09-quiz-attempt")


def _go(p, url):
    p.goto(url)
    p.wait_for_load_state("networkidle")


def phase7(s: Shooter):
    course = _course_url("KH6000CMD")
    off = OFFERINGS["KH6000CMD"]

    # 01-02: the student's course page links; the announcement
    st = s.session("DEMO-STU1")
    _go(st, course)
    s.shot(st, "01-course-page-links", full_page=False)
    _go(st, f"{BASE}/talk/{off}/announcements/")
    s.shot(st, "02-announcement-student")

    # 03-04: the forum thread as a student (moderated post hidden) and as the Lecturer
    _go(st, f"{BASE}/talk/{off}/forum/")
    st.click("text=Is Repudiation the same")
    st.wait_for_load_state("networkidle")
    thread_url = st.url
    s.shot(st, "03-forum-student-view")
    lect = s.session("DEMO-LECT")
    _go(lect, thread_url)
    s.shot(lect, "04-forum-moderator-view")

    # 05-06: a private message; the recipient list holds only course contacts
    _go(st, f"{BASE}/talk/messages/new/")
    options = st.locator("#id_recipient option").all_inner_texts()
    print("recipient options:", options)
    st.select_option("#id_recipient", label=next(o for o in options if "Laila" in o))
    st.fill("#id_subject", "Question about Coursework 1")
    st.fill("#id_body", "Dear Dr Laila,\nShould the threat model cover the VM as well?\nYara")
    s.shot(st, "05-compose-contacts-only")
    st.click("form.sentinel-form button[type=submit]")
    st.wait_for_load_state("networkidle")
    _go(lect, f"{BASE}/talk/messages/")
    lect.click("text=Question about Coursework 1")
    lect.wait_for_load_state("networkidle")
    message_url = lect.url
    s.shot(lect, "06-message-recipient")

    # 07: not even the System Administrator can open it (404, existence not revealed)
    admin = s.session("DEMO-ADMIN")
    _go(admin, message_url)
    s.shot(admin, "07-message-sysadmin-404", full_page=False)

    # 08-09: attendance sheet with the 75% flag; the student's own view
    _go(lect, f"{BASE}/attendance/{off}/")
    s.shot(lect, "08-attendance-sheet")
    _go(st, f"{BASE}/attendance/mine/")
    s.shot(st, "09-my-attendance", full_page=False)

    # 10: the advisor sees the advisee's released grades and attendance, writes notes
    adv = s.session("DEMO-ADV")
    _go(adv, f"{BASE}/attendance/advising/")
    adv.click("text=Yara Student")
    adv.wait_for_load_state("networkidle")
    s.shot(adv, "10-advisor-advisee")

    # 11: a student of another course is refused the forum
    other = s.session("DEMO-STU2")
    _go(other, f"{BASE}/talk/{off}/forum/")
    s.shot(other, "11-forum-other-course-403", full_page=False)

    # 12: the audit log records the message without its content
    sec = s.session("DEMO-SECOFF")
    _go(sec, f"{BASE}/access/security/")
    sec.locator("h2:has-text('Audit log')").scroll_into_view_if_needed()
    s.shot(
        sec, "12-audit-message-and-denial", clip_selector="h2:has-text('Audit log') + table", max_height=420
    )


def _next_totp(uid: str) -> str:
    """A code from the NEXT 30-second step: the one used to sign in would be refused as a replay."""
    time.sleep(31 - time.time() % 30)
    return totp(uid)


def phase8(s: Shooter):
    st = s.session("DEMO-STU1")
    # 01: the notice with the FERPA section
    _go(st, f"{BASE}/privacy/notice/")
    s.shot(st, "01-privacy-notice-ferpa")
    # 02: optional consent switched on; history kept
    _go(st, f"{BASE}/privacy/")
    st.click("form[action*='email_alerts'] button")
    st.wait_for_load_state("networkidle")
    # 03: an access request, due in 30 days
    st.select_option("#id_type", "access")
    st.fill("#id_details", "Please send me a copy of everything you hold about me.")
    st.click("form[action*='requests/new'] button")
    st.wait_for_load_state("networkidle")
    s.shot(st, "02-my-privacy-consent-and-request")

    # 04-05: the DPO queue; completing the access request
    dpo = s.session("DEMO-DPO")
    _go(dpo, f"{BASE}/privacy/dpo/requests/")
    s.shot(dpo, "03-dpo-queue")
    dpo.locator("table").first.locator("a:has-text('Yara Student')").click()
    dpo.wait_for_load_state("networkidle")
    dpo.fill(
        "#id_resolution",
        "Copy of all records prepared (profile, enrolments, grades, submissions, attendance, messages).",
    )
    s.shot(dpo, "04-dpo-request-detail")
    dpo.click("button[value=complete]")
    dpo.wait_for_load_state("networkidle")

    # 06: the student downloads with a fresh authenticator code (step-up)
    time.sleep(5)  # the worker builds the ZIP
    _go(st, f"{BASE}/privacy/")
    st.click("text=Download my data")
    st.wait_for_load_state("networkidle")
    s.shot(st, "05-export-step-up", full_page=False)
    st.fill("#id_code", _next_totp("DEMO-STU1"))
    with st.expect_download() as dl:
        st.click("form.sentinel-form button[type=submit]")
    import zipfile

    path = dl.value.path()
    with zipfile.ZipFile(path) as zf:
        print("export contents:", zf.namelist())

    # 07-08: the breach register and the 72-hour clock
    _go(dpo, f"{BASE}/privacy/breaches/")
    s.shot(dpo, "06-breach-register")
    dpo.click("text=Grade spreadsheet e-mailed")
    dpo.wait_for_load_state("networkidle")
    s.shot(dpo, "07-breach-72h-deadline")

    # 09: the Registrar cannot open the register
    reg = s.session("DEMO-REG")
    _go(reg, f"{BASE}/privacy/breaches/")
    s.shot(reg, "08-breach-register-registrar-403", full_page=False)

    # 10: the audit log shows the privacy steps
    sec = s.session("DEMO-SECOFF")
    _go(sec, f"{BASE}/access/security/")
    sec.locator("h2:has-text('Audit log')").scroll_into_view_if_needed()
    s.shot(sec, "09-audit-privacy", clip_selector="h2:has-text('Audit log') + table", max_height=420)


def phase9(s: Shooter):
    # 01: Executive dashboard (aggregates only, small cells suppressed)
    ex = s.session("DEMO-EXEC")
    _go(ex, f"{BASE}/reports/institution/")
    s.shot(ex, "01-institution-dashboard")
    # 02: an individual-level page is refused to the Executive
    _go(ex, f"{BASE}/reports/transcripts/")
    s.shot(ex, "02-executive-transcripts-403", full_page=False)

    # 03: Dean's faculty report
    dean = s.session("DEMO-DEAN")
    _go(dean, f"{BASE}/reports/faculty/")
    s.shot(dean, "03-faculty-report")

    # 04-05: QA course specifications and anonymised results
    qa = s.session("DEMO-QA")
    _go(qa, f"{BASE}/reports/qa/")
    s.shot(qa, "04-qa-course-specs")
    qa.locator("h3:has-text('2025-FALL-A') a").first.click()
    qa.wait_for_load_state("networkidle")
    s.shot(qa, "05-qa-anonymised-results")

    # 06-08: Registrar issues a signed transcript; anyone can verify it; a change breaks it
    reg = s.session("DEMO-REG")
    _go(reg, f"{BASE}/reports/transcripts/")
    reg.fill("#id_university_id", "DEMO-STU1")
    reg.click("form.sentinel-form button[type=submit]")
    reg.wait_for_load_state("networkidle")
    reg.click("text=Issue signed transcript")
    reg.wait_for_load_state("networkidle")
    s.shot(reg, "06-transcript-issued")
    token = reg.input_value("#transcript-code")
    anon = s.browser.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 800}).new_page()
    _go(anon, f"{BASE}/reports/transcripts/verify/")
    anon.fill("#id_token", token)
    anon.click("form.sentinel-form button[type=submit]")
    anon.wait_for_load_state("networkidle")
    s.shot(anon, "07-transcript-verified-public")
    _go(anon, f"{BASE}/reports/transcripts/verify/")
    anon.fill("#id_token", token.replace("Pass", "Pasz") if "Pass" in token else token[:-3] + "xyz")
    anon.click("form.sentinel-form button[type=submit]")
    anon.wait_for_load_state("networkidle")
    s.shot(anon, "08-transcript-tampered", full_page=False)

    # 09-10: exam timetable (officer) and the students' views (resit only for the student who failed)
    exams = s.session("DEMO-EXAMS")
    _go(exams, f"{BASE}/reports/exams/")
    s.shot(exams, "09-exam-timetable")
    st3 = s.session("DEMO-STU3")
    _go(st3, f"{BASE}/reports/exams/mine/")
    s.shot(st3, "10-my-exams-with-resit", full_page=False)
    st1 = s.session("DEMO-STU1")
    _go(st1, f"{BASE}/reports/exams/mine/")
    s.shot(st1, "11-my-exams-no-resit", full_page=False)


def drill(s: Shooter):
    """Phase 11 alert drill: real attack-like traffic against the dev stack (no screenshots)."""
    import random
    import string

    # T1110: 12 failed logins from one IP, spaced to pass Nginx's 10/min login limit
    anon = s.browser.new_context(ignore_https_errors=True).new_page()
    for i in range(12):
        anon.goto(f"{BASE}/accounts/login/")
        anon.fill("#id_username", "GUESS-" + "".join(random.choices(string.ascii_uppercase, k=6)))  # noqa: S311  # drill data, not security
        anon.fill("#id_password", "Winter2026!")
        anon.click("button[type=submit]")
        anon.wait_for_load_state("networkidle")
        print("failed login", i + 1)
        time.sleep(6.5)
    # T1190: SQL injection and XSS probes (blocked by ModSecurity)
    for q in ("1' OR '1'='1", "' UNION SELECT password_hash FROM users--", "<script>alert(1)</script>"):
        anon.goto(f"{BASE}/courses/?q={q}")
    print("waf probes sent")
    # T1083: a student probing pages and records they may not open
    st = s.session("DEMO-STU2")
    for i in range(22):
        st.goto(f"{BASE}/reports/institution/" if i % 2 else f"{BASE}/privacy/breaches/")
    print("denial burst sent")
    # T1078: a privileged account signs in from a new browser (fresh context = new device)
    s.session("DEMO-SECOFF")
    print("privileged new-device sign-in done")


def brute(s: Shooter):
    """T1110 drill: 13 failed logins from one IP, one every 12.5 s (inside Nginx's 10/min login limit)."""
    import random
    import string

    anon = s.browser.new_context(ignore_https_errors=True).new_page()
    for i in range(13):
        anon.goto(f"{BASE}/accounts/login/")
        anon.fill("#id_username", "GUESS-" + "".join(random.choices(string.ascii_uppercase, k=6)))  # noqa: S311
        anon.fill("#id_password", "Winter2026!")
        anon.click("button[type=submit]")
        anon.wait_for_load_state("networkidle")
        print("failed login", i + 1, anon.url)
        time.sleep(12.5)


def probes(s: Shooter):
    """T1083 + T1078 drill only (no failed logins)."""
    st = s.session("DEMO-STU2")
    for i in range(22):
        st.goto(f"{BASE}/reports/institution/" if i % 2 else f"{BASE}/privacy/breaches/")
    print("denial burst sent")
    s.session("DEMO-SECOFF")
    print("privileged new-device sign-in done")


def phase11(s: Shooter):
    pw = Path("/grafana_pw").read_text().strip()
    ctx = s.browser.new_context(viewport={"width": 1440, "height": 900})
    g = ctx.new_page()
    g.goto("http://grafana:3000/login")
    g.fill("input[name=user]", "sentinel-admin")
    g.fill("input[name=password]", pw)
    g.click("button[type=submit]")
    g.wait_for_load_state("networkidle")
    g.goto("http://grafana:3000/alerting/list?view=list&search=state:firing")
    g.wait_for_load_state("networkidle")
    time.sleep(2)
    g.get_by_role("button", name="Expand all").click()
    time.sleep(3)
    s.shot(g, "01-alerts-firing")
    g.goto("http://grafana:3000/alerting/list?view=list")
    g.wait_for_load_state("networkidle")
    time.sleep(3)
    s.shot(g, "02-all-alert-rules")
    g.goto("http://grafana:3000/d/sentinel-security?orgId=1&from=now-1h&to=now")
    g.wait_for_load_state("networkidle")
    time.sleep(6)
    s.shot(g, "03-security-dashboard")
    m = ctx.new_page()
    m.goto("http://mailpit:8025/")
    m.wait_for_load_state("networkidle")
    time.sleep(2)
    s.shot(m, "04-alert-emails", full_page=False)
    m.goto("http://mailpit:8025/search?q=subject%3AFIRING")
    m.wait_for_load_state("networkidle")
    time.sleep(2)
    first = m.locator("a.message, .message-list a, [data-testid='message']").first
    if first.count():
        first.click()
        m.wait_for_load_state("networkidle")
        time.sleep(2)
        s.shot(m, "05-alert-email-detail", full_page=False)


PHASES = {
    "phase3": phase3,
    "phase4": phase4,
    "phase5": phase5,
    "phase6": phase6,
    "phase7": phase7,
    "phase8": phase8,
    "phase9": phase9,
    "drill": drill,
    "brute": brute,
    "probes": probes,
    "phase11": phase11,
}

if __name__ == "__main__":
    phase = sys.argv[1]
    start_forwarder()
    with sync_playwright() as pw:
        shooter = Shooter(pw, phase)
        PHASES[phase](shooter)
        shooter.browser.close()
    print(f"{len(shooter.taken)} screenshots in docs/evidence/{phase}/")
