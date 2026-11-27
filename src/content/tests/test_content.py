"""Phase 4 + 5: course content and secure uploads (proposal 2.4 and 5.2)."""

import socket
import struct
import threading
from datetime import timedelta

import pytest
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.utils import timezone

from accounts.tests.helpers import get, login, post
from audit.models import AuditLog, SecurityEvent
from content import clamd, tasks, uploads
from content.models import CourseModule, Material, StoredFile
from content.sanitise import clean_html
from rbac import catalogue
from rbac.tests.helpers import enrol, person, world

pytestmark = pytest.mark.django_db

PDF = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n"
PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a4c00000000049454e44ae426082"
)
EXE = (
    b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
    + b"\x00" * 44
    + b"\x80\x00\x00\x00"
    + b"\x00" * 64
    + b"PE\x00\x00L\x01"
)
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture(autouse=True)
def filestore(settings, tmp_path):
    settings.SENTINEL_FILESTORE = str(tmp_path)
    return tmp_path


_sessions: dict = {}


@pytest.fixture(autouse=True)
def _fresh_sessions():
    _sessions.clear()


def signed_in(user):
    """One signed-in client per user per test (signing in twice in the same 30 s would reuse a
    TOTP code, which SentinelLMS correctly refuses as a replay)."""
    if user.pk not in _sessions:
        c = Client()
        login(c, user)
        _sessions[user.pk] = c
    return _sessions[user.pk]


@pytest.fixture
def course():
    w = world()
    lecturer = person("lecturer", catalogue.OFFERING, w.cs_offering.pk)
    ta = person("ta", catalogue.OFFERING, w.cs_offering.pk)
    student = person("student")
    enrol(student, w.cs_offering)
    module = CourseModule.objects.create(offering=w.cs_offering, title="Week 1", position=0)
    return w, lecturer, ta, student, module


def add_file(client, module, name, data, title="Slides"):
    return post(
        client,
        f"/courses/modules/{module.pk}/materials/add/",
        {"type": "file", "title": title, "body": "", "url": "", "upload": SimpleUploadedFile(name, data)},
    )


# --------------------------------------------------------------------------- modules and permissions
def test_lecturer_ta_and_student_get_the_matrix_rights(course):
    w, lecturer, ta, student, module = course
    page = {"type": "page", "title": "Intro", "body": "<p>Hello</p>", "url": ""}
    assert post(signed_in(lecturer), f"/courses/modules/{module.pk}/materials/add/", page).status_code == 302
    material = Material.objects.get(title="Intro")

    ta_c = signed_in(ta)
    assert (
        post(ta_c, f"/courses/modules/{module.pk}/materials/add/", {**page, "title": "TA notes"}).status_code
        == 302
    )
    assert post(ta_c, f"/courses/materials/{material.pk}/delete/").status_code == 403  # TA: no delete

    st = signed_in(student)
    assert get(st, f"/courses/materials/{material.pk}/").status_code == 200
    assert post(st, f"/courses/modules/{module.pk}/materials/add/", page).status_code == 403
    assert post(st, f"/courses/materials/{material.pk}/edit/", page).status_code == 403
    assert post(signed_in(lecturer), f"/courses/materials/{material.pk}/delete/").status_code == 302
    assert not Material.objects.filter(pk=material.pk).exists()
    assert {"material.create", "material.delete"} <= set(AuditLog.objects.values_list("action", flat=True))


def test_lecturer_of_another_course_is_refused(course):
    w, *_, module = course
    other = person("lecturer", catalogue.OFFERING, w.cs_offering_2.pk)
    assert get(signed_in(other), f"/courses/{w.cs_offering.pk}/").status_code == 403
    r = post(
        signed_in(other),
        f"/courses/modules/{module.pk}/materials/add/",
        {"type": "page", "title": "x", "body": "x", "url": ""},
    )
    assert r.status_code == 403


def test_unreleased_modules_are_hidden_from_students(course):
    w, lecturer, _, student, module = course
    module.release_at = timezone.now() + timedelta(days=7)
    module.save()
    m = Material.objects.create(module=module, type="page", title="Exam hints", body="<p>secret</p>")
    assert b"Exam hints" not in get(signed_in(student), f"/courses/{w.cs_offering.pk}/").content
    assert get(signed_in(student), f"/courses/materials/{m.pk}/").status_code == 403
    staff_view = get(signed_in(lecturer), f"/courses/{w.cs_offering.pk}/").content
    assert b"Exam hints" in staff_view and b"Hidden from students until" in staff_view


# --------------------------------------------------------------------------- XSS and links
def test_text_pages_are_sanitised_on_save_and_on_display(course):
    _, lecturer, _, student, module = course
    evil = (
        '<p onclick="steal()">Hi<script>alert(1)</script></p><img src=x onerror=alert(2)>'
        '<a href="javascript:alert(3)">x</a><a href="https://example.org">ok</a><style>*{}</style>'
    )
    post(
        signed_in(lecturer),
        f"/courses/modules/{module.pk}/materials/add/",
        {"type": "page", "title": "XSS", "body": evil, "url": ""},
    )
    m = Material.objects.get(title="XSS")
    for bad in ("<script", "onclick", "onerror", "javascript:", "<img", "<style"):
        assert bad not in m.body
    assert 'href="https://example.org"' in m.body and "noopener" in m.body
    # even a body changed directly in the database is cleaned again when displayed
    Material.objects.filter(pk=m.pk).update(body="<p>x</p><script>alert(4)</script>")
    html = get(signed_in(student), f"/courses/materials/{m.pk}/").content.decode()
    assert "<script>alert(4)" not in html


@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "http://example.org", "data:text/html,x", "https://u:p@example.org"]
)
def test_links_must_be_plain_https(course, url):
    _, lecturer, _, _, module = course
    r = post(
        signed_in(lecturer),
        f"/courses/modules/{module.pk}/materials/add/",
        {"type": "link", "title": "L", "body": "", "url": url},
    )
    assert r.status_code == 200 and not Material.objects.filter(title="L").exists()


def test_clean_html_keeps_basic_formatting():
    assert clean_html("<p><strong>a</strong> <em>b</em></p><ul><li>c</li></ul>") == (
        "<p><strong>a</strong> <em>b</em></p><ul><li>c</li></ul>"
    )


# --------------------------------------------------------------------------- uploads: validation
def test_pdf_upload_is_quarantined_until_scanned(course, filestore):
    _, lecturer, _, student, module = course
    assert add_file(signed_in(lecturer), module, "week1.pdf", PDF).status_code == 302
    f = StoredFile.objects.get()
    assert f.mime_type == "application/pdf" and f.scan_status == "pending" and f.size_bytes == len(PDF)
    assert f.storage_name != "week1.pdf" and len(f.storage_name) >= 32
    assert (filestore / "quarantine" / f.storage_name).is_file()
    material = Material.objects.get(file=f)
    assert get(signed_in(student), f"/courses/materials/{material.pk}/download/").status_code == 404


@pytest.mark.parametrize(
    ("name", "data", "message"),
    [
        ("virus.exe", EXE, b"This file type is not allowed"),
        ("notes.pdf", EXE, b"does not match its extension"),
        ("photo.pdf", PNG, b"does not match its extension"),
        ("empty.pdf", b"", b"empty"),
        ("page.html", b"<html><script>alert(1)</script></html>", b"This file type is not allowed"),
    ],
)
def test_bad_uploads_are_refused_and_nothing_is_kept(course, filestore, name, data, message):
    _, lecturer, _, _, module = course
    r = add_file(signed_in(lecturer), module, name, data)
    assert r.status_code == 200 and message in r.content
    assert not StoredFile.objects.exists()
    assert not any((filestore / "quarantine").glob("*")) if (filestore / "quarantine").exists() else True


def test_uploads_over_the_limit_are_refused(course, settings):
    _, lecturer, _, _, module = course
    settings.SENTINEL_MAX_UPLOAD_BYTES = 50
    r = add_file(signed_in(lecturer), module, "big.pdf", PDF)
    assert r.status_code == 200 and b"25 MB limit" in r.content and not StoredFile.objects.exists()


def test_display_names_cannot_traverse_paths():
    assert uploads.safe_display_name("../../etc/passwd.PDF") == "passwd.pdf"
    assert uploads.safe_display_name("..\\..\\boot.ini") == "boot.ini"
    assert uploads.safe_display_name('a<b>"c".pdf') == "a_b__c_.pdf"


# --------------------------------------------------------------------------- uploads: scanning and download
def test_clean_file_is_released_and_served_as_a_download(
    course, filestore, monkeypatch, django_capture_on_commit_callbacks
):
    _, lecturer, _, student, module = course
    monkeypatch.setattr(clamd, "scan_file", lambda path: clamd.ScanResult(False))
    with django_capture_on_commit_callbacks(execute=True):
        add_file(signed_in(lecturer), module, "week1.pdf", PDF)
    f = StoredFile.objects.get()
    assert f.scan_status == "clean" and f.scanned_at is not None
    assert (filestore / "clean" / f.storage_name).is_file()
    assert not (filestore / "quarantine" / f.storage_name).exists()

    material = Material.objects.get(file=f)
    r = get(signed_in(student), f"/courses/materials/{material.pk}/download/")
    assert r.status_code == 200
    assert r["Content-Disposition"].startswith("attachment;") and "week1.pdf" in r["Content-Disposition"]
    assert r["Content-Security-Policy"] == "sandbox; default-src 'none'"
    assert r["X-Content-Type-Options"] == "nosniff"
    assert b"".join(r.streaming_content) == PDF
    assert AuditLog.objects.filter(action="file.download", actor_id=student.pk).exists()


def test_students_of_other_courses_cannot_download(course, monkeypatch, django_capture_on_commit_callbacks):
    w, lecturer, _, _, module = course
    monkeypatch.setattr(clamd, "scan_file", lambda path: clamd.ScanResult(False))
    with django_capture_on_commit_callbacks(execute=True):
        add_file(signed_in(lecturer), module, "week1.pdf", PDF)
    outsider = person("student")
    enrol(outsider, w.acc_offering)
    material = Material.objects.get()
    assert get(signed_in(outsider), f"/courses/materials/{material.pk}/download/").status_code == 403


def test_infected_upload_is_deleted_alerted_and_never_downloadable(
    course, filestore, monkeypatch, django_capture_on_commit_callbacks
):
    _, lecturer, _, student, module = course
    officer = person("security_officer")
    monkeypatch.setattr(clamd, "scan_file", lambda path: clamd.ScanResult(True, "Win.Test.EICAR_HDB-1"))
    with django_capture_on_commit_callbacks(execute=True):
        add_file(signed_in(lecturer), module, "eicar.txt", EICAR, title="Totally safe notes")
    f = StoredFile.objects.get()
    assert f.scan_status == "infected"
    assert not (filestore / "quarantine" / f.storage_name).exists()
    assert not (filestore / "clean" / f.storage_name).exists()
    event = SecurityEvent.objects.get(event_type="malware_detected")
    assert event.severity == "critical" and event.user_id == lecturer.pk
    assert event.details["signature"] == "Win.Test.EICAR_HDB-1"
    assert AuditLog.objects.filter(action="file.infected").exists()
    assert any(officer.email in m.to and "infected upload" in m.subject for m in mail.outbox)
    material = Material.objects.get(file=f)
    assert get(signed_in(student), f"/courses/materials/{material.pk}/download/").status_code == 404
    page = get(signed_in(lecturer), f"/courses/{module.offering_id}/").content
    assert b"Blocked: malware detected" in page


def test_scanner_outage_ends_in_error_not_release(course, monkeypatch):
    _, lecturer, _, _, module = course
    add_file(signed_in(lecturer), module, "week1.pdf", PDF)
    f = StoredFile.objects.get()

    def down(path):
        raise clamd.ClamdUnavailable("clamd not reachable")

    monkeypatch.setattr(clamd, "scan_file", down)
    assert tasks.scan_file.apply(args=[str(f.pk)], retries=tasks.MAX_RETRIES).get() == "error"
    f.refresh_from_db()
    assert f.scan_status == "error" and not f.is_downloadable


# --------------------------------------------------------------------------- clamd protocol
class FakeClamd:
    """Speaks just enough of the clamd INSTREAM protocol to check our framing."""

    def __init__(self, reply: bytes):
        self.reply, self.received = reply, b""
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        conn, _ = self.sock.accept()
        with conn:
            assert conn.recv(10) == b"zINSTREAM\0"
            while True:
                (size,) = struct.unpack(">I", conn.recv(4, socket.MSG_WAITALL))
                if size == 0:
                    break
                self.received += conn.recv(size, socket.MSG_WAITALL)
            conn.sendall(self.reply)


@pytest.mark.parametrize(
    ("reply", "infected", "signature"),
    [(b"stream: OK\0", False, ""), (b"stream: Win.Test.EICAR_HDB-1 FOUND\0", True, "Win.Test.EICAR_HDB-1")],
)
def test_clamd_client_streams_the_file(tmp_path, settings, reply, infected, signature):
    server = FakeClamd(reply)
    settings.SENTINEL_CLAMD_HOST, settings.SENTINEL_CLAMD_PORT = "127.0.0.1", server.port
    path = tmp_path / "f.txt"
    path.write_bytes(EICAR)
    result = clamd.scan_file(path)
    assert (result.infected, result.signature) == (infected, signature)
    assert server.received == EICAR


def test_clamd_errors_are_not_treated_as_clean():
    with pytest.raises(clamd.ClamdUnavailable):
        clamd.parse_reply("INSTREAM size limit exceeded. ERROR")


def test_unreachable_clamd_raises(settings):
    settings.SENTINEL_CLAMD_HOST, settings.SENTINEL_CLAMD_PORT = "127.0.0.1", 1
    with pytest.raises(clamd.ClamdUnavailable):
        clamd.scan_file(__file__)
