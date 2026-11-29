"""Create (or refresh) a small demo university: two faculties, departments, courses, one current
term, and one account per role. Used for evidence screenshots, testing and the presentation.

Every run gives each DEMO-* account a NEW random password and a NEW TOTP secret and prints them
as JSON on stdout, exactly once. Redirect it into secrets/ (git-ignored), never into the repo:

    docker compose ... exec -T web python manage.py seed_demo --yes-demo-data > secrets/demo_accounts.json

Demo accounts must be removed before real users are on the system (risk register).
"""

from __future__ import annotations

import json
import secrets
from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from accounts.mfa import new_secret
from accounts.models import MFADevice, RecoveryCode, User
from assessments.models import Assignment, Quiz, QuizAttempt, QuizQuestion
from attendance.services import sync_advising_links
from content.models import CourseModule, Material
from content.sanitise import clean_html
from courses.models import Course, CourseOffering, Enrolment
from courses.services import sync_course_staff
from organisation.models import AcademicTerm, Department, Faculty, Programme
from privacy.models import Consent
from rbac import catalogue
from rbac.models import UserRole
from rbac.services import ScopeRef, grant_role

# university_id, name, role, scope kind, scope key, awareness acknowledged
ACCOUNTS = [
    ("DEMO-ADMIN", "Sara Admin", "sysadmin", "global", None, True),
    ("DEMO-SECOFF", "Omar Security", "security_officer", "global", None, True),
    ("DEMO-HELP", "Hana Helpdesk", "helpdesk", "global", None, True),
    ("DEMO-REG", "Rami Registrar", "registrar", "global", None, True),
    ("DEMO-EXAMS", "Eman Exams", "exams_officer", "global", None, True),
    ("DEMO-DEAN", "Dr Dina Dean", "dean", "faculty", "ENG", True),
    ("DEMO-HOD", "Dr Hassan Head", "head_of_department", "department", "CS", True),
    ("DEMO-LECT", "Dr Laila Lecturer", "lecturer", "offering", "KH6000CMD", True),
    ("DEMO-TA", "Tamer Assistant", "ta", "offering", "KH6000CMD", True),
    ("DEMO-NEW", "Nour Newstaff", "lecturer", "offering", "KH5000CMD", False),  # awareness pending
    ("DEMO-STU1", "Yara Student", "student", "self", None, True),
    ("DEMO-STU2", "Karim Student", "student", "self", None, True),
    ("DEMO-STU3", "Mona Student", "student", "self", None, True),
    ("DEMO-DPO", "Dalia Privacy", "dpo", "global", None, True),
    ("DEMO-EXEC", "Ehab Executive", "executive", "global", None, True),
    ("DEMO-QA", "Qamar Quality", "qa_officer", "global", None, True),
    ("DEMO-ADV", "Dr Adel Advisor", "advisor", "advisee", "DEMO-STU1", True),
]
ENROL = {"DEMO-STU1": "KH6000CMD", "DEMO-STU2": "AC1000", "DEMO-STU3": "KH6000CMD"}


class Command(BaseCommand):
    help = "Create/refresh the demo university and print fresh demo credentials as JSON (once)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--yes-demo-data", action="store_true", help="confirm you want demo accounts here"
        )

    def handle(self, *args, yes_demo_data, **options):
        if not yes_demo_data:
            raise CommandError("Refusing without --yes-demo-data (this creates DEMO-* accounts).")
        with transaction.atomic():
            offerings = self._organisation()
            creds = [self._account(row, offerings) for row in ACCOUNTS]
            self._content(offerings["KH6000CMD"])
            self._assessments(offerings["KH6000CMD"])
            self._communication_and_privacy(offerings["KH6000CMD"])
            self._past_term_and_exams(offerings["KH6000CMD"])
        self.stdout.write(
            json.dumps(
                {"accounts": creds, "offerings": {k: str(v.pk) for k, v in offerings.items()}}, indent=2
            )
        )

    # ------------------------------------------------------------------ organisation
    def _organisation(self) -> dict:
        eng, _ = Faculty.objects.get_or_create(code="ENG", defaults={"name": "Faculty of Engineering"})
        bus, _ = Faculty.objects.get_or_create(code="BUS", defaults={"name": "Faculty of Business"})
        cs, _ = Department.objects.get_or_create(
            code="CS", defaults={"faculty": eng, "name": "Computer Science"}
        )
        acc, _ = Department.objects.get_or_create(code="ACC", defaults={"faculty": bus, "name": "Accounting"})
        Programme.objects.get_or_create(
            code="BSC-CYB", defaults={"department": cs, "name": "BSc Cyber Security"}
        )
        term, _ = AcademicTerm.objects.get_or_create(
            code="2026-FALL",
            defaults={
                "name": "Fall 2026",
                "start_date": "2026-09-01",
                "end_date": "2027-01-15",
                "is_current": not AcademicTerm.objects.filter(is_current=True).exists(),
            },
        )
        courses = {
            "KH6000CMD": (cs, "Security"),
            "KH5000CMD": (cs, "Computer Networks"),
            "AC1000": (acc, "Principles of Accounting"),
        }
        # Back to the baseline: drop draft courses proposed during earlier demo/screenshot runs.
        Course.objects.filter(status=Course.Status.DRAFT, offerings__isnull=True).exclude(
            code__in=courses
        ).delete()
        offerings = {}
        for code, (dept, title) in courses.items():
            course, _ = Course.objects.get_or_create(
                code=code, defaults={"department": dept, "title": title, "credits": 20, "status": "active"}
            )
            offerings[code], _ = CourseOffering.objects.get_or_create(course=course, term=term, section="A")
        return offerings

    # ------------------------------------------------------------------ course content
    @staticmethod
    def _content(offering) -> None:
        # Back to the baseline: remove modules (and their files) added by earlier demo/screenshot runs.
        from content.services import delete_module

        for extra in CourseModule.objects.filter(offering=offering, position__gt=1):
            delete_module(actor=None, module=extra)
        week1, _ = CourseModule.objects.get_or_create(
            offering=offering, position=0, defaults={"title": "Week 1: Threat modelling"}
        )
        Material.objects.get_or_create(
            module=week1,
            title="Introduction to STRIDE",
            defaults={
                "type": Material.Type.PAGE,
                "body": clean_html(
                    "<h2>STRIDE</h2><p>Spoofing, Tampering, Repudiation, Information disclosure, "
                    "Denial of service and Elevation of privilege.</p><ul><li>Draw the data flow</li>"
                    "<li>Mark the trust boundaries</li><li>Apply STRIDE to each element</li></ul>"
                ),
            },
        )
        Material.objects.get_or_create(
            module=week1,
            title="OWASP Threat Modeling Cheat Sheet",
            defaults={
                "type": Material.Type.LINK,
                "url": "https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html",
                "position": 1,
            },
        )
        CourseModule.objects.get_or_create(
            offering=offering,
            position=1,
            defaults={"title": "Week 12: Exam revision", "release_at": timezone.now() + timedelta(days=30)},
        )

    # ------------------------------------------------------------------ assessments
    @staticmethod
    def _assessments(offering) -> None:
        now = timezone.now()
        # Back to the baseline: hide assignments made by screenshot runs (soft delete keeps history)
        # and give the demo quiz a fresh start.
        Assignment.objects.filter(offering=offering, title__startswith="Screenshot run").delete()
        Assignment.objects.get_or_create(
            offering=offering,
            title="Coursework 1: Threat model",
            defaults={
                "description": "Produce a STRIDE threat model of SentinelLMS (max. 2,000 words, PDF).",
                "max_score": 100,
                "weight": 50,
                "due_at": now + timedelta(days=7),
                "late_until": now + timedelta(days=8),
            },
        )
        quiz, created = Quiz.objects.get_or_create(
            offering=offering,
            title="STRIDE quiz",
            defaults={
                "opens_at": now - timedelta(days=1),
                "closes_at": now + timedelta(days=30),
                "time_limit_minutes": 15,
                "max_attempts": 1,
                "max_score": 10,
                "weight": 10,
            },
        )
        if created:
            for i, (kind, text, options, correct) in enumerate(
                [
                    (
                        "single",
                        "What does the T in STRIDE stand for?",
                        ["Theft", "Tampering", "Tracing"],
                        "2",
                    ),
                    (
                        "multiple",
                        "Which threats break confidentiality?",
                        ["Information disclosure", "Denial of service", "Elevation of privilege"],
                        ["1"],
                    ),
                    (
                        "short",
                        "Which attack does a strict Content Security Policy mainly limit?",
                        [],
                        ["XSS", "cross-site scripting"],
                    ),
                ]
            ):
                QuizQuestion.objects.create(
                    quiz=quiz, position=i, type=kind, text=text, options=options, correct_answer=correct
                )
        QuizAttempt.objects.filter(quiz=quiz).delete()  # soft delete

    # ------------------------------------------------------------------ accounts
    def _account(self, row, offerings) -> dict:
        uid, name, role, kind, key, aware = row
        password = secrets.token_urlsafe(18)
        user = User.objects.filter(university_id=uid).first()
        if user is None:
            user = User.objects.create_user(uid, f"{uid.lower()}@example.edu", None, name=name)
        user.set_password(password)
        user.is_active = True
        user.failed_logins = 0
        user.locked_until = None
        user.save()
        # Fresh MFA secret every run, so old copies of the credentials file stop working.
        MFADevice.objects.filter(user=user).delete()
        RecoveryCode.objects.filter(user=user).delete()
        secret = new_secret()
        MFADevice.objects.create(user=user, name="Demo authenticator", secret=secret, confirmed=True)
        User.objects.filter(pk=user.pk).update(mfa_enabled=True)
        Consent.objects.get_or_create(
            user=user,
            policy_version=settings.PRIVACY_NOTICE_VERSION,
            purpose="core_lms",
            withdrawn_at=None,
            defaults={"given_at": timezone.now()},
        )
        if aware:
            Consent.objects.get_or_create(
                user=user,
                policy_version=settings.SECURITY_AWARENESS_VERSION,
                purpose="security_awareness",
                withdrawn_at=None,
                defaults={"given_at": timezone.now()},
            )
        else:
            Consent.objects.filter(user=user, purpose="security_awareness").delete()

        scope = self._scope(user, kind, key, offerings)
        # Back to the baseline: revoke any extra role a previous demo or screenshot run granted.
        UserRole.objects.filter(user=user, revoked_at__isnull=True).exclude(
            role__code=role, scope_type=scope.scope_type, scope_id=scope.scope_id
        ).update(revoked_at=timezone.now(), reason="[seed_demo] reset to baseline")
        from axes.utils import reset as axes_reset

        axes_reset(username=uid)
        if not UserRole.objects.filter(
            user=user,
            role__code=role,
            scope_type=scope.scope_type,
            scope_id=scope.scope_id,
            revoked_at__isnull=True,
        ).exists():
            grant_role(actor=None, user=user, role_code=role, scope=scope, reason="[seed_demo] demo account")
        sync_course_staff(user)
        sync_advising_links(user)
        if uid in ENROL:
            Enrolment.objects.get_or_create(offering=offerings[ENROL[uid]], student=user)
        return {"university_id": uid, "name": name, "role": role, "password": password, "totp_secret": secret}

    @staticmethod
    def _scope(user, kind, key, offerings) -> ScopeRef:
        if kind == "global":
            return ScopeRef(catalogue.GLOBAL)
        if kind == "self":
            return ScopeRef(catalogue.STUDENT, user.pk)
        if kind == "advisee":
            return ScopeRef(catalogue.STUDENT, User.objects.get(university_id=key).pk)
        if kind == "faculty":
            return ScopeRef(catalogue.FACULTY, Faculty.objects.get(code=key).pk)
        if kind == "department":
            return ScopeRef(catalogue.DEPARTMENT, Department.objects.get(code=key).pk)
        return ScopeRef(catalogue.OFFERING, offerings[key].pk)

    # ------------------------------------------------------------------ Phases 7 and 8
    @staticmethod
    def _communication_and_privacy(offering) -> None:
        """Announcement, forum (with one moderated post), messages, attendance (one student below
        75%), advising notes, an open access request and a recorded breach."""
        from attendance import services as attendance
        from attendance.models import AdvisingLink, AttendanceRecord
        from communication.models import Announcement, ForumPost, ForumThread, Message
        from privacy.models import DataSubjectRequest, PersonalDataBreach

        u = {x.university_id: x for x in User.objects.filter(university_id__startswith="DEMO-")}
        lect, ta, stu1, stu2, stu3 = (
            u[k] for k in ("DEMO-LECT", "DEMO-TA", "DEMO-STU1", "DEMO-STU2", "DEMO-STU3")
        )
        demo = list(u.values())
        Announcement.objects.filter(offering=offering).delete()
        ForumPost.objects.filter(thread__offering=offering).delete()
        ForumThread.objects.filter(offering=offering).delete()
        Message.objects.filter(sender__in=demo).delete()
        AttendanceRecord.all_objects.filter(offering=offering).hard_delete()
        DataSubjectRequest.objects.filter(user__in=demo).delete()
        PersonalDataBreach.objects.filter(reported_by__in=demo).delete()

        Announcement.objects.create(
            offering=offering,
            author=lect,
            title="Coursework 1 clinic on Thursday",
            body=clean_html("<p>Bring your <b>threat model</b> draft to the lab on Thursday, 10:00.</p>"),
        )
        thread = ForumThread.objects.create(
            offering=offering,
            author=stu1,
            title="Is Repudiation the same as non-repudiation?",
            body=clean_html("<p>In STRIDE, R is Repudiation. How does that relate to non-repudiation?</p>"),
        )
        ForumPost.objects.create(
            thread=thread,
            author=ta,
            body=clean_html(
                "<p>Repudiation is the threat; non-repudiation (signed, audited records) is the control.</p>"
            ),
        )
        ForumPost.objects.create(
            thread=thread,
            author=stu3,
            body="Can someone send me their answers to the quiz?",
            is_hidden=True,
            hidden_by=lect,
        )
        Message.objects.create(
            sender=stu1,
            recipient=lect,
            subject="Extension request",
            body="Dear Dr Laila,\nCould I have two more days for Coursework 1? I was ill last week.\nYara",
        )
        S = AttendanceRecord.Status
        pattern = {
            stu1: [S.PRESENT] * 5 + [S.LATE],
            stu3: [S.PRESENT, S.ABSENT, S.ABSENT, S.PRESENT, S.ABSENT, S.EXCUSED],
        }
        today = timezone.localdate()
        for student, marks in pattern.items():
            for i, status in enumerate(marks):
                AttendanceRecord.objects.create(
                    offering=offering,
                    student=student,
                    session_date=today - timedelta(days=7 * (6 - i)),
                    status=status,
                    recorded_by=lect,
                )
        link = AdvisingLink.objects.filter(student=stu1, is_active=True).first()
        if link:
            attendance.save_notes(
                actor=link.advisor,
                link=link,
                notes="Good progress. Discussed time management before Coursework 1.",
            )
        DataSubjectRequest.objects.create(
            user=stu2,
            type="access",
            details="Please send me a copy of all my data.",
            due_at=timezone.now() + timedelta(days=30),
        )
        PersonalDataBreach.objects.create(
            title="Grade spreadsheet e-mailed to the wrong list",
            description="A spreadsheet with names and Coursework 1 marks was sent to a student mailing list "
            "instead of the module team. Recall requested; recipients asked to delete it.",
            data_categories="names, university IDs, coursework marks",
            people_affected=38,
            risk="risk",
            detected_at=timezone.now() - timedelta(hours=30),
            reported_by=u["DEMO-SECOFF"],
            containment="Mail recall sent; list moderators removed the message from the archive.",
            contained_at=timezone.now() - timedelta(hours=28),
        )

    # ------------------------------------------------------------------ Phase 9
    @staticmethod
    def _past_term_and_exams(current) -> None:
        """A finished 2025 term (Networks, all marks locked) with a cohort of 8 students who
        cannot sign in, so dashboards show real figures instead of "<5"; one exam and one resit."""
        from assessments.models import ExamSession, Grade
        from attendance.models import AttendanceRecord

        u = {x.university_id: x for x in User.objects.filter(university_id__startswith="DEMO-")}
        lect, hod, exams = u["DEMO-LECT"], u["DEMO-HOD"], u["DEMO-EXAMS"]
        term, _ = AcademicTerm.objects.get_or_create(
            code="2025-FALL",
            defaults={"name": "Fall 2025", "start_date": "2025-09-01", "end_date": "2026-01-15"},
        )
        net = Course.objects.get(code="KH5000CMD")
        past, _ = CourseOffering.objects.get_or_create(course=net, term=term, section="A")
        now = timezone.now()
        project, _ = Assignment.objects.get_or_create(
            offering=past,
            title="Networks final project",
            defaults={
                "max_score": 100,
                "weight": 100,
                "due_at": now - timedelta(days=330),
                "sheet_approved_by": hod,
                "sheet_approved_at": now - timedelta(days=320),
                "sheet_locked_by": exams,
                "sheet_locked_at": now - timedelta(days=318),
            },
        )
        cohort = []
        for i in range(1, 9):
            uid = f"DEMO-C{i:02d}"
            user = User.objects.filter(university_id=uid).first() or User.objects.create_user(
                uid, f"{uid.lower()}@example.edu", None, name=f"Cohort Student {i}"
            )
            cohort.append(user)  # no password, no MFA: these accounts cannot sign in
        marks = [72, 36, 58, 64, 45, 81, 33, 55, 69, 50]
        S = AttendanceRecord.Status
        for student, mark in zip([u["DEMO-STU1"], u["DEMO-STU3"], *cohort], marks, strict=True):
            Enrolment.objects.get_or_create(offering=past, student=student)
            Grade.objects.get_or_create(
                assignment=project,
                student=student,
                defaults={
                    "score": mark,
                    "status": "locked",
                    "graded_by": lect,
                    "released_by": lect,
                    "released_at": now - timedelta(days=325),
                    "locked_at": now - timedelta(days=318),
                },
            )
            for week in range(10):
                AttendanceRecord.objects.get_or_create(
                    offering=past,
                    student=student,
                    session_date=(now - timedelta(days=440 - 7 * week)).date(),
                    defaults={
                        "status": S.ABSENT if (mark < 40 and week % 3 == 0) else S.PRESENT,
                        "recorded_by": lect,
                    },
                )
        ExamSession.objects.filter(offering__in=[past, current]).delete()
        start = (now + timedelta(days=14)).replace(hour=9, minute=0, second=0, microsecond=0)
        ExamSession.objects.create(
            offering=current,
            kind="exam",
            starts_at=start,
            ends_at=start + timedelta(hours=2),
            room="Hall A",
            created_by=exams,
        )
        ExamSession.objects.create(
            offering=past,
            kind="resit",
            starts_at=start + timedelta(days=2),
            ends_at=start + timedelta(days=2, hours=2),
            room="Lab 3",
            created_by=exams,
        )
