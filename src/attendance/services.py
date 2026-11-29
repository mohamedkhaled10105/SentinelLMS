"""Attendance and academic advising (proposal 2.2 and 2.4).

* Attendance is recorded per session for the students enrolled in an offering. A correction
  soft-deletes the old record and writes a new one, so the history survives (R-attendance
  tampering), and both values go to the audit log.
* Advising links follow the Advisor role grants (one grant per advisee), the same way the
  teaching-staff list follows Lecturer/TA grants, so the two can never disagree.
"""

from __future__ import annotations

from dataclasses import dataclass

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from audit import services as audit
from rbac import catalogue

from .models import AdvisingLink, AttendanceRecord

THRESHOLD = 75  # per cent: below this a student is flagged (module rule: <75% attendance fails)


def enrolled_students(offering):
    from courses.models import Enrolment

    return [
        e.student
        for e in Enrolment.objects.filter(offering=offering, status=Enrolment.Status.ENROLLED)
        .select_related("student")
        .order_by("student__name")
    ]


@transaction.atomic
def record_session(*, actor, offering, session_date, statuses: dict, request=None) -> int:
    """statuses: {student_id: status}. Returns the number of records written or corrected."""
    if session_date > timezone.localdate():
        raise ValidationError("Attendance cannot be recorded for a future date.")
    allowed = {s.pk: s for s in enrolled_students(offering)}
    changed = 0
    for student_id, status in statuses.items():
        if student_id not in allowed:
            raise ValidationError("Attendance can only be recorded for enrolled students.")
        if status not in AttendanceRecord.Status.values:
            raise ValidationError("Unknown attendance status.")
        current = AttendanceRecord.objects.filter(
            offering=offering, student_id=student_id, session_date=session_date
        ).first()
        if current is not None and current.status == status:
            continue
        if current is not None:
            AttendanceRecord.objects.filter(pk=current.pk).delete()  # soft delete: history kept
        AttendanceRecord.objects.create(
            offering=offering,
            student_id=student_id,
            session_date=session_date,
            status=status,
            recorded_by=actor,
        )
        audit.record(
            "attendance.correct" if current else "attendance.record",
            actor=actor,
            obj=offering,
            request=request,
            details={
                "student": allowed[student_id].university_id,
                "date": session_date.isoformat(),
                "from": current.status if current else None,
                "to": status,
            },
        )
        changed += 1
    return changed


@dataclass
class Summary:
    offering: object
    sessions: int
    attended: int
    excused: int
    absent: int

    @property
    def percent(self) -> int | None:
        counted = self.sessions - self.excused
        return round(100 * self.attended / counted) if counted else None

    @property
    def flagged(self) -> bool:
        return self.percent is not None and self.percent < THRESHOLD


def summary(student, offering) -> Summary:
    rows = list(
        AttendanceRecord.objects.filter(offering=offering, student=student).values_list("status", flat=True)
    )
    S = AttendanceRecord.Status
    return Summary(
        offering=offering,
        sessions=len(rows),
        attended=sum(r in (S.PRESENT, S.LATE) for r in rows),
        excused=sum(r == S.EXCUSED for r in rows),
        absent=sum(r == S.ABSENT for r in rows),
    )


def offering_sheet(offering):
    """Rows for the staff view: each student with their summary and the last 8 sessions."""
    dates = list(
        AttendanceRecord.objects.filter(offering=offering)
        .order_by("-session_date")
        .values_list("session_date", flat=True)
        .distinct()[:8]
    )[::-1]
    marks = {
        (r.student_id, r.session_date): r.status
        for r in AttendanceRecord.objects.filter(offering=offering, session_date__in=dates)
    }
    rows = [
        {"student": s, "summary": summary(s, offering), "marks": [marks.get((s.pk, d), "") for d in dates]}
        for s in enrolled_students(offering)
    ]
    return dates, rows


# --------------------------------------------------------------------------- advising
def sync_advising_links(user) -> None:
    """Make advising_links match `user`'s live Advisor grants (scope = one advisee each)."""
    from rbac.models import UserRole

    now = timezone.now()
    wanted = {
        g.scope_id
        for g in UserRole.objects.filter(
            user=user, revoked_at__isnull=True, role__code="advisor", scope_type=catalogue.STUDENT
        )
        if not g.expires_at or g.expires_at > now
    }
    AdvisingLink.objects.filter(advisor=user, is_active=True).exclude(student_id__in=wanted).update(
        is_active=False, updated_at=now
    )
    for student_id in wanted:
        link = (
            AdvisingLink.objects.filter(advisor=user, student_id=student_id).order_by("-created_at").first()
        )
        if link is None:
            AdvisingLink.objects.create(advisor=user, student_id=student_id)
        elif not link.is_active:
            link.is_active = True
            link.save(update_fields=["is_active", "updated_at"])


def save_notes(*, actor, link: AdvisingLink, notes: str, request=None) -> None:
    link.notes = notes
    link.save(update_fields=["notes", "updated_at"])
    # The notes are encrypted at rest and are not copied into the audit log.
    audit.record(
        "advising.notes_update",
        actor=actor,
        obj=link,
        request=request,
        details={"student": link.student.university_id, "length": len(notes)},
    )


def advisee_overview(student):
    """What an advisor may see: enrolments, RELEASED grades only (never drafts), attendance."""
    from assessments.models import Grade
    from courses.models import Enrolment

    enrolments = Enrolment.objects.filter(student=student).select_related(
        "offering__course", "offering__term"
    )
    grades = (
        Grade.objects.filter(student=student, status__in=["released", "locked"])
        .select_related("assignment__offering__course", "quiz__offering__course")
        .order_by("-released_at")
    )
    attendance = [summary(student, e.offering) for e in enrolments if e.status == Enrolment.Status.ENROLLED]
    return {"enrolments": enrolments, "grades": grades, "attendance": attendance}
