"""Exam timetable and resit periods (Examinations Officer). Resits are only for students whose
final (locked) course mark is below the pass mark; the timetable refuses room and student clashes."""

from __future__ import annotations

from django.core.exceptions import ValidationError

from audit import services as audit
from reports import services as reports

from .models import ExamSession


def _complete_failed(offering) -> set:
    items = reports._items([offering.pk])[offering.pk]
    if not items or not all(locked for *_, locked in items):
        return set()  # results not final yet: nobody is eligible for a resit
    marks = reports.course_marks([offering.pk], statuses=("locked",))
    enrolled = reports._enrolled([offering.pk])[offering.pk]
    return {s for s in enrolled if marks.get((offering.pk, s), 0) < reports.PASS_MARK}


def participants(session: ExamSession) -> set:
    if session.kind == ExamSession.Kind.RESIT:
        return _complete_failed(session.offering)
    return set(reports._enrolled([session.offering_id])[session.offering_id])


def schedule(*, actor, offering, kind: str, starts_at, ends_at, room: str, request=None) -> ExamSession:
    if ends_at <= starts_at:
        raise ValidationError("The session must end after it starts.")
    session = ExamSession(
        offering=offering,
        kind=kind,
        starts_at=starts_at,
        ends_at=ends_at,
        room=room.strip(),
        created_by=actor,
    )
    overlapping = ExamSession.objects.filter(starts_at__lt=ends_at, ends_at__gt=starts_at).select_related(
        "offering"
    )
    if overlapping.filter(room__iexact=session.room).exists():
        raise ValidationError(f"Room {session.room} is already booked at that time.")
    mine = participants(session)
    if kind == ExamSession.Kind.RESIT and not mine:
        raise ValidationError(
            "No student is eligible for a resit (results are not final, or everyone passed)."
        )
    clashes = sum(len(mine & participants(other)) for other in overlapping)
    if clashes:
        raise ValidationError(f"{clashes} student(s) already have an exam at that time.")
    session.save()
    audit.record(
        f"exam.{kind}_schedule",
        actor=actor,
        obj=session,
        request=request,
        details={"offering": str(offering.pk), "starts": starts_at.isoformat(), "room": session.room},
    )
    return session


def my_exams(student) -> list[ExamSession]:
    sessions = (
        ExamSession.objects.select_related("offering__course", "offering__term")
        .filter(
            offering__enrolments__student=student,
            offering__enrolments__status="enrolled",
            offering__enrolments__deleted_at__isnull=True,
        )
        .distinct()
    )
    return [s for s in sessions if s.kind == ExamSession.Kind.EXAM or student.pk in participants(s)]
