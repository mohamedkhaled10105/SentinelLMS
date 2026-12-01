"""Navigation flags. Menus only: every page still checks permissions on the server."""

from . import access, catalogue


def nav(request):
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated or not request.session.get("mfa_verified"):
        return {}
    from .models import UserRole

    has_staff_grant = UserRole.objects.filter(
        user=user,
        revoked_at__isnull=True,
        role__code__in=[r.code for r in catalogue.ROLES if r.staff],
    ).exists()
    role_names = sorted(
        set(
            UserRole.objects.filter(user=user, revoked_at__isnull=True).values_list("role__name", flat=True)
        )
    )
    return {
        "NAV": {
            "role_names": role_names,  # shown under the welcome heading; display only
            "roles": any(
                access.has_any(user, p)
                for p in (
                    "role.view",
                    "role.assign_staff",
                    "role.appoint_hod",
                    "role.assign_dept_staff",
                    "role.assign_student",
                )
            ),
            "helpdesk": access.has_perm(user, "account.unlock", access.INSTITUTION),
            "security": access.has_perm(user, "security_event.read", access.INSTITUTION),
            "admin": user.is_staff,
            "courses": access.has_any(user, "offering.read"),
            "my_grades": access.has_any(user, "grade.read_own"),
            "attendance_own": access.has_any(user, "attendance.read_own"),
            "my_exams": access.has_any(user, "enrolment.read_own"),
            "dashboard": access.has_perm(user, "report.aggregate", access.INSTITUTION),
            "faculty_reports": access.has_any(user, "report.faculty"),
            "qa": access.has_perm(user, "qa.read_specs", access.INSTITUTION),
            "transcripts": access.has_perm(user, "transcript.issue", access.INSTITUTION),
            "exams": any(
                access.has_perm(user, p, access.INSTITUTION) for p in ("exam.timetable", "exam.resit")
            ),
            "messages": access.has_any(user, "message.send"),
            "advising": access.has_any(user, "advising.read"),
            "dsr_queue": access.has_perm(user, "privacy.handle_requests", access.INSTITUTION),
            "breaches": access.has_perm(user, "privacy.manage_breaches", access.INSTITUTION),
            "grade_sheets": access.has_perm(user, "grade_sheet.lock", access.INSTITUTION),
            "grade_changes": any(
                access.has_any(user, p)
                for p in ("grade_change.request", "grade_change.endorse", "grade_change.approve")
            ),
            "course_admin": any(
                access.has_any(user, p) for p in ("course.propose", "course.approve", "offering.create")
            ),
            "awareness_pending": has_staff_grant and not access.awareness_acknowledged(user),
            **_access_review_flags(user),
        }
    }


def _access_review_flags(user) -> dict:
    """Heads of Department: link to the quarterly access review, flagged when one is due."""
    if not access.has_any(user, "role.assign_dept_staff"):
        return {"access_review": False, "access_review_due": False}
    from organisation.models import Department

    from . import review

    mine = [d for d in Department.objects.all() if access.has_perm(user, "role.assign_dept_staff", d)]
    return {"access_review": bool(mine), "access_review_due": any(review.due(d) for d in mine)}
