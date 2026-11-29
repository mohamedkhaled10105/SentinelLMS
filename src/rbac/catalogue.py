"""The 15 roles and their permissions: proposal Section 2.2 (role catalogue) and 2.4
(permission matrix). This file is the single source of truth; migration 0002 and the
`sync_rbac` command copy it into the roles / permissions / role_permissions tables.

Permission names are "resource.action". Everything not listed is denied (default deny).
Scopes (Section 2): a grant always names where it applies, e.g. a Head of Department of
Computer Science gets nothing in Business.
"""

from __future__ import annotations

from dataclasses import dataclass, field

PERMISSIONS: dict[str, str] = {
    # platform and organisation
    "platform.settings": "Change platform settings",
    "org.manage": "Manage faculties, departments, programmes and terms",
    # roles (who may assign what is in rbac.services.can_assign)
    "role.view": "View role assignments",
    "role.assign_staff": "Assign and revoke staff roles",
    "role.appoint_hod": "Appoint Heads of Department in a faculty",
    "role.assign_dept_staff": "Assign Lecturers and TAs to offerings in a department",
    "role.assign_student": "Give accounts the Student role",
    # accounts and security
    "account.create": "Create user accounts",
    "account.read_staff": "Read staff accounts in scope",
    "account.unlock": "Unlock a locked account",
    "account.send_reset": "Send a password-reset link",
    "account.reset_mfa": "Reset a user's MFA after an identity check",
    "account.lock": "Lock an account",
    "account.force_logout": "End all sessions of a user",
    "audit.read": "Read the audit log",
    "security_event.read": "Read security events",
    # privacy
    "privacy.manage_notices": "Manage privacy notices",
    "privacy.read_consents": "Read consent records",
    "privacy.handle_requests": "Handle data-subject requests",
    "privacy.request_own": "Make data-subject requests about oneself",
    "privacy.manage_breaches": "Record personal-data breaches and their notifications",
    # reporting and quality
    "report.aggregate": "Read institution-wide aggregated dashboards",
    "report.faculty": "Read faculty reports",
    "qa.read_specs": "Read course specifications and briefs",
    "qa.read_anonymised_results": "Read anonymised results",
    # courses
    "course.propose": "Propose new courses (as drafts) in a department",
    "course.approve": "Approve new courses",
    "offering.create": "Create course offerings",
    "offering.read": "Read course offerings",
    "enrolment.read": "Read enrolments",
    "enrolment.read_own": "Read own enrolments",
    "enrolment.manage": "Create, change and remove enrolments",
    # content and assessment
    "material.read": "Read course materials",
    "material.create": "Upload or create course materials",
    "material.update": "Edit course materials",
    "material.delete": "Delete course materials",
    "assessment.read": "Read assignments and quizzes",
    "assessment.manage": "Create, edit and delete assignments and quizzes",
    "submission.create_own": "Submit own work",
    "submission.read_own": "Read own submissions",
    "submission.read": "Read submissions",
    "quiz.attempt": "Attempt quizzes",
    # grades (separation of duties: draft -> release -> lock -> approved change)
    "grade.draft": "Create and edit draft grades",
    "grade.read": "Read grades (including drafts)",
    "grade.read_own": "Read own released grades",
    "grade.release": "Release grades to students",
    "grade_sheet.approve": "Approve final grade sheets",
    "grade_sheet.lock": "Lock grade sheets",
    "grade_change.request": "Request a change to a locked grade",
    "grade_change.endorse": "Endorse a grade-change request",
    "grade_change.approve": "Approve a change to a locked grade",
    "transcript.issue": "Issue transcripts",
    "exam.timetable": "Manage exam timetables",
    "exam.resit": "Manage resit periods",
    # teaching
    "attendance.record": "Record attendance",
    "attendance.read": "Read attendance",
    "attendance.read_own": "Read own attendance",
    "advising.read": "Read advisees' enrolments, grades and attendance",
    "advising.write_notes": "Write advising notes",
    # communication
    "announcement.create": "Post announcements",
    "announcement.read": "Read announcements",
    "forum.post": "Post in course forums",
    "forum.moderate": "Hide forum posts",
    "message.send": "Send private messages",
    "profile.manage_own": "View and edit own profile",
}

SELF_SERVICE = ["profile.manage_own", "announcement.read", "message.send", "privacy.request_own"]

GLOBAL, FACULTY, DEPARTMENT, PROGRAMME, OFFERING, STUDENT = (
    "global",
    "faculty",
    "department",
    "programme",
    "offering",
    "student",
)


@dataclass(frozen=True)
class RoleDef:
    code: str
    name: str
    scopes: tuple[str, ...]  # scope types this role may be granted for
    permissions: tuple[str, ...]
    privileged: bool = False  # extra alerts on grant; must require MFA
    staff: bool = True  # staff roles need MFA + the awareness page first
    idle_minutes: int = 30  # proposal 5.1: 30 for staff, 60 for students
    description: str = ""
    cannot: tuple[str, ...] = field(default=())  # documentation only (Section 2.2 "Cannot do")


ROLES: tuple[RoleDef, ...] = (
    RoleDef(
        "sysadmin",
        "System Administrator",
        (GLOBAL,),
        (
            "platform.settings",
            "org.manage",
            "role.view",
            "role.assign_staff",
            "account.create",
            "account.read_staff",
            *SELF_SERVICE,
        ),
        privileged=True,
        description="Platform settings, organisation structure, assigns staff roles.",
        cannot=("View or edit grades, submissions or messages", "Delete logs"),
    ),
    RoleDef(
        "security_officer",
        "Information Security Officer",
        (GLOBAL,),
        (
            "audit.read",
            "security_event.read",
            "account.lock",
            "account.force_logout",
            "privacy.manage_breaches",
            "role.view",
            "account.read_staff",
            *SELF_SERVICE,
        ),
        privileged=True,
        description="Reads audit logs and security events, locks accounts, forces logout.",
        cannot=("Change academic data", "Assign roles", "Edit logs"),
    ),
    RoleDef(
        "helpdesk",
        "IT Helpdesk Officer",
        (GLOBAL,),
        ("account.unlock", "account.send_reset", "account.reset_mfa", *SELF_SERVICE),
        privileged=True,
        description="Unlocks accounts, sends reset links, resets MFA after an identity check.",
        cannot=("See passwords, content or grades",),
    ),
    RoleDef(
        "dpo",
        "Data Protection Officer",
        (GLOBAL,),
        (
            "privacy.manage_notices",
            "privacy.read_consents",
            "privacy.handle_requests",
            "privacy.manage_breaches",
            *SELF_SERVICE,
        ),
        privileged=True,
        description="Privacy notices, consent records, data-subject requests.",
        cannot=("Edit grades or content",),
    ),
    RoleDef(
        "executive",
        "University Executive",
        (GLOBAL,),
        ("report.aggregate", *SELF_SERVICE),
        description="Read-only aggregated dashboards.",
        cannot=("View individual records", "Edit anything"),
    ),
    RoleDef(
        "dean",
        "Dean",
        (FACULTY,),
        ("report.faculty", "course.approve", "role.appoint_hod", "offering.read", *SELF_SERVICE),
        description="Faculty reports, approves new courses, appoints Heads of Department.",
        cannot=("Edit grades", "Act outside their faculty"),
    ),
    RoleDef(
        "head_of_department",
        "Head of Department",
        (DEPARTMENT, PROGRAMME),
        (
            "course.propose",
            "offering.create",
            "offering.read",
            "role.assign_dept_staff",
            "grade_sheet.approve",
            "grade_change.endorse",
            "material.read",
            "assessment.read",
            "submission.read",
            "grade.read",
            "enrolment.read",
            "account.read_staff",
            "role.view",
            *SELF_SERVICE,
        ),
        description="Creates offerings, assigns Lecturers and TAs, approves final grade sheets.",
        cannot=("Change locked grades",),
    ),
    RoleDef(
        "qa_officer",
        "Quality Assurance Officer",
        (GLOBAL,),
        ("qa.read_specs", "qa.read_anonymised_results", *SELF_SERVICE),
        description="Reads course specifications, briefs and anonymised results.",
        cannot=("See student identities", "Edit content"),
    ),
    RoleDef(
        "exams_officer",
        "Examinations Officer",
        (GLOBAL,),
        ("exam.timetable", "grade_sheet.lock", "exam.resit", *SELF_SERVICE),
        description="Exam timetables, locks grade sheets, resit periods.",
        cannot=("Create or change marks",),
    ),
    RoleDef(
        "lecturer",
        "Lecturer",
        (OFFERING,),
        (
            "material.read",
            "material.create",
            "material.update",
            "material.delete",
            "assessment.read",
            "assessment.manage",
            "submission.read",
            "grade.draft",
            "grade.read",
            "grade.release",
            "grade_change.request",
            "enrolment.read",
            "attendance.record",
            "attendance.read",
            "announcement.create",
            "forum.post",
            "forum.moderate",
            "offering.read",
            *SELF_SERVICE,
        ),
        description="Materials, attendance, assessments, grading and releasing grades, announcements.",
        cannot=("Change grades after lock", "Access other offerings"),
    ),
    RoleDef(
        "ta",
        "Teaching Assistant",
        (OFFERING,),
        (
            "material.read",
            "material.create",
            "material.update",
            "assessment.read",
            "submission.read",
            "grade.draft",
            "grade.read",
            "attendance.record",
            "attendance.read",
            "forum.post",
            "enrolment.read",
            "offering.read",
            *SELF_SERVICE,
        ),
        description="Uploads materials, drafts grades, takes attendance, answers forums.",
        cannot=("Release grades", "Edit assessments"),
    ),
    RoleDef(
        "registrar",
        "Registrar",
        (GLOBAL,),
        (
            "account.create",
            "role.assign_student",
            "enrolment.read",
            "enrolment.manage",
            "grade_change.approve",
            "grade.read",
            "transcript.issue",
            "offering.read",
            "account.read_staff",
            *SELF_SERVICE,
        ),
        privileged=True,
        description="Student accounts, enrolments, approves post-lock grade changes, transcripts.",
        cannot=("Edit course content", "Assign staff roles"),
    ),
    RoleDef(
        "advisor",
        "Academic Advisor",
        (STUDENT,),
        (
            "advising.read",
            "advising.write_notes",
            "enrolment.read",
            "grade.read",
            "attendance.read",
            *SELF_SERVICE,
        ),
        description="Advisees' enrolments, grades and attendance; advising notes.",
        cannot=("View other students", "Edit grades"),
    ),
    RoleDef(
        "staff",
        "Staff (general)",
        (STUDENT,),  # scope = the staff member themself
        (*SELF_SERVICE,),
        description="Own profile, announcements, messaging, institution resources.",
        cannot=("Access any student or academic record",),
    ),
    RoleDef(
        "student",
        "Student",
        (STUDENT,),  # scope = themself + the offerings they are enrolled in
        (
            "material.read",
            "assessment.read",
            "submission.create_own",
            "submission.read_own",
            "quiz.attempt",
            "grade.read_own",
            "enrolment.read_own",
            "forum.post",
            "attendance.read_own",
            "offering.read",
            *SELF_SERVICE,
        ),
        staff=False,
        idle_minutes=60,
        description="Materials, submissions, quizzes, own released grades, forums, messages, privacy.",
        cannot=("See others' work or grades", "See draft grades"),
    ),
)

ROLE_BY_CODE = {r.code: r for r in ROLES}
SELF_SCOPED = {"student", "staff"}  # granted with scope_id = the user's own id
