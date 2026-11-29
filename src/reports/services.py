"""Reports, dashboards, anonymised results and transcripts (proposal 2.2: Executive, Dean, QA
Officer, Registrar).

Every query here goes through the `reports` database connection, which signs in as
`lms_readonly`. PostgreSQL refuses that role the password hashes, the encrypted columns and the
credential tables, so the queries below touch only ids, names, marks and counts.

Aggregates use small-cell suppression: any group of fewer than MIN_CELL people is shown as "<5",
and percentages for such groups are hidden, so no individual can be picked out of a dashboard.
"""

from __future__ import annotations

import hashlib
import hmac
from collections import defaultdict
from dataclasses import dataclass, field
from decimal import Decimal

from django.conf import settings
from django.core import signing
from django.utils import timezone


def _db() -> str:
    return settings.SENTINEL_REPORTS_DB


MIN_CELL = 5
PASS_MARK = Decimal("40")
BANDS = [("70+", 70), ("60-69", 60), ("50-59", 50), ("40-49", 40), ("0-39", 0)]
TRANSCRIPT_SALT = "sentinel.transcript"
FINAL = ("released", "locked")


def suppress(n: int):
    return n if n >= MIN_CELL else f"<{MIN_CELL}"


def pct(part: int, whole: int):
    if whole < MIN_CELL or whole == 0:
        return None  # hidden: too few people
    return round(100 * part / whole)


def band(mark) -> str:
    return next(name for name, low in BANDS if mark >= low)


# --------------------------------------------------------------------------- marks
def _items(offering_ids):
    """{offering_id: [(kind, item_id, title, max, weight, locked)]}"""
    from assessments.models import Assignment, Quiz

    out = defaultdict(list)
    for model, kind in ((Assignment, "assignment"), (Quiz, "quiz")):
        for row in (
            model.objects.using(_db())
            .filter(offering_id__in=offering_ids)
            .values("id", "offering_id", "title", "max_score", "weight", "sheet_locked_at")
        ):
            out[row["offering_id"]].append(
                (
                    kind,
                    row["id"],
                    row["title"],
                    row["max_score"],
                    row["weight"],
                    row["sheet_locked_at"] is not None,
                )
            )
    return out


def course_marks(offering_ids, *, statuses=FINAL) -> dict:
    """{(offering_id, student_id): weighted mark so far} from released/locked grades only.
    A missing grade counts as not yet assessed (it is not a zero)."""
    from assessments.models import Grade

    items = _items(offering_ids)
    info = {(kind, iid): (oid, mx, w) for oid, lst in items.items() for kind, iid, _, mx, w, _ in lst}
    marks: dict = defaultdict(Decimal)
    for kind, fk in (("assignment", "assignment_id"), ("quiz", "quiz_id")):
        flt = {f"{kind}__offering_id__in": offering_ids, "status__in": statuses}
        for g in Grade.objects.using(_db()).filter(**flt).values("student_id", fk, "score"):
            item = info.get((kind, g[fk]))
            if item is None:
                continue  # the assessment was deleted (soft delete): it does not count
            oid, mx, w = item
            if mx:
                marks[(oid, g["student_id"])] += Decimal(g["score"]) / Decimal(mx) * Decimal(w)
    return {k: v.quantize(Decimal("0.1")) for k, v in marks.items()}


def _enrolled(offering_ids) -> dict:
    from courses.models import Enrolment

    out = defaultdict(set)
    for e in (
        Enrolment.objects.using(_db())
        .filter(offering_id__in=offering_ids, status="enrolled")
        .values("offering_id", "student_id")
    ):
        out[e["offering_id"]].add(e["student_id"])
    return out


def _attendance(offering_ids) -> dict:
    """{offering_id: (attended, counted)} with excused sessions not counted."""
    from attendance.models import AttendanceRecord

    out = defaultdict(lambda: [0, 0])
    for r in (
        AttendanceRecord.objects.using(_db())
        .filter(offering_id__in=offering_ids)
        .values("offering_id", "status")
    ):
        if r["status"] == "excused":
            continue
        out[r["offering_id"]][1] += 1
        if r["status"] in ("present", "late"):
            out[r["offering_id"]][0] += 1
    return out


@dataclass
class Row:
    label: str
    students: int = 0
    with_marks: int = 0
    passed: int = 0
    attended: int = 0
    sessions: int = 0
    bands: dict = field(default_factory=lambda: {name: 0 for name, _ in BANDS})

    def add_marks(self, marks):
        for m in marks:
            self.with_marks += 1
            self.passed += m >= PASS_MARK
            self.bands[band(m)] += 1

    def view(self) -> dict:
        return {
            "label": self.label,
            "students": suppress(self.students),
            "pass_rate": pct(self.passed, self.with_marks),
            "attendance": pct(self.attended, self.sessions) if self.students >= MIN_CELL else None,
            "bands": {k: suppress(v) if v else 0 for k, v in self.bands.items()},
        }


def _offerings_qs():
    from courses.models import CourseOffering

    return CourseOffering.objects.using(_db())


def _rows(group_of, offerings) -> list[dict]:
    """One Row per group (faculty, department or offering) built from the given offerings."""
    ids = [o["id"] for o in offerings]
    enrolled, att, marks = _enrolled(ids), _attendance(ids), course_marks(ids)
    rows: dict[str, Row] = {}
    seen = defaultdict(set)
    for o in offerings:
        label = group_of(o)
        row = rows.setdefault(label, Row(label))
        new = enrolled[o["id"]] - seen[label]
        seen[label] |= new
        row.students += len(new)
        row.attended += att[o["id"]][0]
        row.sessions += att[o["id"]][1]
        row.add_marks(marks[(o["id"], s)] for s in enrolled[o["id"]] if (o["id"], s) in marks)
    return [r.view() for r in sorted(rows.values(), key=lambda r: r.label)]


def institution_dashboard() -> list[dict]:
    offerings = list(_offerings_qs().values("id", "course__department__faculty__name"))
    return _rows(lambda o: o["course__department__faculty__name"], offerings)


def faculty_report(faculty) -> dict:
    from courses.models import Course

    offerings = list(
        _offerings_qs()
        .filter(course__department__faculty_id=faculty.pk)
        .values("id", "course__code", "course__title", "term__code", "section", "course__department__name")
    )
    by_offering = _rows(
        lambda o: f"{o['course__code']} {o['term__code']}-{o['section']}: {o['course__title']}", offerings
    )
    by_department = _rows(lambda o: o["course__department__name"], offerings)
    pending = list(
        Course.objects.using(_db())
        .filter(department__faculty_id=faculty.pk, status="draft")
        .values("code", "title", "department__name")
    )
    return {"by_department": by_department, "by_offering": by_offering, "pending": pending}


# --------------------------------------------------------------------------- QA
def course_specs() -> list[dict]:
    from courses.models import Course

    specs = []
    for c in (
        Course.objects.using(_db())
        .filter(status="active")
        .order_by("code")
        .values("id", "code", "title", "credits", "description", "department__name")
    ):
        offerings = list(_offerings_qs().filter(course_id=c["id"]).values("id", "term__code", "section"))
        items = _items([o["id"] for o in offerings])
        c["offerings"] = [
            {
                "id": o["id"],
                "label": f"{o['term__code']}-{o['section']}",
                "items": [
                    {"kind": k, "title": t, "max": mx, "weight": w} for k, _, t, mx, w, _ in items[o["id"]]
                ],
            }
            for o in offerings
        ]
        specs.append(c)
    return specs


def pseudonym(offering_id, student_id) -> str:
    """Keyed hash, different for every offering: consistent inside one report, but it cannot be
    reversed, guessed from a university ID, or used to link a student across courses."""
    key = hashlib.sha256(f"{settings.SECRET_KEY}|qa-pseudonym".encode()).digest()
    digest = hmac.new(key, f"{offering_id}|{student_id}".encode(), hashlib.sha256).hexdigest()
    return f"P-{digest[:10]}"


def anonymised_results(offering) -> dict:
    """Marks per pseudonymous student for one offering. Refused for cohorts below MIN_CELL,
    where even anonymised marks could identify someone."""
    from assessments.models import Grade

    students = _enrolled([offering.pk])[offering.pk]
    if len(students) < MIN_CELL:
        return {"suppressed": True, "cohort": suppress(len(students))}
    items = _items([offering.pk])[offering.pk]
    scores = defaultdict(dict)
    for kind, fk in (("assignment", "assignment_id"), ("quiz", "quiz_id")):
        for g in (
            Grade.objects.using(_db())
            .filter(**{f"{kind}__offering_id": offering.pk, "status__in": FINAL})
            .values("student_id", fk, "score")
        ):
            scores[g["student_id"]][(kind, g[fk])] = g["score"]
    marks = course_marks([offering.pk])
    rows = sorted(
        (
            {
                "pseudonym": pseudonym(offering.pk, s),
                "scores": [scores[s].get((k, iid)) for k, iid, *_ in items],
                "mark": marks.get((offering.pk, s)),
            }
            for s in students
        ),
        key=lambda r: r["pseudonym"],
    )
    return {"suppressed": False, "items": [t for _, _, t, *_ in items], "rows": rows}


# --------------------------------------------------------------------------- transcripts
def transcript(student_id) -> dict:
    """Final (locked) marks only. A course is 'complete' when every assessment is locked."""
    from accounts.models import User
    from courses.models import Enrolment

    person = User.objects.using(_db()).values("id", "university_id", "name").get(pk=student_id)
    enrolments = list(
        Enrolment.objects.using(_db())
        .filter(student_id=student_id)
        .exclude(status="withdrawn")
        .values(
            "offering_id",
            "offering__course__code",
            "offering__course__title",
            "offering__course__credits",
            "offering__term__code",
            "offering__term__name",
        )
        .order_by("offering__term__start_date", "offering__course__code")
    )
    ids = [e["offering_id"] for e in enrolments]
    items = _items(ids)
    marks = course_marks(ids, statuses=("locked",))
    courses = []
    for e in enrolments:
        lst = items[e["offering_id"]]
        complete = bool(lst) and all(locked for *_, locked in lst)
        mark = marks.get((e["offering_id"], student_id))
        courses.append(
            {
                "code": e["offering__course__code"],
                "title": e["offering__course__title"],
                "credits": e["offering__course__credits"],
                "term": e["offering__term__name"],
                "mark": str(mark) if mark is not None and complete else None,
                "result": ("Pass" if mark >= PASS_MARK else "Fail")
                if mark is not None and complete
                else "In progress",
            }
        )
    earned = sum(c["credits"] for c in courses if c["result"] == "Pass")
    return {"student": person, "courses": courses, "credits_earned": earned}


def sign_transcript(data: dict, issued_by) -> str:
    payload = {
        "u": data["student"]["university_id"],
        "n": data["student"]["name"],
        "c": [[c["code"], c["term"], c["credits"], c["mark"], c["result"]] for c in data["courses"]],
        "e": data["credits_earned"],
        "t": timezone.now().strftime("%Y-%m-%d %H:%M"),
        "b": issued_by.university_id,
    }
    return signing.dumps(payload, salt=TRANSCRIPT_SALT, compress=True)


def verify_transcript(token: str) -> dict | None:
    try:
        return signing.loads(token.strip(), salt=TRANSCRIPT_SALT)
    except signing.BadSignature:
        return None


# --------------------------------------------------------------------------- CSV
DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    """CSV/formula injection: a cell starting with = + - @ tab or CR could run a formula when the
    file is opened in Excel. Prefix it with an apostrophe so it is shown as text."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(DANGEROUS) else text
