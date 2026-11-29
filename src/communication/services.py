"""Announcements, course forums and private messages (proposal 2.4 and 5.2). Callers check the
permission on the offering first; these functions enforce the remaining rules and audit every
change. Message *bodies* are never written to the audit log (risk R26)."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import Q

from audit import services as audit
from content.sanitise import clean_html
from core import ratelimit

from .models import Announcement, ForumPost, ForumThread, Message

POSTS_PER_HOUR = 20
MESSAGES_PER_HOUR = 30
EMAIL_PURPOSE = "email_alerts"  # optional consent purpose (Phase 8 privacy settings)


# --------------------------------------------------------------------------- announcements
def post_announcement(*, actor, offering, title: str, body: str, request=None) -> Announcement:
    item = Announcement.objects.create(offering=offering, author=actor, title=title, body=clean_html(body))
    audit.record("announcement.create", actor=actor, obj=item, request=request, details={"title": title})
    transaction.on_commit(lambda: _email_announcement(item.pk))
    return item


def email_recipients(offering):
    """Enrolled students who chose to receive e-mail alerts (consent, withdrawable at any time)."""
    from courses.models import Enrolment
    from privacy.models import Consent

    consenting = Consent.objects.filter(purpose=EMAIL_PURPOSE, withdrawn_at__isnull=True).values("user_id")
    return (
        get_user_model()
        .objects.filter(
            is_active=True,
            pk__in=Enrolment.objects.filter(offering=offering, status=Enrolment.Status.ENROLLED).values(
                "student_id"
            ),
        )
        .filter(pk__in=consenting)
    )


def _email_announcement(pk) -> None:
    from accounts.tasks import send_plain_email

    item = Announcement.objects.select_related("offering__course").get(pk=pk)
    subject = f"[{item.offering.course.code}] New announcement: {item.title}"
    body = (
        f"A new announcement was posted in {item.offering.course.code}.\n"
        "Sign in to SentinelLMS to read it. (The text is not included in e-mail.)\n\n"
        "You receive this because you turned on e-mail alerts in your privacy settings."
    )
    for user in email_recipients(item.offering):
        send_plain_email.delay(user.email, subject, body)


def hide_announcement(*, actor, item: Announcement, request=None) -> None:
    item.is_hidden = True
    item.save(update_fields=["is_hidden", "updated_at"])
    audit.record("announcement.hide", actor=actor, obj=item, request=request)


# --------------------------------------------------------------------------- forums
def _post_limit(user) -> None:
    ratelimit.hit("forum", user, POSTS_PER_HOUR, "Too many forum posts in the last hour. Please wait.")


def start_thread(*, actor, offering, title: str, body: str, request=None) -> ForumThread:
    _post_limit(actor)
    thread = ForumThread.objects.create(offering=offering, author=actor, title=title, body=clean_html(body))
    audit.record("forum.thread_create", actor=actor, obj=thread, request=request, details={"title": title})
    return thread


def reply(*, actor, thread: ForumThread, body: str, request=None) -> ForumPost:
    if thread.is_locked or thread.is_hidden:
        raise ValidationError("This thread is closed to new replies.")
    _post_limit(actor)
    post = ForumPost.objects.create(thread=thread, author=actor, body=clean_html(body))
    audit.record(
        "forum.post_create", actor=actor, obj=post, request=request, details={"thread": str(thread.pk)}
    )
    return post


def hide_post(*, actor, post: ForumPost, reason: str, request=None) -> None:
    """Moderation hides, never deletes: the post stays as evidence (e.g. for a harassment case)."""
    post.is_hidden, post.hidden_by = True, actor
    post.save(update_fields=["is_hidden", "hidden_by", "updated_at"])
    audit.record("forum.post_hide", actor=actor, obj=post, request=request, details={"reason": reason})


def moderate_thread(*, actor, thread: ForumThread, action: str, request=None) -> None:
    if action == "lock":
        thread.is_locked = True
    elif action == "hide":
        thread.is_hidden = True
    else:
        raise ValidationError("Unknown moderation action.")
    thread.save(update_fields=["is_locked", "is_hidden", "updated_at"])
    audit.record(f"forum.thread_{action}", actor=actor, obj=thread, request=request)


# --------------------------------------------------------------------------- private messages
def contacts(user):
    """People `user` may message: anyone they share an active offering with (as student or
    teaching staff) plus their advisor/advisees. There is no searchable directory, so the
    recipient list cannot be used to enumerate accounts."""
    from attendance.models import AdvisingLink
    from courses.models import CourseStaff, Enrolment

    enrolled = Enrolment.Status.ENROLLED
    offerings = set(
        Enrolment.objects.filter(student=user, status=enrolled).values_list("offering_id", flat=True)
    ) | set(CourseStaff.objects.filter(user=user).values_list("offering_id", flat=True))
    students = Enrolment.objects.filter(offering_id__in=offerings, status=enrolled).values("student_id")
    staff = CourseStaff.objects.filter(offering_id__in=offerings).values("user_id")
    advising = AdvisingLink.objects.filter(is_active=True)
    return (
        get_user_model()
        .objects.filter(is_active=True)
        .filter(
            Q(pk__in=students)
            | Q(pk__in=staff)
            | Q(pk__in=advising.filter(student=user).values("advisor_id"))
            | Q(pk__in=advising.filter(advisor=user).values("student_id"))
        )
        .exclude(pk=user.pk)
        .order_by("name")
    )


def send_message(*, sender, recipient, subject: str, body: str, request=None) -> Message:
    if not contacts(sender).filter(pk=recipient.pk).exists():
        raise PermissionDenied("message.send")
    ratelimit.hit("message", sender, MESSAGES_PER_HOUR, "Too many messages in the last hour. Please wait.")
    msg = Message.objects.create(sender=sender, recipient=recipient, subject=subject, body=body)
    audit.record(
        "message.send",
        actor=sender,
        obj=msg,
        request=request,
        details={"to": recipient.university_id},  # who and when, never the content
    )
    return msg


def open_message(*, user, msg: Message) -> None:
    if user.pk not in (msg.sender_id, msg.recipient_id):
        raise PermissionDenied("message.read")
    if user.pk == msg.recipient_id and msg.read_at is None:
        from django.utils import timezone

        msg.read_at = timezone.now()
        msg.save(update_fields=["read_at", "updated_at"])


def hide_message(*, user, msg: Message) -> None:
    if user.pk == msg.sender_id:
        msg.hidden_by_sender = True
    if user.pk == msg.recipient_id:
        msg.hidden_by_recipient = True
    if user.pk not in (msg.sender_id, msg.recipient_id):
        raise PermissionDenied("message.hide")
    msg.save(update_fields=["hidden_by_sender", "hidden_by_recipient", "updated_at"])
