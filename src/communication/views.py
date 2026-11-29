"""Announcement, forum and message pages. Every view checks a scoped permission (rbac.access)
or, for private messages, that the user is the sender or the recipient."""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from courses.models import CourseOffering
from rbac import access

from . import services
from .forms import AnnouncementForm, HideForm, MessageForm, ReplyForm, ThreadForm
from .models import Announcement, ForumPost, ForumThread, Message


def _offering(pk) -> CourseOffering:
    return get_object_or_404(CourseOffering.objects.select_related("course__department", "term"), pk=pk)


def _thread(pk) -> ForumThread:
    return get_object_or_404(ForumThread.objects.select_related("offering__course__department"), pk=pk)


def _error(request, exc: ValidationError) -> None:
    messages.error(request, " ".join(exc.messages))


# --------------------------------------------------------------------------- announcements
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def announcements(request, offering_pk):
    offering = _offering(offering_pk)
    # announcement.read is self-service for every role, so on a GLOBAL role (System Administrator,
    # Security Officer...) it would reach every course. Reading also needs access to the course.
    access.require(request, "offering.read", offering)
    access.require(request, "announcement.read", offering)
    can_post = access.has_perm(request.user, "announcement.create", offering)
    form = AnnouncementForm(request.POST or None)
    if request.method == "POST":
        access.require(request, "announcement.create", offering)
        if form.is_valid():
            services.post_announcement(
                actor=request.user, offering=offering, request=request, **form.cleaned_data
            )
            messages.success(request, "Announcement posted.")
            return redirect("communication:announcements", offering_pk=offering.pk)
    items = offering.announcements.select_related("author")
    if not can_post:
        items = items.filter(is_hidden=False)
    return render(
        request,
        "communication/announcements.html",
        {"offering": offering, "items": items, "form": form if can_post else None, "can_post": can_post},
    )


@login_required
@require_POST
def announcement_hide(request, pk):
    item = get_object_or_404(Announcement.objects.select_related("offering__course__department"), pk=pk)
    access.require(request, "announcement.create", item.offering)
    services.hide_announcement(actor=request.user, item=item, request=request)
    messages.success(request, "Announcement hidden from students.")
    return redirect("communication:announcements", offering_pk=item.offering_id)


# --------------------------------------------------------------------------- forums
@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def forum(request, offering_pk):
    offering = _offering(offering_pk)
    access.require(request, "forum.post", offering)
    moderator = access.has_perm(request.user, "forum.moderate", offering)
    form = ThreadForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            thread = services.start_thread(
                actor=request.user, offering=offering, request=request, **form.cleaned_data
            )
        except ValidationError as exc:
            _error(request, exc)
        else:
            return redirect("communication:thread", pk=thread.pk)
    threads = offering.threads.select_related("author")
    if not moderator:
        threads = threads.filter(is_hidden=False)
    return render(
        request,
        "communication/forum.html",
        {"offering": offering, "threads": threads, "form": form, "moderator": moderator},
    )


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def thread(request, pk):
    t = _thread(pk)
    access.require(request, "forum.post", t)
    moderator = access.has_perm(request.user, "forum.moderate", t)
    if t.is_hidden and not moderator:
        raise PermissionDenied("forum.read_hidden")
    form = ReplyForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            services.reply(actor=request.user, thread=t, body=form.cleaned_data["body"], request=request)
        except ValidationError as exc:
            _error(request, exc)
        else:
            return redirect("communication:thread", pk=t.pk)
    return render(
        request,
        "communication/thread.html",
        {
            "thread": t,
            "offering": t.offering,
            "posts": t.posts.select_related("author", "hidden_by"),
            "form": form,
            "moderator": moderator,
            "hide_form": HideForm(),
        },
    )


@login_required
@require_POST
def post_hide(request, pk):
    post = get_object_or_404(ForumPost.objects.select_related("thread__offering__course__department"), pk=pk)
    access.require(request, "forum.moderate", post)
    form = HideForm(request.POST)
    if form.is_valid():
        services.hide_post(actor=request.user, post=post, reason=form.cleaned_data["reason"], request=request)
        messages.success(request, "Post hidden. It is kept for the record.")
    else:
        messages.error(request, "Give a reason for hiding the post.")
    return redirect("communication:thread", pk=post.thread_id)


@login_required
@require_POST
def thread_moderate(request, pk, action):
    t = _thread(pk)
    access.require(request, "forum.moderate", t)
    services.moderate_thread(actor=request.user, thread=t, action=action, request=request)
    messages.success(request, "Thread updated.")
    return redirect("communication:forum", offering_pk=t.offering_id)


# --------------------------------------------------------------------------- messages
@never_cache
@login_required
def inbox(request):
    if not access.has_any(request.user, "message.send"):
        raise PermissionDenied("message.send")
    user = request.user
    received = Message.objects.filter(recipient=user, hidden_by_recipient=False).select_related("sender")
    sent = Message.objects.filter(sender=user, hidden_by_sender=False).select_related("recipient")
    return render(request, "communication/inbox.html", {"received": received[:50], "sent": sent[:50]})


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def compose(request):
    if not access.has_any(request.user, "message.send"):
        raise PermissionDenied("message.send")
    form = MessageForm(request.POST or None, contacts=services.contacts(request.user))
    if request.method == "POST" and form.is_valid():
        try:
            services.send_message(sender=request.user, request=request, **form.cleaned_data)
        except ValidationError as exc:
            _error(request, exc)
        else:
            messages.success(request, "Message sent.")
            return redirect("communication:inbox")
    return render(request, "communication/compose.html", {"form": form})


@never_cache
@login_required
def message_detail(request, pk):
    msg = get_object_or_404(
        Message.objects.select_related("sender", "recipient").filter(
            Q(sender=request.user) | Q(recipient=request.user)
        ),
        pk=pk,
    )  # someone else's message is a plain 404: its existence is not revealed
    services.open_message(user=request.user, msg=msg)
    return render(request, "communication/message.html", {"msg": msg})


@login_required
@require_POST
def message_hide(request, pk):
    msg = get_object_or_404(Message.objects.filter(Q(sender=request.user) | Q(recipient=request.user)), pk=pk)
    services.hide_message(user=request.user, msg=msg)
    messages.success(request, "Message removed from your list.")
    return redirect("communication:inbox")
