"""Communication group (proposal Section 3): announcements, forum_threads, forum_posts, messages.

Bodies are user-generated HTML/text: sanitised with nh3 on save and auto-escaped on output
(Phase 7). `is_hidden` lets staff moderate without deleting evidence.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from core.models import BaseModel


class Announcement(BaseModel):
    offering = models.ForeignKey(
        "courses.CourseOffering", on_delete=models.CASCADE, related_name="announcements"
    )
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    title = models.CharField(max_length=200)
    body = models.TextField()
    is_hidden = models.BooleanField(default=False)

    class Meta:
        db_table = "announcements"
        ordering = ["-created_at"]


class ForumThread(BaseModel):
    offering = models.ForeignKey("courses.CourseOffering", on_delete=models.CASCADE, related_name="threads")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    title = models.CharField(max_length=200)
    body = models.TextField()
    is_hidden = models.BooleanField(default=False)
    is_locked = models.BooleanField(default=False)

    class Meta:
        db_table = "forum_threads"
        ordering = ["-created_at"]


class ForumPost(BaseModel):
    thread = models.ForeignKey(ForumThread, on_delete=models.CASCADE, related_name="posts")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    body = models.TextField()
    is_hidden = models.BooleanField(default=False)
    hidden_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )

    class Meta:
        db_table = "forum_posts"
        ordering = ["created_at"]


class Message(BaseModel):
    sender = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="sent_messages"
    )
    recipient = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="received_messages"
    )
    subject = models.CharField(max_length=200)
    body = models.TextField()
    read_at = models.DateTimeField(null=True, blank=True)
    hidden_by_sender = models.BooleanField(default=False)
    hidden_by_recipient = models.BooleanField(default=False)

    class Meta:
        db_table = "messages"
        ordering = ["-created_at"]
        constraints = [
            models.CheckConstraint(
                condition=~models.Q(sender=models.F("recipient")), name="messages_not_to_self"
            ),
        ]
