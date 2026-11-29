from django.urls import path

from . import views

app_name = "communication"

urlpatterns = [
    path("<uuid:offering_pk>/announcements/", views.announcements, name="announcements"),
    path("announcements/<uuid:pk>/hide/", views.announcement_hide, name="announcement_hide"),
    path("<uuid:offering_pk>/forum/", views.forum, name="forum"),
    path("threads/<uuid:pk>/", views.thread, name="thread"),
    path("threads/<uuid:pk>/lock/", views.thread_moderate, {"action": "lock"}, name="thread_lock"),
    path("threads/<uuid:pk>/hide/", views.thread_moderate, {"action": "hide"}, name="thread_hide"),
    path("posts/<uuid:pk>/hide/", views.post_hide, name="post_hide"),
    path("messages/", views.inbox, name="inbox"),
    path("messages/new/", views.compose, name="compose"),
    path("messages/<uuid:pk>/", views.message_detail, name="message"),
    path("messages/<uuid:pk>/hide/", views.message_hide, name="message_hide"),
]
