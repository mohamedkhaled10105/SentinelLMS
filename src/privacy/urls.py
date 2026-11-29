from django.urls import path

from . import views

app_name = "privacy"

urlpatterns = [
    path("", views.mine, name="mine"),
    path("notice/", views.notice, name="notice"),
    path("consents/<slug:purpose>/", views.consent, name="consent"),
    path("requests/new/", views.request_new, name="request_new"),
    path("requests/<uuid:pk>/export/", views.export_download, name="export"),
    path("dpo/requests/", views.queue, name="queue"),
    path("dpo/requests/<uuid:pk>/", views.request_detail, name="request"),
    path("breaches/", views.breaches, name="breaches"),
    path("breaches/<uuid:pk>/", views.breach, name="breach"),
]
