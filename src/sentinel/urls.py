from django.conf import settings
from django.contrib import admin
from django.urls import include, path

from core import views as core_views

urlpatterns = [
    path("", include("core.urls")),
    path("accounts/", include("accounts.urls")),
    # The admin lives on an unguessable path AND is blocked at the public Nginx;
    # it is reachable only through the localhost-only listener over the SSH tunnel (Phase 10).
    path(settings.ADMIN_URL, admin.site.urls),
]

handler400 = core_views.bad_request
handler403 = core_views.permission_denied
handler404 = core_views.page_not_found
handler500 = core_views.server_error
