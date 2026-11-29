from django.conf import settings
from django.contrib import admin
from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied
from django.urls import include, path

from core import views as core_views


def _admin_login(request, extra_context=None):
    """The admin has no login form of its own: everyone signs in through SentinelLMS (password +
    MFA), so the admin can never become a password-only side door."""
    if request.user.is_authenticated:
        raise PermissionDenied("Not a System Administrator")
    return redirect_to_login(request.get_full_path())


admin.site.login = _admin_login
admin.site.site_header = "SentinelLMS administration (organisation structure only)"

urlpatterns = [
    path("", include("core.urls")),
    path("accounts/", include("accounts.urls")),
    path("access/", include("rbac.urls")),
    path("courses/", include("courses.urls")),
    path("assess/", include("assessments.urls")),
    path("talk/", include("communication.urls")),
    path("attendance/", include("attendance.urls")),
    path("privacy/", include("privacy.urls")),
    path("reports/", include("reports.urls")),
    # The admin lives on an unguessable path AND is blocked at the public Nginx;
    # it is reachable only through the localhost-only listener over the SSH tunnel (Phase 10).
    path(settings.ADMIN_URL, admin.site.urls),
]

handler400 = core_views.bad_request
handler403 = core_views.permission_denied
handler404 = core_views.page_not_found
handler500 = core_views.server_error
