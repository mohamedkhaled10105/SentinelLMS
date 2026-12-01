from django.conf import settings


def _initials(user) -> str:
    """Up to two letters for the avatar circle in the top bar (display only)."""
    if user is None or not user.is_authenticated:
        return ""
    words = (user.name or user.university_id or "").replace("-", " ").split()
    return "".join(w[0] for w in words[:2]).upper()


def sentinel(request):
    return {
        "SITE_NAME": "SentinelLMS",
        "USER_INITIALS": _initials(getattr(request, "user", None)),
        "REQUEST_ID": getattr(request, "request_id", ""),
        "DEBUG_BANNER": settings.DEBUG,
    }
