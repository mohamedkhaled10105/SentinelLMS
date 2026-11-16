from django.conf import settings


def sentinel(request):
    return {
        "SITE_NAME": "SentinelLMS",
        "REQUEST_ID": getattr(request, "request_id", ""),
        "DEBUG_BANNER": settings.DEBUG,
    }
