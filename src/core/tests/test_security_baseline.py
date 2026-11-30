"""Phase 0 security baseline: headers, cookies, CSP, security.txt, SRI, error pages.

These run against the real middleware stack with production-equivalent flags, so a
regression in any client-side protection (proposal 5.1) fails CI.
"""

import base64
import hashlib
import re
from datetime import UTC, datetime

import pytest
from django.contrib.staticfiles import finders
from django.template import Context, Template
from django.test import override_settings

from core.logging import mask
from core.net import client_ip

# Every request runs inside a transaction (ATOMIC_REQUESTS), so the tests need the database.
pytestmark = pytest.mark.django_db

HTTPS = {"secure": True, "headers": {"X-Forwarded-Proto": "https"}}


@pytest.fixture
def home(client):
    return client.get("/", **HTTPS)


def test_home_renders(home):
    assert home.status_code == 200
    assert b"SentinelLMS" in home.content


def test_plain_http_redirects_to_https(client):
    response = client.get("/")
    assert response.status_code == 301
    assert response["Location"].startswith("https://")


def test_hsts_one_year_with_preload(home):
    assert home["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains; preload"


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Cross-Origin-Embedder-Policy", "require-corp"),  # Phase 13, ZAP 90004
    ],
)
def test_security_headers(home, header, expected):
    assert home[header] == expected


def test_permissions_policy_denies_powerful_features(home):
    policy = home["Permissions-Policy"]
    for feature in ("camera=()", "microphone=()", "geolocation=()", "payment=()"):
        assert feature in policy


def test_csp_is_strict(home):
    csp = home["Content-Security-Policy"]
    directives = dict(d.strip().split(" ", 1) for d in csp.split(";") if " " in d.strip())
    assert directives["default-src"] == "'self'"
    assert directives["script-src"] == "'self'"  # no 'unsafe-inline', no 'unsafe-eval', no CDNs
    assert directives["frame-ancestors"] == "'none'"
    assert directives["object-src"] == "'none'"
    assert directives["base-uri"] == "'none'"
    assert "unsafe" not in csp


def test_no_inline_script_or_style_in_page(home):
    html = home.content.decode()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "inline <script> would violate CSP"
    assert "style=" not in html and "<style" not in html, "inline styles would violate CSP"
    assert not re.search(r"\son[a-z]+=", html), "inline event handlers would violate CSP"


def test_all_assets_self_hosted_with_sri(home):
    html = home.content.decode()
    tags = re.findall(r"<(?:script|link)[^>]+(?:src|href)=\"([^\"]+)\"[^>]*>", html)
    assets = [t for t in tags if t.endswith((".js", ".css"))]
    assert assets, "expected CSS/JS assets"
    for url in assets:
        assert url.startswith("/static/"), f"third-party asset: {url}"
    for tag in re.findall(r"<(?:script|link)[^>]+>", html):
        if ".js" in tag or ".css" in tag:
            assert 'integrity="sha384-' in tag, f"missing SRI: {tag}"


def test_sri_matches_file_contents():
    path = "vendor/htmx/htmx.min.js"
    with open(finders.find(path), "rb") as fh:
        expected = "sha384-" + base64.b64encode(hashlib.sha384(fh.read()).digest()).decode()
    rendered = Template("{% load sri %}{% sri p %}").render(Context({"p": path}))
    assert rendered == expected


def test_csrf_token_supplied_to_htmx(home):
    assert re.search(r'hx-headers=\'\{"X-CSRFToken": "[A-Za-z0-9]{32,}"\}\'', home.content.decode())


@override_settings(DEBUG=False)
def test_cookies_are_host_prefixed_secure_httponly(client):
    response = client.get("/", **HTTPS)
    csrf = response.cookies.get("__Host-csrftoken")
    assert csrf is not None
    assert csrf["secure"] and csrf["httponly"] and csrf["samesite"] == "Lax" and csrf["path"] == "/"
    assert not csrf["domain"], "__Host- cookies must not set Domain"


def test_security_txt_rfc9116(client):
    response = client.get("/.well-known/security.txt", **HTTPS)
    assert response.status_code == 200
    assert response["Content-Type"].startswith("text/plain")
    fields = dict(line.split(": ", 1) for line in response.content.decode().strip().splitlines())
    assert fields["Contact"].startswith("https://") and fields["Contact"].endswith("/security/report/")
    expires = datetime.fromisoformat(fields["Expires"].replace("Z", "+00:00"))
    assert expires > datetime.now(UTC), "security.txt has expired"
    assert (expires - datetime.now(UTC)).days < 366, "RFC 9116: Expires should be under a year away"


def test_report_security_issue_link_in_footer(home):
    assert b'href="/security/report/"' in home.content
    assert b"Report a security issue" in home.content


@override_settings(DEBUG=False)
def test_404_is_generic_with_reference(client):
    response = client.get("/does-not-exist/", **HTTPS)
    assert response.status_code == 404
    body = response.content.decode()
    assert "Reference:" in body and response["X-Request-ID"] in body
    assert "Traceback" not in body and "urlpatterns" not in body


def test_state_change_with_get_only_views(client):
    response = client.post("/", **HTTPS)
    assert response.status_code == 405


def test_request_id_from_proxy_is_reused_only_if_well_formed(client):
    good = client.get(
        "/", headers={"X-Forwarded-Proto": "https", "X-Request-ID": "abcdef0123456789"}, secure=True
    )
    assert good["X-Request-ID"] == "abcdef0123456789"
    bad = client.get("/", headers={"X-Forwarded-Proto": "https", "X-Request-ID": "<script>"}, secure=True)
    assert bad["X-Request-ID"] != "<script>" and re.fullmatch(r"[0-9a-f]{32}", bad["X-Request-ID"])


@pytest.mark.parametrize(
    ("text", "leaked"),
    [
        ("password=hunter2hunter2", "hunter2"),
        ('{"token": "abc123secret"}', "abc123secret"),
        ("national id 29801011234567 submitted", "29801011234567"),
    ],
)
def test_log_masking(text, leaked):
    assert leaked not in mask(text)


@override_settings(SENTINEL_TRUSTED_PROXIES=["172.30.1.10/32"])
def test_client_ip_trusts_x_real_ip_only_from_nginx(rf):
    from core import net

    net._trusted_networks.cache_clear()
    via_nginx = rf.get("/", REMOTE_ADDR="172.30.1.10", HTTP_X_REAL_IP="203.0.113.7")
    spoofed = rf.get("/", REMOTE_ADDR="198.51.100.9", HTTP_X_REAL_IP="203.0.113.7")
    garbage = rf.get("/", REMOTE_ADDR="172.30.1.10", HTTP_X_REAL_IP="not-an-ip")
    assert client_ip(via_nginx) == "203.0.113.7"
    assert client_ip(spoofed) == "198.51.100.9"
    assert client_ip(garbage) == "172.30.1.10"
    net._trusted_networks.cache_clear()


def test_static_files_do_not_allow_any_origin(settings):
    """Phase 13 (ZAP 10098): WhiteNoise's default 'Access-Control-Allow-Origin: *' is switched off."""
    assert settings.WHITENOISE_ALLOW_ALL_ORIGINS is False


def test_static_files_get_a_cross_origin_resource_policy(settings):
    """Phase 13 (ZAP 90004): static files are served by WhiteNoise before the middleware."""
    headers = {}
    settings.WHITENOISE_ADD_HEADERS_FUNCTION(headers, "/app/staticfiles/css/app.css", "/static/css/app.css")
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
