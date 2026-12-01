# SentinelLMS edge: Nginx + ModSecurity v3 + OWASP CRS 4, with our configuration baked in.
#
# The upstream image renders templates and edits its ModSecurity/CRS files every time it starts,
# so it needs a writable filesystem (risk R18). Here the same start-up scripts run ONCE at build
# time; the container then starts Nginx directly and runs with a read-only root filesystem
# (tmpfs only for /tmp and the cache). Environment-specific values are build arguments.
ARG MODSEC_IMAGE_TAG=nginx-alpine
FROM owasp/modsecurity-crs:${MODSEC_IMAGE_TAG}

ARG SERVER_NAME=localhost
ARG DJANGO_ADMIN_URL=sentinel-admin/
ARG TRUSTED_EDGE_PROXY=172.30.0.30
ARG HSTS_HEADER=""

ENV SERVER_NAME=${SERVER_NAME} \
    DJANGO_ADMIN_URL=${DJANGO_ADMIN_URL} \
    TRUSTED_EDGE_PROXY=${TRUSTED_EDGE_PROXY} \
    HSTS_HEADER=${HSTS_HEADER} \
    MODSEC_RULE_ENGINE=On \
    PARANOIA=1 \
    BLOCKING_PARANOIA=1 \
    ANOMALY_INBOUND=5 \
    ANOMALY_OUTBOUND=4 \
    ALLOWED_METHODS="GET HEAD POST OPTIONS" \
    MODSEC_REQ_BODY_LIMIT=27262976 \
    MODSEC_REQ_BODY_NOFILES_LIMIT=2621440 \
    MAX_FILE_SIZE=26214400 \
    MODSEC_AUDIT_ENGINE=RelevantOnly \
    MODSEC_AUDIT_LOG_FORMAT=JSON \
    MODSEC_AUDIT_LOG=/dev/stdout \
    MODSEC_RESP_BODY_ACCESS=Off \
    ACCESSLOG=/dev/stdout \
    ERRORLOG=/dev/stderr

# Audit log parts (Dec 2026 fix): A = transaction header, H = which rules fired and why, Z = end.
# Leaving out B/E/F/I/J keeps request and response headers (session cookies, CSRF tokens) and page
# content out of the logs; the URI and status are in the Nginx access log, joined by the request ID.
ENV MODSEC_AUDIT_LOG_PARTS=AHZ

# The container's /tmp is an empty tmpfs (read-only root, Phase 10) that hides the image's
# /tmp/modsecurity/* folders. Request bodies over ModSecurity's 128 KB in-memory limit are buffered
# there, so larger uploads failed with rule 200002 "Failed to parse request body". Use /tmp itself.
ENV MODSEC_TMP_DIR=/tmp \
    MODSEC_UPLOAD_DIR=/tmp \
    MODSEC_DATA_DIR=/tmp

COPY --chown=nginx:nginx default.conf.template /etc/nginx/templates/conf.d/default.conf.template
COPY --chown=nginx:nginx sentinel_proxy.conf /etc/nginx/sentinel_proxy.conf
COPY --chown=nginx:nginx modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf /opt/owasp-crs/rules/
COPY --chown=nginx:nginx modsecurity/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf /opt/owasp-crs/rules/

# Phase 13 (Trivy): take the latest Alpine security fixes for the base image's packages.
USER root
RUN apk upgrade --no-cache
USER nginx

# Render everything now (the upstream entrypoint runs its scripts for any `nginx ...` command),
# then make sure the result parses (certificates are only mounted at run time, so -t is skipped).
RUN /docker-entrypoint.sh nginx -v && test -s /etc/nginx/conf.d/default.conf

ENTRYPOINT ["nginx", "-g", "daemon off;"]
