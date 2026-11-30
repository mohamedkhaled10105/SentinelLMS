# Phase 13 (Trivy): upstream PostgreSQL image plus the latest Alpine security fixes (e.g. libxml2).
ARG POSTGRES_IMAGE_TAG=16-alpine
FROM postgres:${POSTGRES_IMAGE_TAG}
RUN apk upgrade --no-cache
# gosu only drops root to postgres at start; this container already starts as postgres (compose
# `user: postgres`), so the unused binary (and its Go runtime CVEs) is removed.
RUN rm -f /usr/local/bin/gosu
# Non-root by default in the image itself too (Trivy DS-0002), not only through compose.
USER postgres
