# Phase 13 (Trivy): upstream Redis image plus the latest Alpine security fixes (OpenSSL: Redis speaks TLS).
ARG REDIS_IMAGE_TAG=7-alpine
FROM redis:${REDIS_IMAGE_TAG}
RUN apk upgrade --no-cache
# Non-root by default in the image itself too (Trivy DS-0002), not only through compose.
USER redis
