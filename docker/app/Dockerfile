# syntax=docker/dockerfile:1
# SentinelLMS application image: Django + Gunicorn (web) and Celery (worker) share it.
# Multi-stage: build tools never reach the runtime image. Runs as non-root uid 10001.

ARG PYTHON_IMAGE=python:3.12-slim-trixie

# ---------------------------------------------------------------- dependencies
FROM ${PYTHON_IMAGE} AS deps
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements/base.txt /tmp/base.txt
# --require-hashes: every package must match the pinned SHA-256 (supply-chain control, proposal 5.2)
RUN pip install --require-hashes --no-deps -r /tmp/base.txt

FROM deps AS devdeps
COPY requirements/dev.txt /tmp/dev.txt
RUN pip install --require-hashes --no-deps -r /tmp/dev.txt

# ---------------------------------------------------------------- runtime base
FROM ${PYTHON_IMAGE} AS runtime-base
RUN apt-get update \
 && apt-get install -y --no-install-recommends libmagic1 \
 && apt-get upgrade -y \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 app \
 && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir -p /srv/filestore /exports \
 && chown app:app /srv/filestore /exports && chmod 0750 /srv/filestore /exports
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random
WORKDIR /app

# ---------------------------------------------------------------- development (code bind-mounted)
FROM runtime-base AS dev
COPY --from=devdeps /opt/venv /opt/venv
ENV DJANGO_SETTINGS_MODULE=sentinel.settings.dev
USER app
EXPOSE 8000
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]

# ---------------------------------------------------------------- production
FROM runtime-base AS prod
COPY --from=deps /opt/venv /opt/venv
# Code is owned by root and read-only to the app user: a compromised process cannot modify it.
COPY src/ /app/
RUN DJANGO_SETTINGS_MODULE=sentinel.settings.build python manage.py collectstatic --noinput \
 && python -m compileall -q /app \
 && find /app -type d -exec chmod 0755 {} + && find /app -type f -exec chmod 0644 {} +
ENV DJANGO_SETTINGS_MODULE=sentinel.settings.prod
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request as u; r=u.Request('http://127.0.0.1:8000/healthz', headers={'Host': os.environ.get('DJANGO_ALLOWED_HOSTS','localhost').split(',')[0]}); u.urlopen(r, timeout=4)"]
CMD ["gunicorn", "sentinel.wsgi", "-c", "/app/gunicorn.conf.py"]
