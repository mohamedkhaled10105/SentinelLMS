"""Gunicorn settings. Runs as the non-root `app` user inside a read-only container."""
bind = "0.0.0.0:8000"
workers = 2            # 4 GB VM: keep the footprint small
threads = 2
# Heartbeat files on tmpfs: the container root filesystem is read-only and /dev/shm is
# private to this container, so the "shared temp dir" risk does not apply.
worker_tmp_dir = "/dev/shm"  # noqa: S108  # nosec B108
timeout = 30
graceful_timeout = 20
max_requests = 1000    # recycle workers to limit memory growth
max_requests_jitter = 100
limit_request_line = 4094
limit_request_fields = 100
limit_request_field_size = 8190
accesslog = None       # Nginx is the access log of record; Django logs app events
errorlog = "-"
loglevel = "info"
proc_name = "sentinel"
