"""Structured JSON logging with request IDs and masking of sensitive values.

Never logged (proposal 5.7): passwords, MFA codes, tokens, secrets, file contents;
national IDs are masked. The filter is a safety net; code must not log these anyway.
"""
from __future__ import annotations

import logging
import re
import time

from pythonjsonlogger.json import JsonFormatter

from .middleware import request_id_var

_SENSITIVE_KEYS = re.compile(
    r"(?i)(password|passwd|secret|token|otp|mfa_code|recovery_code|api[_-]?key|authorization|cookie|sessionid|csrftoken)"
    r"(\s*[=:]\s*|\"\s*:\s*\")([^\s,;\"&]+)"
)
_NATIONAL_ID = re.compile(r"\b(\d{2})\d{10}(\d{2})\b")  # 14-digit Egyptian national ID


def mask(text: str) -> str:
    text = _SENSITIVE_KEYS.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    return _NATIONAL_ID.sub(r"\1**********\2", text)


class RequestIDFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = getattr(record, "request_id", None) or request_id_var.get()
        return True


class SensitiveDataFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed %-args: keep the record, drop the args
            message = str(record.msg)
        record.msg = mask(message)
        record.args = None
        return True


class UTCJsonFormatter(JsonFormatter):
    converter = time.gmtime
