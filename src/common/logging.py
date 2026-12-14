"""Structured logging setup using structlog."""

from __future__ import annotations

import logging
import os
import sys

import structlog

from src.common.asim import AuditEventFormatter


def asim_enabled() -> bool:
    mode = os.environ.get("LOG_FORMAT", "asim").strip().lower()
    if mode not in {"asim", "legacy"}:
        raise ValueError("LOG_FORMAT must be asim or legacy")
    return mode == "asim"


def _to_log_record(logger, method, fields):
    message = fields.pop("event")
    exc_info = fields.pop("exc_info", None)
    stack_info = fields.pop("stack_info", False)
    return (message,), {
        "extra": {"middleware_fields": fields},
        "exc_info": exc_info,
        "stack_info": stack_info,
    }


def setup_logging(log_level: str = "INFO") -> None:
    """Configure application logs. CLI results keep their own stdout channel."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    if asim_enabled():
        app_logger = logging.getLogger("vm_middleware")
        if not app_logger.handlers:
            app_logger.addHandler(logging.StreamHandler(sys.stderr))
        for handler in app_logger.handlers:
            handler.setFormatter(AuditEventFormatter())
        app_logger.setLevel(level)
        app_logger.propagate = False
        structlog.configure(
            processors=[structlog.contextvars.merge_contextvars, _to_log_record],
            wrapper_class=structlog.make_filtering_bound_logger(level),
            logger_factory=structlog.stdlib.LoggerFactory(),
            cache_logger_on_first_use=False,
        )
        return

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.dev.set_exc_info,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer()
            if log_level != "DEBUG"
            else structlog.dev.ConsoleRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, log_level, logging.INFO)
        ),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str | None = None, **initial_context) -> structlog.BoundLogger:
    """Get a structured logger with optional initial context."""
    return structlog.get_logger(f"vm_middleware.{name or 'app'}", **initial_context)
