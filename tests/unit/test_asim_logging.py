import json
import logging
import os
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from src.common.asim import AuditEventFormatter


def event(op, level=logging.INFO, **fields):
    record = logging.LogRecord("vm_middleware.pipeline", level, __file__, 1, op, (), None)
    record.middleware_fields = fields
    line = AuditEventFormatter().format(record)
    assert len(line.splitlines()) == 1
    return json.loads(line)


@pytest.mark.parametrize("vendor,expected", [(None, "BIST"), ("Test publisher", "Test publisher")])
def test_audit_contract_preserves_batch_context(monkeypatch, vendor, expected):
    if vendor is None:
        monkeypatch.delenv("ASIM_EVENT_VENDOR", raising=False)
    else:
        monkeypatch.setenv("ASIM_EVENT_VENDOR", vendor)
    entry = event("batch_committed", run_id="run-1", progress_pct=13.5, fetched_total=10000)
    assert entry["EventSchema"] == "AuditEvent" and entry["EventSchemaVersion"] == "1.0.0"
    assert entry["EventVendor"] == expected and entry["EventProduct"] == "Tenable Orchestrator"
    assert entry["Dvc"] and entry["EventCount"] == 1
    assert entry["Operation"] == entry["EventOriginalType"] == "batch_committed"
    assert entry["EventType"] == "Set" and entry["EventResult"] == "Success"
    assert entry["EventSeverity"] == "Informational" and entry["EventOriginalSeverity"] == "INFO"
    assert entry["Object"] == "pipeline run" and entry["ObjectId"] == "run-1"
    assert entry["EventStartTime"] == entry["EventEndTime"] == entry["TimeGenerated"]
    assert datetime.fromisoformat(entry["TimeGenerated"]).tzinfo == timezone.utc
    assert entry["AdditionalFields"] == {
        "component": "vm_middleware.pipeline",
        "run_id": "run-1",
        "progress_pct": 13.5,
        "fetched_total": 10000,
    }


@pytest.mark.parametrize(
    ("op", "fields", "result"),
    [
        ("batch_committed", {"batch_failed": True}, "Partial"),
        ("pipeline_skipped_overlap", {}, "NA"),
        ("pipeline_error", {"error": "timeout"}, "Failure"),
        ("pipeline_summary", {"status": "COMPLETED_WITH_ERRORS"}, "Partial"),
        ("step_4_scoring_reconciliation", {}, "NA"),
    ],
)
def test_operation_outcomes_are_independent_of_log_level(op, fields, result):
    assert event(op, logging.WARNING, **fields)["EventResult"] == result


def test_summary_uses_run_times_and_masks_common_credentials():
    start, end = datetime(2026, 1, 1), datetime(2026, 1, 1, 2)
    entry = event(
        "pipeline_summary",
        started_at=start,
        completed_at=end,
        status="SUCCESS",
        headers={"X-ApiKeys": "DO_NOT_LOG"},
        error="invalid secretKey=DO_NOT_LOG\nretry",
        nested=[{"TENABLE_ACCESS_KEY": "DO_NOT_LOG"}],
    )
    assert entry["EventStartTime"] == "2026-01-01T00:00:00+00:00"
    assert entry["EventEndTime"] == "2026-01-01T02:00:00+00:00"
    assert "DO_NOT_LOG" not in json.dumps(entry)


def test_celery_task_log_preserves_identity_and_omits_arbitrary_result():
    from celery.app.trace import LOG_SUCCESS

    args = {
        "id": "task-7",
        "name": "src.tasks.maintenance_task",
        "runtime": 0.1,
        "return_value": "PRIVATE_RESULT",
        "args": "PRIVATE_ARGS",
    }
    record = logging.LogRecord(
        "celery.app.trace", logging.INFO, __file__, 1, LOG_SUCCESS, (args,), None
    )
    line = AuditEventFormatter().format(record)
    parsed = json.loads(line)
    assert parsed["Operation"] == "task_succeeded" and parsed["EventResult"] == "Success"
    assert parsed["Object"] == args["name"] and parsed["ObjectId"] == "task-7"
    assert "PRIVATE_" not in line


@pytest.mark.parametrize("mode", ["asim", "legacy"])
def test_public_logger_configuration_and_streams(mode):
    script = """
from src.common.logging import get_logger, setup_logging
from structlog.contextvars import bound_contextvars
log = get_logger("pipeline")
setup_logging("INFO")
setup_logging("INFO")
with bound_contextvars(run_id="test"):
    log.info("batch_committed", fetched_total=10000)
log.debug("below_threshold")
"""
    out = subprocess.run(
        [sys.executable, "-c", script],
        check=True,
        text=True,
        capture_output=True,
        env={**os.environ, "LOG_FORMAT": mode},
    )
    if mode == "asim":
        assert not out.stdout
        assert json.loads(out.stderr)["AdditionalFields"]["run_id"] == "test"
    else:
        assert not out.stderr
        legacy = json.loads(out.stdout)
        assert legacy["event"] == "batch_committed" and legacy["fetched_total"] == 10000
