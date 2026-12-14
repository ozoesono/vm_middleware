"""Microsoft Sentinel ASIM AuditEvent 1.0.0 for VM Middleware operations."""

from __future__ import annotations

import json
import logging
import os
import re
import socket
from datetime import datetime, timezone

# (ASIM operation type, reported outcome). Progress and starts carry no final result.
_OPERATIONS = {
    "pipeline_start": ("Start", "NA"),
    "pipeline_fresh_run_started": ("Create", "Success"),
    "pipeline_summary": ("Stop", "NA"),
    "pipeline_error": ("Stop", "Failure"),
    "pipeline_ingestion_incomplete_resumable": ("Stop", "Partial"),
    "aborting_after_consecutive_fetch_failures": ("Stop", "Failure"),
    "pipeline_skipped_overlap": ("Execute", "NA"),
    "auto_resume_detected_incomplete_run": ("Read", "Success"),
    "incomplete_run_scope_changed_starting_fresh": ("Start", "NA"),
    "resuming_batched_fetch": ("Start", "NA"),
    "tagged_assets_fetch_start": ("Start", "NA"),
    "asset_id_batched_fetch_start": ("Start", "NA"),
    "tagged_assets_page": ("Read", "Success"),
    "tagged_assets_fetch_complete": ("Read", "Success"),
    "tagged_assets_total": ("Read", "Success"),
    "inventory_cloud_resource_type_property": ("Read", "Success"),
    "inventory_trying_resource_type_on_search": ("Read", "NA"),
    "inventory_resource_id_request_rejected": ("Read", "Failure"),
    "inventory_resource_type_request_rejected": ("Read", "Failure"),
    "no_eligible_assets_to_fetch": ("Read", "NA"),
    "search_fetching_page": ("Read", "NA"),
    "search_page_fetched": ("Read", "Success"),
    "search_streaming_complete": ("Read", "Success"),
    "search_complete": ("Read", "Success"),
    "search_findings_total": ("Read", "Success"),
    "asset_id_batch_fetched": ("Read", "Success"),
    "asset_id_batched_fetch_complete": ("Read", "Success"),
    "asset_prefilter_complete": ("Execute", "Success"),
    "page_fetch_failed_skipping": ("Read", "Failure"),
    "batch_fetch_failed_skipping": ("Read", "Failure"),
    "batch_page_progress": ("Read", "NA"),
    "batched_fetch_done": ("Read", "NA"),
    "page_committed": ("Set", "Success"),
    "batch_committed": ("Set", "Success"),
    "page_ingested": ("Set", "Success"),
    "page_stage_failed_skipping": ("Set", "Failure"),
    "bulk_insert_failed_falling_back_to_per_row": ("Set", "Failure"),
    "row_insert_failed": ("Set", "Failure"),
    "finding_normalisation_error": ("Execute", "Failure"),
    "untracked_findings_excluded": ("Execute", "Success"),
    "tag_filter_applied": ("Execute", "Success"),
    "exclude_pattern_filter_applied": ("Execute", "Success"),
    "asset_id_filter_applied": ("Execute", "Success"),
    "asset_id_filter_empty_set_drops_all": ("Execute", "Success"),
    "mock_tenable_findings_loaded": ("Read", "Success"),
    "reconciliation_start": ("Start", "NA"),
    "reconciliation_complete": ("Set", "Success"),
    "stale_detection_skipped_empty_staged": ("Execute", "NA"),
    "finding_marked_stale": ("Set", "Success"),
    "finding_recurrence": ("Set", "Success"),
    "enrichment_csv_loaded": ("Read", "Success"),
    "enrichment_csv_not_found": ("Read", "Failure"),
    "enrichment_applied": ("Set", "Success"),
    "asset_tags_enrichment_applied": ("Set", "Success"),
    "apply_asset_tags_no_map_skipping": ("Execute", "NA"),
    "tag_invalid_format": ("Read", "Failure"),
    "tag_category_collision": ("Read", "NA"),
    "stale_runs_reaped": ("Set", "Success"),
    "reaped_abandoned_runs": ("Set", "Success"),
    "stale_findings_pruned": ("Delete", "Success"),
    "stale_runs_reap_preview": ("Read", "Success"),
    "stale_findings_prune_preview": ("Read", "Success"),
    "nvd_enrichment_start": ("Start", "NA"),
    "nvd_rate_limited_sleeping": ("Read", "NA"),
    "nvd_progress": ("Read", "NA"),
    "nvd_cve_not_found": ("Read", "NA"),
    "nvd_fetch_error": ("Read", "Failure"),
    "nvd_request_failed": ("Read", "Failure"),
    "nvd_enrichment_done": ("Set", "NA"),
    "export_initiating": ("Start", "NA"),
    "export_queued": ("Create", "Success"),
    "export_status": ("Read", "Success"),
    "export_downloading_chunk": ("Read", "NA"),
    "export_chunk_downloaded": ("Read", "Success"),
    "export_complete": ("Read", "Success"),
    "export_no_chunks_listed": ("Read", "NA"),
}
_SEVERITY = {
    "debug": "Informational",
    "info": "Informational",
    "warning": "Low",
    "error": "Medium",
    "critical": "High",
}
_SECRET_KEYS = (
    "authorization",
    "apikeys",
    "apikey",
    "accesskey",
    "secretkey",
    "token",
    "password",
    "cookie",
    "privatekey",
)
_CREDENTIAL = re.compile(r"(?i)\b(accessKey|secretKey|api[_-]?key|token|password)=([^\s&;]+)")
_USERINFO = re.compile(r"(://)[^/@\s]+:[^/@\s]+@")
_AUTH_HEADER = re.compile(r"(?i)\b(Bearer|Basic)\s+[a-z0-9+/._~=-]+")


def _safe(value):
    if isinstance(value, dict):
        return {
            k: "[redacted]"
            if re.sub(r"[^a-z0-9]", "", str(k).lower()).endswith(_SECRET_KEYS)
            else _safe(v)
            for k, v in value.items()
        }
    if isinstance(value, (tuple, list)):
        return [_safe(item) for item in value]
    if isinstance(value, str):
        value = _CREDENTIAL.sub(r"\1=[redacted]", value)
        value = _AUTH_HEADER.sub(r"\1 [redacted]", value)
        return _USERINFO.sub(r"\1[redacted]@", value)
    return value


def _operation_result(operation, fields, default):
    if operation == "pipeline_summary":
        return {
            "SUCCESS": "Success",
            "COMPLETED_WITH_ERRORS": "Partial",
            "PARTIAL_FAILURE": "Partial",
            "FAILED": "Failure",
        }.get(fields.get("status"), "NA")
    if (
        fields.get("batch_failed")
        or fields.get("page_failed")
        or fields.get("skipped_this_batch")
        or fields.get("skipped_this_page")
        or (operation == "page_ingested" and fields.get("skipped"))
    ):
        return "Partial"
    return default


def _utc(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


class AuditEventFormatter(logging.Formatter):
    def __init__(self):
        super().__init__()
        self.hostname = socket.gethostname()
        self.vendor = os.environ.get("ASIM_EVENT_VENDOR", "").strip() or "BIST"

    def format(self, record):
        timestamp = _utc(datetime.fromtimestamp(record.created, timezone.utc))
        fields = dict(getattr(record, "middleware_fields", {}))
        component = record.name
        message = record.getMessage()
        operation = _safe(message) if hasattr(record, "middleware_fields") else component
        event_type, result = _OPERATIONS.get(operation, ("Other", "NA"))
        result = _operation_result(operation, fields, result)
        if operation.startswith("step_"):
            event_type = "Execute"
        elif operation.startswith("report_") and operation.endswith("_generated"):
            event_type, result = "Read", "Success"
        task_object = None
        # Celery attaches task identity to template arguments. Avoid exporting args,
        # kwargs or arbitrary task return values from its lifecycle messages.
        if component.startswith("celery.") and isinstance(record.args, dict):
            args = record.args
            if args.get("id") and args.get("name"):
                if "succeeded in" in str(record.msg):
                    operation, event_type, result = "task_succeeded", "Execute", "Success"
                elif str(record.msg).endswith("received"):
                    operation, event_type = "task_received", "Start"
                elif record.exc_info:
                    operation, event_type, result = "task_failed", "Execute", "Failure"
                else:
                    operation = "task_notification"
                task_object = str(args["name"]), str(args["id"])
                message = operation
                if "runtime" in args:
                    fields["duration_seconds"] = args["runtime"]
        level = record.levelname.lower()
        if record.exc_info:
            fields["exception"] = self.formatException(record.exc_info)
        if record.stack_info:
            fields["stack"] = record.stack_info
        fields["component"] = component
        event = {
            "TimeGenerated": timestamp,
            "EventStartTime": timestamp,
            "EventEndTime": timestamp,
            "EventSchema": "AuditEvent",
            "EventSchemaVersion": "1.0.0",
            "EventCount": 1,
            "EventVendor": self.vendor,
            "EventProduct": "Tenable Orchestrator",
            "Dvc": self.hostname,
            "DvcHostname": self.hostname.split(".", 1)[0],
            "Operation": operation,
            "EventOriginalType": operation,
            "EventType": event_type,
            "EventResult": result,
            "EventSeverity": _SEVERITY.get(level, "Informational"),
            "EventOriginalSeverity": record.levelname,
            "Object": component,
            "EventMessage": _safe(message),
            "AdditionalFields": _safe(fields),
        }
        if "." in self.hostname:
            event["DvcFQDN"] = self.hostname
        if task_object:
            event["Object"], event["ObjectId"] = task_object
            event["ObjectType"] = "Scheduled Task"
        for key, name in (
            ("tenable_finding_id", "Tenable finding"),
            ("finding_id", "finding"),
            ("run_id", "pipeline run"),
            ("export_id", "Tenable export"),
        ):
            if fields.get(key):
                event["Object"], event["ObjectId"] = name, str(fields[key])
                break
        if operation == "pipeline_summary":
            for key, field in (("started_at", "EventStartTime"), ("completed_at", "EventEndTime")):
                if isinstance(fields.get(key), datetime):
                    event[field] = _utc(fields[key])
        return json.dumps(event, default=str, ensure_ascii=False, separators=(",", ":"))
