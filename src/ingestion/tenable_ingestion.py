"""Tenable ingestion orchestrator — fetches, normalises, and stages findings.

Field mapping from Tenable One Inventory API to our data model:

    Tenable API field         →  Our model field
    ─────────────────────────────────────────────
    id                        →  tenable_finding_id
    name                      →  title (this is the CVE ID)
    asset_id                  →  tenable_asset_id
    state                     →  tenable_state (ACTIVE/FIXED/RESURFACED)
    severity                  →  severity (CRITICAL/HIGH/MEDIUM/LOW/INFO)
    extra_properties:
      finding_vpr_score       →  vpr_score
      finding_cvss3_base_score → cvssv3_score
      finding_cves            →  cve_id (list → first item)
      finding_solution        →  solution
      finding_description     →  source_description
      detection_output        →  detection_output
      finding_severity        →  (use top-level severity instead)
      finding_detection_id    →  plugin_id
      asset_name              →  asset_name
      asset_class             →  asset_type
      sensor_type             →  source
      first_observed_at       →  first_seen
      last_observed_at        →  last_seen
      tag_names               →  tenable_tags
      tag_ids                 →  (stored in tenable_tags)
      ipv4_addresses          →  asset_ip (list → first item)
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from src.common.logging import get_logger
from src.common.models import FindingStaging

logger = get_logger("tenable_ingestion")

EXTRA_PROPERTIES = ",".join([
    "finding_vpr_score",
    "finding_cvss3_base_score",
    "finding_cves",
    "finding_solution",
    "finding_description",
    "detection_output",
    "finding_detection_id",
    "asset_name",
    "asset_class",
    "sensor_type",
    "first_observed_at",
    "last_observed_at",
    "last_updated",
    "tag_names",
    "tag_ids",
    "ipv4_addresses",
    "product",
])


def _parse_datetime(value: Any) -> datetime | None:
    """Parse a datetime from various Tenable formats."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        try:
            return datetime.utcfromtimestamp(value)
        except (ValueError, OSError):
            return None
    if isinstance(value, str):
        for fmt in (
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d",
        ):
            try:
                return datetime.strptime(value, fmt)
            except ValueError:
                continue
    return None


def _safe_float(value: Any) -> float | None:
    """Safely convert a value to float."""
    if value is None:
        return None
    try:
        return float(value)
    except (ValueError, TypeError):
        return None


def _safe_int(value: Any) -> int | None:
    """Safely convert a value to int."""
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def _optional_text(value: Any) -> str | None:
    """Keep source text intact; absent, blank or structured values are not prose."""
    return value if isinstance(value, str) and value.strip() else None


def _get_extra(finding: dict, key: str) -> Any:
    """Get a value from finding's extra_properties or top-level."""
    extra = finding.get("extra_properties", {})
    if isinstance(extra, dict) and key in extra:
        return extra[key]
    return finding.get(key)


def _first_item(value: Any) -> str | None:
    """Extract first item from a list, or return the value as-is."""
    if isinstance(value, list):
        return str(value[0]) if value else None
    if value is not None:
        return str(value)
    return None


def normalise_finding(finding: dict[str, Any], run_id: uuid.UUID) -> FindingStaging:
    """Normalise a raw Tenable Inventory API finding into a FindingStaging record.

    Maps from actual Tenable One Inventory field names to our canonical model.
    """
    extra = finding.get("extra_properties", {}) or {}

    cve_list = extra.get("finding_cves", [])
    cve_id = _first_item(cve_list)

    ip_list = extra.get("ipv4_addresses", [])
    asset_ip = _first_item(ip_list)

    tag_names = extra.get("tag_names", [])
    tag_ids = extra.get("tag_ids", [])
    tenable_tags = None
    if tag_names or tag_ids:
        tenable_tags = {"tag_names": tag_names, "tag_ids": tag_ids}

    return FindingStaging(
        id=uuid.uuid4(),
        run_id=run_id,
        tenable_finding_id=str(finding.get("id", "")),
        tenable_asset_id=str(finding.get("asset_id", "")),

        title=str(finding.get("name", "Unknown")),
        cve_id=cve_id,
        cve_ids=[str(cve) for cve in cve_list] if isinstance(cve_list, list)
                else [str(cve_list)] if cve_list else None,
        severity=str(finding.get("severity", "Info")),
        vpr_score=_safe_float(extra.get("finding_vpr_score")),
        acr=None,
        aes=None,
        epss_score=None,
        exploit_maturity=None,
        cvssv3_score=_safe_float(extra.get("finding_cvss3_base_score")),
        source=extra.get("sensor_type"),
        plugin_id=str(extra.get("finding_detection_id", "") or ""),
        source_description=_optional_text(_get_extra(finding, "finding_description")),
        detection_output=_optional_text(_get_extra(finding, "detection_output")),
        solution=extra.get("finding_solution"),

        tenable_state=str(finding.get("state", "ACTIVE")),

        asset_name=extra.get("asset_name"),
        asset_type=extra.get("asset_class"),
        cloud_resource_type=(
            _optional_text(finding.get("cloud_resource_type"))
            or _optional_text(extra.get("cloud_resource_type"))
        ),
        asset_ip=asset_ip,
        asset_hostname=None,

        tenable_tags=tenable_tags,
        first_seen=_parse_datetime(extra.get("first_observed_at")),
        last_seen=_parse_datetime(extra.get("last_observed_at")),
    )


def filter_by_tags(
    findings: list[dict[str, Any]],
    tag_filter: list[str] | None,
) -> list[dict[str, Any]]:
    """Apply client-side tag filtering using tag_names from each finding.

    Keeps any finding whose tag_names array contains AT LEAST ONE of the
    tags in tag_filter. tag_names is unreliable in the export endpoint,
    so this is a fallback — prefer filter_by_asset_ids.
    """
    if not tag_filter:
        return findings

    wanted = {t.strip() for t in tag_filter if t}
    if not wanted:
        return findings

    kept: list[dict[str, Any]] = []
    for f in findings:
        extra = f.get("extra_properties", {}) or {}
        tag_names = extra.get("tag_names") or []
        if isinstance(tag_names, list) and any(t in wanted for t in tag_names):
            kept.append(f)

    logger.info(
        "tag_filter_applied",
        wanted_tags=list(wanted),
        before=len(findings),
        after=len(kept),
        dropped=len(findings) - len(kept),
    )
    return kept


def filter_by_asset_ids(
    findings: list[dict[str, Any]],
    asset_id_set: set[str] | None,
) -> list[dict[str, Any]]:
    """Filter findings to only those whose asset_id is in asset_id_set.

    This is the preferred filtering method — asset_id is always present
    on a finding, unlike tag_names which is sometimes empty.

    The asset_id_set is built upfront by tagged_assets.fetch_tagged_asset_ids().
    """
    if asset_id_set is None:
        return findings
    if not asset_id_set:
        logger.info("asset_id_filter_empty_set_drops_all", before=len(findings))
        return []

    kept: list[dict[str, Any]] = []
    for f in findings:
        aid = f.get("asset_id")
        if aid and aid in asset_id_set:
            kept.append(f)

    logger.info(
        "asset_id_filter_applied",
        target_count=len(asset_id_set),
        before=len(findings),
        after=len(kept),
        dropped=len(findings) - len(kept),
    )
    return kept


def filter_by_exclude_patterns(
    findings: list[dict[str, Any]],
    patterns: list[str] | None,
) -> list[dict[str, Any]]:
    """Drop findings whose asset_name contains any exclude pattern.

    Case-insensitive substring match. Used to keep ephemeral CI build images
    (per-build ECR tags like ":build-<hash>") out of the programme — they are
    intermediate artifacts, not deployed workloads, and dominate volume.
    """
    if not patterns:
        return findings
    pats = [p.lower() for p in patterns if p]
    if not pats:
        return findings

    kept: list[dict[str, Any]] = []
    dropped = 0
    for f in findings:
        extra = f.get("extra_properties", {}) or {}
        name = (extra.get("asset_name") or "").lower()
        if name and any(p in name for p in pats):
            dropped += 1
            continue
        kept.append(f)

    if dropped:
        logger.info(
            "exclude_pattern_filter_applied",
            patterns=patterns,
            before=len(findings),
            after=len(kept),
            dropped=dropped,
        )
    return kept


def ingest_findings(
    findings: list[dict[str, Any]],
    run_id: uuid.UUID,
    session: Session,
    batch_size: int = 500,
    tag_filter: list[str] | None = None,
    clear_staging: bool = True,
    exclude_asset_patterns: list[str] | None = None,
) -> tuple[int, int]:
    """Normalise and insert findings into the staging table.

    Resilient by design:
      - A row that fails to normalise is logged and skipped.
      - A batch that fails on bulk insert falls back to per-row inserts;
        rows that still fail are logged and skipped.
      - Returns (saved_count, skipped_count) so the caller can update
        pipeline_runs.

    If tag_filter is provided, findings are filtered client-side first.
    When called from the streaming pipeline, clear_staging=False so each
    page accumulates instead of wiping prior pages.
    """
    if tag_filter:
        findings = filter_by_tags(findings, tag_filter)

    if exclude_asset_patterns:
        findings = filter_by_exclude_patterns(findings, exclude_asset_patterns)

    if clear_staging:
        session.query(FindingStaging).filter(FindingStaging.run_id == run_id).delete()
        session.flush()

    return _ingest_resilient(findings, run_id, session, batch_size)


def _ingest_resilient(
    findings: list[dict[str, Any]],
    run_id: uuid.UUID,
    session: Session,
    batch_size: int,
) -> tuple[int, int]:
    """Resilient ingest: bulk insert with per-row fallback.

    Tries bulk_save_objects first for speed. If a batch fails (constraint
    violation, oversized value, etc.) falls back to one-by-one inserts so
    a single bad finding doesn't kill the entire batch. Skipped findings
    are logged with their tenable_finding_id.

    Returns (saved_count, skipped_count).
    """
    saved = 0
    skipped = 0
    batch: list[FindingStaging] = []

    def _flush(batch_to_save: list[FindingStaging]) -> tuple[int, int]:
        """Try bulk; on failure fall back to per-row. Returns (saved, skipped)."""
        if not batch_to_save:
            return 0, 0
        try:
            session.bulk_save_objects(batch_to_save)
            session.flush()
            return len(batch_to_save), 0
        except Exception as bulk_err:
            session.rollback()
            logger.warning(
                "bulk_insert_failed_falling_back_to_per_row",
                error=str(bulk_err)[:200],
                batch_size=len(batch_to_save),
            )
            b_saved = 0
            b_skipped = 0
            for sf in batch_to_save:
                try:
                    session.add(sf)
                    session.flush()
                    b_saved += 1
                except Exception as row_err:
                    session.rollback()
                    b_skipped += 1
                    logger.warning(
                        "row_insert_failed",
                        finding_id=sf.tenable_finding_id,
                        error=str(row_err)[:200],
                    )
            return b_saved, b_skipped

    for raw_finding in findings:
        try:
            staged = normalise_finding(raw_finding, run_id)
            batch.append(staged)
            if len(batch) >= batch_size:
                s, k = _flush(batch)
                saved += s
                skipped += k
                batch = []
        except Exception as e:
            skipped += 1
            logger.warning(
                "finding_normalisation_error",
                error=str(e),
                finding_id=raw_finding.get("id"),
            )
            continue

    if batch:
        s, k = _flush(batch)
        saved += s
        skipped += k

    logger.info(
        "page_ingested",
        saved=saved,
        skipped=skipped,
        total=saved + skipped,
        run_id=str(run_id),
    )
    return saved, skipped
