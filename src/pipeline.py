"""Pipeline runner — streams findings from Tenable, stages page-by-page,
checkpoints progress, and resumes from the last successful page on restart.
"""

from __future__ import annotations

import uuid
from contextlib import ExitStack
from datetime import datetime, timezone

from sqlalchemy import bindparam, desc, func, or_
from structlog.contextvars import bound_contextvars

from src.common.config import AppConfig
from src.common.db import check_finding_schema, get_session
from src.common.logging import asim_enabled, get_logger, setup_logging
from src.common.models import Finding, FindingStaging, JiraActionQueue, PipelineRun
from src.exclusions.service import filter_untracked_findings
from src.ingestion.enrichment import (
    apply_asset_tags_enrichment,
    apply_enrichment,
    load_enrichment_from_csv,
)
from src.ingestion.nvd_enrichment import enrich_unique_cves_for_run
from src.ingestion.tagged_assets import select_inventory_assets
from src.ingestion.tenable_client import MockTenableClient, TenableClient
from src.ingestion.tenable_ingestion import (
    filter_by_asset_ids,
    filter_by_tags,
    ingest_findings,
)
from src.maintenance.retention import reap_stale_runs
from src.reconciliation.reconciler import reconcile

logger = get_logger("pipeline")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _append_error(run: PipelineRun, message: str, max_kept: int = 50) -> None:
    """Append an error message to the run's errors list, bounded to max_kept.
    Errors are persisted but capped to avoid unbounded growth on a chronic
    failure (e.g., every page failing)."""
    errs = list(run.errors or [])
    errs.append({"at": _utcnow().isoformat(), "msg": message[:300]})
    if len(errs) > max_kept:
        errs = errs[-max_kept:]
    run.errors = errs


def _stage_page(session, run_id: uuid.UUID, findings: list, exclude_patterns: list | None = None,
                config: AppConfig | None = None) -> tuple[int, int, bool]:
    """Stage one page's findings resiliently.

    ingest_findings already does per-record fault tolerance internally.
    This wraps it once more so a catastrophic staging failure (e.g. the
    session itself is broken) is caught rather than crashing the loop.

    Returns (saved, skipped, page_failed).
    """
    try:
        excluded = 0
        if config is not None:
            findings, excluded = filter_untracked_findings(session, run_id, findings, config)
            exclude_patterns = None  # Tracked findings keep receiving observations.
        saved, skipped = ingest_findings(
            findings, run_id, session,
            tag_filter=None,
            clear_staging=False,
            exclude_asset_patterns=exclude_patterns,
        )
        if excluded:
            run = session.get(PipelineRun, run_id)
            if run:
                run.findings_excluded = (run.findings_excluded or 0) + excluded
        return saved, skipped, False
    except Exception as e:
        logger.error("page_stage_failed_skipping", error=str(e)[:200], findings_in_page=len(findings))
        session.rollback()
        return 0, 0, True


def _setup_or_resume_run(
    session,
    config: AppConfig,
    start_fresh: bool = False,
    trigger: str = "manual",
) -> tuple[uuid.UUID, int, bool]:
    """Setup the pipeline run.

    Default behaviour is AUTO-RESUME: if there's an incomplete run
    (status RUNNING/PARTIAL_FAILURE/FAILED) whose tag_filter matches
    the current request, we resume from its checkpoint. Otherwise we
    start a fresh run.

    Pass start_fresh=True to force a new run even if an incomplete one
    exists (it will remain in its current state for forensics).

    Returns:
        (run_id, start_offset, is_resume)
    """
    reaped = reap_stale_runs(session, config.maintenance.run_timeout_hours)
    if reaped:
        logger.warning("reaped_abandoned_runs", count=len(reaped), run_ids=[r["id"] for r in reaped])

    if not start_fresh:
        prev = (
            session.query(PipelineRun)
            .filter(PipelineRun.status.in_(["RUNNING", "PARTIAL_FAILURE", "FAILED"]))
            .order_by(desc(PipelineRun.started_at))
            .first()
        )
        if prev is not None:
            prev_tags = sorted(prev.tag_filter or [])
            cur_tags = sorted(config.tenable.tag_filter or [])
            current_policy = config.exclusions.run_fingerprint()
            stored = prev.asset_ids_for_run
            has_progress = bool(stored or prev.pages_completed or prev.last_offset)
            filtered_cursor = isinstance(stored, dict) and stored.get("asset_filter_version") == 1
            legacy_cursor = (
                has_progress and not filtered_cursor and config.exclusions.asset_rules(_utcnow())
            )
            if (prev_tags == cur_tags and prev.exclusion_policy_hash in (None, current_policy)
                    and not legacy_cursor):
                prev.exclusion_policy_hash = current_policy
                logger.info(
                    "auto_resume_detected_incomplete_run",
                    run_id=str(prev.id),
                    last_offset=prev.last_offset,
                    last_batch_idx=prev.last_batch_idx,
                    pages_completed=prev.pages_completed,
                    findings_fetched=prev.findings_fetched,
                    findings_skipped=prev.findings_skipped,
                    pages_failed=prev.pages_failed,
                    prev_status=prev.status,
                )
                prev.status = "RUNNING"
                session.flush()
                return prev.id, prev.last_offset, True
            else:
                logger.info(
                    "incomplete_run_scope_changed_starting_fresh",
                    incomplete_run=str(prev.id),
                    previous_tags=prev_tags,
                    current_tags=cur_tags,
                )

    run_id = uuid.uuid4()
    pipeline_run = PipelineRun(
        id=run_id,
        started_at=_utcnow(),
        status="RUNNING",
        trigger=trigger,
        tag_filter=config.tenable.tag_filter,
        exclusion_policy_hash=config.exclusions.run_fingerprint(),
    )
    session.add(pipeline_run)
    session.flush()
    logger.info("pipeline_fresh_run_started", run_id=str(run_id))
    return run_id, 0, False


def run_pipeline(
    config: AppConfig,
    mock_fixture_path: str | None = None,
    enrichment_csv_path: str | None = None,
    start_fresh: bool = False,
    trigger: str = "manual",
) -> PipelineRun:
    """Execute the streaming pipeline.

    Resilience guarantees:
      - Auto-resume: if there's an incomplete run with matching tag_filter,
        it is continued from its checkpoint. Pass start_fresh=True to force
        a brand new run.
      - Per-record fault tolerance: a single malformed finding is logged and
        skipped (counter: pipeline_runs.findings_skipped).
      - Per-page fault tolerance: a page that fails entirely is logged and
        skipped (counter: pipeline_runs.pages_failed); the pipeline advances
        the checkpoint and continues to the next page.
      - Resume safety: each page commits before the next page is fetched,
        so a hard stop at any point loses at most one in-flight page.

    The flow: set up or resume a run, stream findings from Tenable page by
    page (staging and checkpointing each page), apply tag and CSV enrichment
    to the staged rows, reconcile state transitions with scoring and SLA, and
    mark the run complete. NVD CVE enrichment is decoupled and off by default.

    Pass start_fresh=True to ignore any incomplete run and start a new one.
    """
    setup_logging(config.settings.log_level)

    with get_session() as session, ExitStack() as log_context:
        check_finding_schema(session)
        run_id, start_offset, is_resume = _setup_or_resume_run(
            session, config, start_fresh, trigger
        )
        session.commit()
        if asim_enabled():
            log_context.enter_context(bound_contextvars(run_id=str(run_id)))

        logger.info(
            "pipeline_start",
            run_id=str(run_id),
            start_offset=start_offset,
            is_resume=is_resume,
        )

        try:
            if not is_resume and enrichment_csv_path:
                logger.info("step_1_enrichment_sync")
                count = load_enrichment_from_csv(enrichment_csv_path, session)
                logger.info("enrichment_loaded", count=count)
                session.commit()

            logger.info("step_2_tenable_ingestion_streaming")

            if mock_fixture_path:
                _run_mock(session, config, run_id, mock_fixture_path)
                ingestion_complete = True
            else:
                ingestion_complete = _run_streaming(session, config, run_id, start_offset)

            # Partial ingestion must not mark unfetched findings STALE.
            if not ingestion_complete:
                run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
                run.status = "PARTIAL_FAILURE"
                run.completed_at = _utcnow()
                _append_error(run, "ingestion aborted early (persistent fetch failures); resumable")
                session.commit()
                logger.warning("pipeline_ingestion_incomplete_resumable", run_id=str(run_id))
                _print_summary(run)
                return run

            run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
            asset_tags_map = None
            if run.asset_ids_for_run and isinstance(run.asset_ids_for_run, dict):
                asset_tags_map = run.asset_ids_for_run.get("tags")
            if asset_tags_map:
                logger.info("step_3a_apply_tag_enrichment")
                apply_asset_tags_enrichment(
                    session=session,
                    run_id=run_id,
                    asset_tags_map=asset_tags_map,
                    criticality_scores=config.scoring.criticality_scores,
                    default_criticality_score=config.scoring.default_criticality_score,
                )
                session.commit()

            logger.info("step_3b_apply_csv_enrichment")
            apply_enrichment(session, run_id)
            session.commit()

            logger.info("step_4_scoring_reconciliation")
            recon_stats = reconcile(session, config, run_id)

            run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
            run.findings_new = recon_stats.findings_new
            run.findings_updated = recon_stats.findings_updated
            run.findings_remediated = recon_stats.findings_remediated
            run.findings_recurred = recon_stats.findings_recurred
            run.findings_stale = recon_stats.findings_stale
            session.commit()

            actions = (
                session.query(JiraActionQueue)
                .filter(JiraActionQueue.run_id == run_id)
                .count()
            )
            logger.info("step_5_jira_queue", actions=actions)

            if config.nvd.inline_enrichment and config.nvd.max_cves_per_run > 0:
                logger.info("step_6_inline_nvd_enrichment", max=config.nvd.max_cves_per_run)
                enrich_unique_cves_for_run(
                    session, run_id,
                    ttl_days=config.nvd.ttl_days,
                    max_fetch=config.nvd.max_cves_per_run,
                )
                session.commit()
            else:
                logger.info(
                    "step_6_nvd_skipped_inline",
                    hint="run scripts/enrich_nvd.py to backfill CVE descriptions",
                )

            session.query(FindingStaging).filter(FindingStaging.run_id == run_id).delete()

            # Skipped pages are fetched again by the next full run.
            run.status = "COMPLETED_WITH_ERRORS" if (run.pages_failed or 0) > 0 else "SUCCESS"
            run.completed_at = _utcnow()
            session.commit()

        except Exception as e:
            logger.error("pipeline_error", error=str(e), run_id=str(run_id))
            run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
            if run is not None:
                run.status = "PARTIAL_FAILURE"
                run.completed_at = _utcnow()
                _append_error(run, f"unhandled pipeline error: {str(e)[:200]}")
                session.commit()
            raise

        run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
        _print_summary(run)
        return run


def _run_streaming(session, config, run_id: uuid.UUID, start_offset: int) -> bool:
    """Stream findings from Tenable.

    Returns True if ingestion completed, False if it aborted early due to
    persistent fetch failures (run stays resumable).

    Tagged runs and runs with asset exclusions select eligible Inventory asset IDs
    before fetching findings. All other runs use the existing full findings cursor.
    """
    if (
        config.tenable.tag_filter or config.exclusions.asset_rules(_utcnow())
        or session.get(PipelineRun, run_id).asset_ids_for_run
    ):
        return _run_streaming_by_tagged_assets(session, config, run_id)
    return _run_streaming_all(session, config, run_id, start_offset)


def _snapshot_assets(session, config, run):
    """Fix the eligible asset list and its metadata before checkpointing any batches."""
    eligible, skipped, summary = select_inventory_assets(config, config.tenable.tag_filter or [])

    # Historical findings keep their source state and timestamps. Make the observed asset
    # metadata available to the existing report, Jira and exclusion-refresh predicates.
    if skipped:
        table = Finding.__table__
        fields = ("asset_type", "cloud_resource_type", "asset_name")
        updates = {name: func.coalesce(bindparam("new_" + name), table.c[name]) for name in fields}
        statement = table.update().where(
            table.c.tenable_asset_id == bindparam("aid"),
            or_(*(table.c[name].is_distinct_from(value) for name, value in updates.items())),
        ).values(**updates, exclusion_policy_hash=None)
        session.execute(statement, [
            {"aid": a.tenable_asset_id, **{"new_" + name: getattr(a, name) for name in fields}}
            for a in skipped
        ])
    snapshot = {
        "asset_filter_version": 1,
        "ids": sorted(a.tenable_asset_id for a in eligible),
        "tags": {a.tenable_asset_id: a.tags for a in eligible} if config.tenable.tag_filter else {},
        "resource_types": {a.tenable_asset_id: a.cloud_resource_type for a in eligible
                           if a.cloud_resource_type},
        "assets_excluded": len(skipped),
    }
    run.asset_ids_for_run = snapshot
    session.commit()
    logger.info("asset_prefilter_complete", run_id=str(run.id), **summary)
    return snapshot


def _run_streaming_by_tagged_assets(session, config, run_id: uuid.UUID) -> bool:
    """Fetch findings only for the asset IDs in the run's committed scope.

    Returns True if all batches were attempted, False if aborted early.
    """
    run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()

    if run.asset_ids_for_run:
        stored = run.asset_ids_for_run
        if isinstance(stored, dict):
            asset_ids = stored.get("ids", [])
            asset_tags_map = stored.get("tags", {})
        else:
            asset_ids = stored
            asset_tags_map = {}
        start_batch = run.last_batch_idx
        logger.info(
            "resuming_batched_fetch",
            batch_idx=start_batch,
            total_assets=len(asset_ids),
            with_tags=bool(asset_tags_map),
        )
    else:
        logger.info("step_2a_fetching_tagged_assets", tags=config.tenable.tag_filter)
        stored = _snapshot_assets(session, config, run)
        asset_ids = stored["ids"]
        start_batch = 0
        logger.info("step_2a_tagged_assets_done", asset_count=len(asset_ids))

    batch_size = 500
    total_batches = (len(asset_ids) + batch_size - 1) // batch_size
    run.total_batches = total_batches
    session.commit()
    if not asset_ids:
        logger.info("no_eligible_assets_to_fetch", run_id=str(run_id))
        return True

    resource_types = stored.get("resource_types", {}) if isinstance(stored, dict) else {}
    filtered_snapshot = isinstance(stored, dict) and stored.get("asset_filter_version") == 1

    client = TenableClient(
        config=config.tenable,
        access_key=config.settings.tenable_access_key.get_secret_value(),
        secret_key=config.settings.tenable_secret_key.get_secret_value(),
    )

    page_size = config.tenable.page_size
    max_consec = config.tenable.max_consecutive_fetch_failures

    try:
        consec_failures = 0

        for batch_idx in range(start_batch, total_batches):
            batch = asset_ids[batch_idx * batch_size:(batch_idx + 1) * batch_size]
            batch_ids = set(batch)

            fetched_before_batch = run.findings_fetched or 0
            batch_saved = 0
            batch_fetched = 0
            batch_skipped = 0
            batch_failed = False

            offset = 0
            batch_total: int | None = None
            while True:
                try:
                    page = client.fetch_asset_page(batch, offset=offset, limit=page_size)
                    consec_failures = 0
                except Exception as e:
                    consec_failures += 1
                    batch_failed = True
                    logger.error(
                        "batch_fetch_failed_skipping",
                        error=str(e)[:200],
                        batch_idx=batch_idx,
                        offset=offset,
                        consecutive_failures=consec_failures,
                    )
                    break

                if batch_total is None:
                    batch_total = page.total

                batch_fetched += len(page.findings)

                for finding in page.findings:
                    aid = finding.get("asset_id")
                    if filtered_snapshot and aid not in batch_ids:
                        raise ValueError("Tenable returned a finding outside the requested asset batch")
                    if aid in resource_types:
                        finding["cloud_resource_type"] = resource_types[aid]

                saved, skipped, page_failed = _stage_page(
                    session, run_id, page.findings, config=config)
                batch_saved += saved
                batch_skipped += skipped
                if page_failed:
                    batch_failed = True

                logger.info(
                    "batch_page_progress",
                    run_id=str(run_id),
                    batch_number=batch_idx + 1,
                    total_batches=total_batches,
                    offset=offset,
                    batch_fetched=batch_fetched,
                    batch_expected=batch_total,
                    batch_fetch_pct=(
                        round(100 * min(batch_fetched, batch_total) / batch_total, 1)
                        if batch_total else None
                    ),
                    fetched_total=fetched_before_batch + batch_fetched,
                    page_failed=page_failed,
                )
                offset += page_size
                if offset >= (batch_total or 0) or len(page.findings) == 0:
                    break

            run.last_batch_idx = batch_idx + 1
            run.pages_completed += 1
            run.findings_fetched = (run.findings_fetched or 0) + batch_fetched
            run.findings_skipped = (run.findings_skipped or 0) + batch_skipped
            if batch_failed:
                run.pages_failed = (run.pages_failed or 0) + 1
                _append_error(run, f"batch {batch_idx} (asset_ids {batch[0]}...) had failures")
            session.commit()

            logger.info(
                "batch_committed",
                batch_idx=batch_idx,
                of=total_batches,
                saved_this_batch=batch_saved,
                skipped_this_batch=batch_skipped,
                batch_failed=batch_failed,
                fetched_total=run.findings_fetched,
                skipped_total=run.findings_skipped,
                pages_failed_total=run.pages_failed,
                progress_pct=round(100 * (batch_idx + 1) / max(total_batches, 1), 1),
            )

            if consec_failures >= max_consec:
                logger.error("aborting_after_consecutive_fetch_failures", count=consec_failures)
                return False

        logger.info("batched_fetch_done", run_id=str(run_id))
        return True
    finally:
        client.close()


def _run_streaming_all(session, config, run_id: uuid.UUID, start_offset: int) -> bool:
    """No-tag path: stream all findings (legacy, slow on full datasets).

    Drives pagination MANUALLY so a failed page FETCH (HTTP error after the
    per-request retries are exhausted) is caught, logged, counted, and skipped
    — the offset advances and the pipeline continues to the next page rather
    than crashing. A run of consecutive fetch failures aborts gracefully
    (run stays resumable).
    """
    client = TenableClient(
        config=config.tenable,
        access_key=config.settings.tenable_access_key.get_secret_value(),
        secret_key=config.settings.tenable_secret_key.get_secret_value(),
    )

    page_size = config.tenable.page_size
    max_consec = config.tenable.max_consecutive_fetch_failures

    try:
        offset = start_offset
        total: int | None = None
        consec_failures = 0

        while True:
            try:
                page = client.fetch_page(offset=offset, limit=page_size)
                consec_failures = 0
            except Exception as e:
                consec_failures += 1
                logger.error(
                    "page_fetch_failed_skipping",
                    error=str(e)[:200],
                    offset=offset,
                    consecutive_failures=consec_failures,
                )
                run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
                run.pages_failed = (run.pages_failed or 0) + 1
                run.last_offset = offset + page_size
                _append_error(run, f"fetch failed at offset {offset}: {str(e)[:120]}")
                session.commit()

                if consec_failures >= max_consec:
                    logger.error("aborting_after_consecutive_fetch_failures", count=consec_failures)
                    return False

                offset += page_size
                if total is not None and offset >= total:
                    return True
                continue

            if total is None:
                total = page.total
                run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
                run.total_findings_expected = total
                session.commit()

            saved, skipped, page_failed = _stage_page(session, run_id, page.findings, config=config)

            run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
            run.last_offset = offset + len(page.findings)
            run.pages_completed += 1
            run.findings_fetched = (run.findings_fetched or 0) + len(page.findings)
            run.findings_skipped = (run.findings_skipped or 0) + skipped
            if page_failed:
                run.pages_failed = (run.pages_failed or 0) + 1
                _append_error(run, f"stage failed at offset {offset}")
            session.commit()

            logger.info(
                "page_committed",
                offset=offset,
                next_offset=run.last_offset,
                saved_this_page=saved,
                skipped_this_page=skipped,
                page_failed=page_failed,
                fetched_total=run.findings_fetched,
                skipped_total=run.findings_skipped,
                pages_failed_total=run.pages_failed,
                expected_total=total,
                progress_pct=round(100 * run.findings_fetched / max(total or 1, 1), 1),
            )

            offset += page_size
            if offset >= (total or 0) or len(page.findings) == 0:
                return True
    finally:
        client.close()


def _run_mock(session, config, run_id: uuid.UUID, fixture_path: str) -> None:
    """Mock path: read fixture in one go (no streaming needed)."""
    client = MockTenableClient(fixture_path=fixture_path)
    try:
        raw_findings = client.fetch_findings()
        run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
        run.total_findings_expected = len(raw_findings)
        run.findings_fetched = len(raw_findings)
        session.commit()

        kept = filter_by_tags(raw_findings, config.tenable.tag_filter)
        kept, excluded = filter_untracked_findings(session, run_id, kept, config)
        saved, skipped = ingest_findings(
            kept, run_id, session, tag_filter=None,
            exclude_asset_patterns=None,
        )
        run = session.query(PipelineRun).filter(PipelineRun.id == run_id).first()
        run.findings_skipped = (run.findings_skipped or 0) + skipped
        run.findings_excluded = (run.findings_excluded or 0) + excluded
        session.commit()
    finally:
        client.close()


def _print_summary(run: PipelineRun) -> None:
    """Emit one audit event or the legacy console summary."""
    if asim_enabled():
        counters = (
            "pages_completed", "pages_failed", "last_offset", "last_batch_idx",
            "findings_fetched", "findings_skipped", "findings_excluded", "total_findings_expected",
            "findings_new", "findings_updated", "findings_remediated", "findings_recurred",
            "findings_stale", "jira_tickets_created", "jira_tickets_updated", "jira_tickets_closed",
        )
        log = logger.info if run.status == "SUCCESS" else logger.warning
        log("pipeline_summary", run_id=str(run.id), status=run.status,
            started_at=run.started_at, completed_at=run.completed_at,
            **{field: getattr(run, field) for field in counters})
        return

    duration = ""
    if run.completed_at and run.started_at:
        delta = run.completed_at - run.started_at
        duration = f" ({delta.total_seconds():.1f}s)"

    print("\n" + "=" * 60)
    print(f"  PIPELINE RUN SUMMARY{duration}")
    print("=" * 60)
    print(f"  Run ID:            {run.id}")
    print(f"  Status:            {run.status}")
    print(f"  Pages completed:   {run.pages_completed}")
    print(f"  Pages failed:      {run.pages_failed}")
    print(f"  Last offset:       {run.last_offset}")
    print(f"  Last batch idx:    {run.last_batch_idx}")
    print(f"  Findings fetched:  {run.findings_fetched}")
    print(f"  Findings skipped:  {run.findings_skipped}")
    print(f"  Excluded new:      {run.findings_excluded}")
    print(f"  Expected total:    {run.total_findings_expected}")
    print(f"  New:               {run.findings_new}")
    print(f"  Updated:           {run.findings_updated}")
    print(f"  Remediated:        {run.findings_remediated}")
    print(f"  Recurred:          {run.findings_recurred}")
    print(f"  Stale:             {run.findings_stale}")
    print("-" * 60)
    print(f"  Jira actions:      create={run.jira_tickets_created} "
          f"update={run.jira_tickets_updated} close={run.jira_tickets_closed}")
    if run.errors:
        print(f"  Recent errors:     {len(run.errors)}")
        for err in run.errors[-5:]:
            print(f"    - {err}")
    if run.status == "PARTIAL_FAILURE":
        print(f"  --> Run again (without --start-fresh) to resume from checkpoint.")
    elif run.status == "COMPLETED_WITH_ERRORS":
        print(f"  --> Completed but {run.pages_failed} page(s) failed; missed findings")
        print(f"      will be re-pulled on the next scheduled run.")
    print("=" * 60 + "\n")
