"""Inventory detail persistence and propagation to reports and Jira."""

import csv
import importlib.util
import io
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.orm import Session

from src.common.models import CveDetails, Finding, FindingStaging, JiraActionQueue
from src.exclusions.policy import ExclusionPolicy
from src.ingestion.tenable_ingestion import normalise_finding
from src.integration.jira_sync import sync_jira
from src.integration.payloads import issue_fields
from src.integration.preview import preview_routes
from src.reconciliation.reconciler import reconcile
from src.reporting.csv_reports import _format_description, report_findings
from tests.jira_helpers import NOW, JiraServer, config_for_teams, seed_finding, seed_run


def raw_finding(**extra):
    return {
        "id": "was-inventory-finding", "asset_id": "web-asset",
        "name": "Example WAS finding", "state": "ACTIVE", "severity": "HIGH",
        "extra_properties": {
            "sensor_type": "WAS", "asset_class": "webApplication",
            "asset_name": "test.example", "finding_vpr_score": 7.5,
            "finding_description": "The application exposes a test weakness.",
            "finding_solution": "Apply the documented configuration change.",
            "detection_output": "GET /example\nThe scanner observed the test condition.",
            **extra,
        },
    }


def stage_and_reconcile(session, config, raw):
    session.query(FindingStaging).delete()
    run_id = uuid.uuid4()
    session.add(normalise_finding(raw, run_id))
    session.commit()
    reconcile(session, config, run_id)
    session.commit()
    session.expire_all()
    return session.query(Finding).filter_by(tenable_finding_id=raw["id"]).one()


@pytest.mark.parametrize("team_id", ["team-platform", "team-api"])
def test_persisted_details_reach_csv_and_cloud_or_dc_payload(db_session, app_config, team_id):
    raw = raw_finding()
    finding = stage_and_reconcile(db_session, app_config, raw)
    assert finding.source_description == raw["extra_properties"]["finding_description"]
    assert finding.detection_output == raw["extra_properties"]["detection_output"]
    row = next(csv.DictReader(io.StringIO(report_findings(db_session))))
    assert finding.source_description in row["description"]
    assert finding.solution in row["solution"]
    assert row["detection_output"] == finding.detection_output

    config = config_for_teams()
    destination = config.jira.teams[team_id].jira
    fields = issue_fields(finding, destination, config.jira.instances[destination.instance])
    description = fields["description"]
    text = json.dumps(description) if isinstance(description, dict) else description
    assert finding.source_description in text
    assert finding.solution in text
    assert "Detection evidence (Tenable)" in text
    assert "The scanner observed the test condition." in text


@pytest.mark.parametrize("missing", [None, "", "  ", {}, []])
def test_partial_observation_preserves_previous_details(db_session, app_config, missing):
    finding = stage_and_reconcile(db_session, app_config, raw_finding())
    original = (finding.source_description, finding.detection_output, finding.solution)
    finding = stage_and_reconcile(db_session, app_config, raw_finding(
        finding_description=missing, detection_output=missing, finding_solution=None,
    ))
    assert (finding.source_description, finding.detection_output, finding.solution) == original


@pytest.mark.parametrize("field", ["finding_description", "detection_output", "finding_solution"])
def test_detail_only_change_wakes_ticket_delivery_once(db_session, app_config, field):
    finding = stage_and_reconcile(db_session, app_config, raw_finding())
    old_rating, old_sla = finding.risk_rating, finding.sla_status
    finding.jira_ticket_key = "PLAT-1"
    finding.jira_sync_status = "SYNCED"
    finding.jira_next_sync_at = datetime.now() + timedelta(hours=1)
    db_session.query(JiraActionQueue).delete()
    db_session.commit()
    raw = raw_finding(**{field: "Updated scanner content"})
    finding = stage_and_reconcile(db_session, app_config, raw)
    assert (finding.risk_rating, finding.sla_status) == (old_rating, old_sla)
    assert finding.jira_next_sync_at is None
    action = db_session.query(JiraActionQueue).one()
    assert action.action == "UPDATE"
    assert action.payload["details_changed"] is True
    db_session.query(JiraActionQueue).delete()
    db_session.commit()
    stage_and_reconcile(db_session, app_config, raw)
    assert db_session.query(JiraActionQueue).count() == 0


def test_paused_findings_keep_details_without_ticket_updates(db_session, app_config):
    finding = stage_and_reconcile(db_session, app_config, raw_finding())
    finding.jira_ticket_key = "PLAT-1"
    db_session.query(JiraActionQueue).delete()
    db_session.commit()
    app_config.exclusions = ExclusionPolicy.model_validate({"rules": [{
        "id": "pause-was", "owner": "test", "reason": "Test pause",
        "match": {"all": [{"field": "source", "value": "WAS"}]},
    }]})
    finding = stage_and_reconcile(db_session, app_config, raw_finding(
        finding_description="Updated while paused",
    ))
    assert finding.processing_status == "PAUSED"
    assert finding.source_description == "Updated while paused"
    assert db_session.query(JiraActionQueue).count() == 0


def test_source_description_precedes_nvd_and_missing_source_falls_back():
    finding = Finding(title="Test", severity="HIGH", source_description="Scanner description")
    cve = CveDetails(description="NVD fallback")
    assert "Scanner description" in _format_description(finding, cve)
    assert "NVD fallback" not in _format_description(finding, cve)
    finding.source_description = None
    assert "NVD fallback" in _format_description(finding, cve)


@pytest.mark.parametrize("team_id", ["team-platform", "team-api"])
def test_large_evidence_is_preserved_in_database_csv_and_jira(db_session, app_config, team_id):
    output = "E" * 9000 + "END_OF_FULL_EVIDENCE"
    finding = stage_and_reconcile(db_session, app_config, raw_finding(detection_output=output))
    config = config_for_teams()
    destination = config.jira.teams[team_id].jira
    description = issue_fields(finding, destination, config.jira.instances[destination.instance])["description"]
    text = json.dumps(description) if isinstance(description, dict) else description
    assert output in text
    assert "Detection output truncated" not in text
    row = next(csv.DictReader(io.StringIO(report_findings(db_session))))
    assert finding.detection_output == row["detection_output"] == output


def test_enrichment_updates_existing_jira_ticket_without_duplicate(db_engine, monkeypatch):
    monkeypatch.setenv("TEST_JIRA_TOKEN", "test-token")
    config, server = config_for_teams(), JiraServer()
    with Session(db_engine) as session:
        run_id = seed_run(session)
        finding_id = seed_finding(session, run_id, source="WAS")
        assert sync_jira(db_engine, config, client_factory=server.factory, now=NOW)["created"] == 1
        session.expire_all()
        finding = session.get(Finding, finding_id)
        original_key = finding.jira_ticket_key
        raw = raw_finding()
        raw["id"] = finding.tenable_finding_id
        session.add(normalise_finding(raw, run_id))
        session.commit()
        reconcile(session, config, run_id)
        session.commit()
        assert finding.jira_next_sync_at is None
        sync_jira(db_engine, config, client_factory=server.factory, now=NOW + timedelta(seconds=1))
        session.expire_all()
        assert finding.jira_ticket_key == original_key
        assert len(server.creates) == 1
        updates = [r for r in server.requests if r.method == "PUT"]
        assert len(updates) == 1
        assert "The application exposes a test weakness." in updates[0].content.decode()
        assert "Detection evidence (Tenable)" in updates[0].content.decode()


def test_migration_adds_nullable_fields_and_preserves_rows():
    path = Path(__file__).parents[2] / "db/migrations/versions/010_finding_details.py"
    spec = importlib.util.spec_from_file_location("finding_details_migration", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    # Use a minimal pre-upgrade schema to test the actual migration operations.
    engine = sa.create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        for table in ("findings", "findings_staging"):
            connection.execute(sa.text(f"CREATE TABLE {table} (id INTEGER PRIMARY KEY)"))
            connection.execute(sa.text(f"INSERT INTO {table} (id) VALUES (1)"))
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
            for table in ("findings", "findings_staging"):
                row = connection.execute(sa.text(
                    f"SELECT id, source_description, detection_output FROM {table}"
                )).one()
                assert tuple(row) == (1, None, None)
            migration.downgrade()
        assert [c["name"] for c in sa.inspect(connection).get_columns("findings")] == ["id"]
    engine.dispose()


def test_targeted_was_sync_does_not_deliver_other_findings(db_engine, monkeypatch):
    monkeypatch.setenv("TEST_JIRA_TOKEN", "test-token")
    config, server = config_for_teams(), JiraServer()
    with Session(db_engine) as session:
        run_id = seed_run(session)
        other_id = seed_finding(session, run_id, source="CS:AC_AWS", risk_score=0.99)
        was_id = seed_finding(session, run_id, source="WAS", risk_score=0.5,
                              source_description="WAS description", detection_output="WAS evidence")
        preview = preview_routes(session, config, source="WAS")
        assert [r["finding_id"] for r in preview] == [str(was_id)]
        assert preview[0]["source"] == "WAS"
        assert preview[0]["action"] == "CREATE"
        assert session.get(Finding, was_id).jira_team_id is None
        selected = preview_routes(session, config, finding_id=was_id)
        assert len(selected) == 1
        result = sync_jira(db_engine, config, client_factory=server.factory,
                           now=NOW, finding_id=was_id)
        assert result["checked"] == result["created"] == 1
        session.expire_all()
        assert session.get(Finding, was_id).jira_ticket_key
        assert session.get(Finding, other_id).jira_ticket_key is None
        assert session.get(Finding, other_id).jira_last_checked_at is None


@pytest.mark.parametrize("restriction", ["budget", "risk", "pause", "failed", "deferred", "disabled"])
def test_targeted_sync_keeps_delivery_guards(db_engine, monkeypatch, restriction):
    monkeypatch.setenv("TEST_JIRA_TOKEN", "test-token")
    config, server = config_for_teams(), JiraServer()
    with Session(db_engine) as session:
        run_id = seed_run(session)
        finding_id = seed_finding(session, run_id, source="WAS")
        finding = session.get(Finding, finding_id)
        if restriction == "budget":
            config.jira.teams["team-platform"].ticketing.max_creates_per_run = 0
        elif restriction == "risk":
            finding.risk_rating = "LOW"
        elif restriction == "pause":
            config.exclusions = ExclusionPolicy.model_validate({"rules": [{
                "id": "pause-was", "owner": "test", "reason": "Test pause",
                "match": {"all": [{"field": "source", "value": "WAS"}]},
            }]})
        elif restriction == "failed":
            finding.jira_sync_status = "FAILED"
        elif restriction == "deferred":
            finding.jira_next_sync_at = NOW + timedelta(hours=1)
        else:
            config.jira.enabled = False
        session.commit()
        result = sync_jira(db_engine, config, client_factory=server.factory,
                           now=NOW, finding_id=finding_id)
        assert not server.creates
        if restriction in ("failed", "deferred"):
            assert result["checked"] == 0
            assert not server.requests
        elif restriction == "disabled":
            assert result["skipped"] is True
        else:
            assert result[{"budget": "capped", "risk": "ineligible", "pause": "paused"}[restriction]] == 1


def test_unknown_target_is_reported_without_jira_calls(db_engine):
    config, server = config_for_teams(), JiraServer()
    unknown_id = uuid.uuid4()
    with Session(db_engine) as session:
        seed_run(session)
        with pytest.raises(ValueError, match="unknown middleware finding ID"):
            preview_routes(session, config, finding_id=unknown_id)
    with pytest.raises(ValueError, match="unknown middleware finding ID"):
        sync_jira(db_engine, config, client_factory=server.factory,
                  now=NOW, finding_id=unknown_id)
    assert not server.requests
