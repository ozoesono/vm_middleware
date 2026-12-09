import json
import uuid
from datetime import datetime

import httpx
import pytest
import respx

from src.common.models import Finding, FindingStaging, JiraActionQueue, PipelineRun
from src.exclusions.service import refresh_exclusions
from src.ingestion.tagged_assets import select_inventory_assets
from src.pipeline import _run_streaming, _setup_or_resume_run
from src.reconciliation.reconciler import reconcile
from tests.jira_helpers import seed_finding


def inventory(config, rows, *, expose_type=True):
    base = config.tenable.base_url + "/api/v1/t1/inventory"
    catalog = respx.get(base + "/assets/properties").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [{"key": "cloud_kind", "readable_name": "Cloud Resource Type"}]
                if expose_type
                else []
            },
        )
    )
    assets = respx.post(base + "/assets/search").mock(
        return_value=httpx.Response(200, json={"data": rows, "pagination": {"total": len(rows)}})
    )
    return catalog, assets


@pytest.mark.parametrize("tags", [None, ["Service-LITE"]])
@respx.mock
def test_excluded_assets_never_fetched_even_if_tracked(db_session, app_config, run_id, tags):
    app_config.tenable.tag_filter = tags
    last_run, last_seen = uuid.uuid4(), datetime(2020, 1, 1)
    old_id = seed_finding(
        db_session,
        last_run,
        tenable_asset_id="image",
        asset_type="GENERAL",
        last_seen=last_seen,
        jira_ticket_key="LITE-1",
    )
    db_session.add(PipelineRun(id=run_id))
    db_session.commit()
    _, assets = inventory(
        app_config,
        [
            {
                "id": "image",
                "asset_class": "GENERAL",
                "extra_properties": {"cloud_kind": ["CONTAINERIMAGE"]},
            },
            {"id": "container", "asset_class": "CONTAINER"},
            {"id": "generic", "asset_class": "GENERAL"},
            {"id": "host", "asset_class": "DEVICE", "extra_properties": {"cloud_kind": "INSTANCE"}},
        ],
    )
    findings = respx.post(app_config.tenable.base_url + app_config.tenable.findings_endpoint).mock(
        return_value=httpx.Response(
            200,
            json={
                "pagination": {"total": 1},
                "data": [
                    {
                        "id": "host-finding",
                        "asset_id": "host",
                        "extra_properties": {"asset_class": "DEVICE"},
                    }
                ],
            },
        )
    )
    assert _run_streaming(db_session, app_config, run_id, 0)
    assert "cloud_kind" in assets.calls.last.request.url.params["extra_properties"].split(",")
    assert bool(json.loads(assets.calls.last.request.content).get("query")) == bool(tags)
    assert findings.call_count == 1
    assert json.loads(findings.calls.last.request.content)["filters"][0]["value"] == [
        "generic",
        "host",
    ]
    snapshot = db_session.get(PipelineRun, run_id).asset_ids_for_run
    assert snapshot["ids"] == ["generic", "host"] and snapshot["assets_excluded"] == 2
    assert db_session.query(FindingStaging).one().cloud_resource_type == "INSTANCE"
    # A restart reuses the frozen scope and starts after the committed batch.
    assert _run_streaming(db_session, app_config, run_id, 0)
    assert findings.call_count == assets.call_count == 1
    reconcile(db_session, app_config, run_id)
    historical = db_session.get(Finding, old_id)
    assert historical.asset_type == "GENERAL" and historical.cloud_resource_type == "CONTAINERIMAGE"
    assert historical.last_seen == last_seen and historical.last_run_id == last_run
    assert historical.state == "OPEN" and historical.jira_ticket_key == "LITE-1"
    assert not db_session.query(JiraActionQueue).filter_by(finding_id=old_id).count()
    assert (
        db_session.query(Finding).filter(app_config.exclusions.sql(Finding, "sqlite")).one().id
        == old_id
    )
    refresh_exclusions(db_session, app_config)
    assert historical.processing_status == "PAUSED"


@respx.mock
def test_all_assets_skipped_is_empty_scope_not_full_scan(db_session, app_config, run_id):
    db_session.add(PipelineRun(id=run_id))
    db_session.commit()
    inventory(
        app_config,
        [
            {
                "id": "image",
                "asset_class": "GENERAL",
                "extra_properties": {"cloud_kind": " containerImage "},
            }
        ],
    )
    assert _run_streaming(db_session, app_config, run_id, 0)
    assert db_session.get(PipelineRun, run_id).asset_ids_for_run["ids"] == []
    assert len(respx.calls) == 2  # catalog and asset page, zero findings calls


@respx.mock
def test_missing_cloud_property_and_disabled_exclusions(app_config):
    catalog, _ = inventory(
        app_config,
        [{"id": "other", "asset_class": "GENERAL"}, {"id": "image", "asset_class": "CONTAINER"}],
        expose_type=False,
    )
    eligible, skipped, summary = select_inventory_assets(app_config, ["Service-LITE"])
    assert [a.tenable_asset_id for a in eligible] == ["other"]
    assert [a.tenable_asset_id for a in skipped] == ["image"]
    assert summary["general_without_cloud_resource_type"] == 1
    app_config.exclusions.enabled = False
    eligible, skipped, _ = select_inventory_assets(app_config, ["Service-LITE"])
    assert len(eligible) == 2 and not skipped
    assert catalog.call_count == 2  # default and GENERAL catalogues; disabled run did neither


@pytest.mark.parametrize("published_in", ["global", "GENERAL", "neither"])
@respx.mock
def test_preview_finds_documented_resource_type_and_keeps_name_hints_separate(
    app_config, published_in
):
    url = app_config.tenable.base_url + "/api/v1/t1/inventory/assets"

    def properties(request):
        scope = request.url.params.get("asset_classes", "global")
        fields = [{"key": "resource_id", "readable_name": "Cloud Resource ID"}]
        if scope == published_in:
            fields.append({"key": "resource_type", "readable_name": "Resource Type"})
        return httpx.Response(200, json={"data": fields})

    catalog = respx.get(url + "/properties").mock(side_effect=properties)
    rows = [
        {
            "id": "image",
            "asset_class": "GENERAL",
            "extra_properties": {"resource_type": ["CONTAINERIMAGE"]},
        },
        {"id": "server", "asset_class": "GENERAL", "resource_type": "INSTANCE"},
        {"id": "tag", "asset_class": "GENERAL", "name": "ghcr.io/org/app:v2"},
        {"id": "digest", "asset_class": "GENERAL", "name": "docker.io/a/b@sha256:" + "a" * 64},
        {
            "id": "repo",
            "asset_class": "GENERAL",
            "name": "arn:aws:ecr:eu-west-2:123456789012:repository/foo",
        },
        {
            "id": "other",
            "asset_class": "GENERAL",
            "name": "db-prod",
            "extra_properties": {
                "resource_id": "arn:aws:ec2:eu-west-2:123456789012:instance/i-1234"
            },
        },
        {
            "id": "ambiguous",
            "asset_class": "GENERAL",
            "resource_type": ["INSTANCE", "CONTAINERIMAGE"],
        },
    ]
    search = respx.post(url + "/search").mock(
        return_value=httpx.Response(200, json={"data": rows, "pagination": {"total": len(rows)}})
    )
    eligible, skipped, result = select_inventory_assets(app_config, ["Service-LITE"], preview=True)
    assert catalog.call_count == (1 if published_in == "global" else 2)
    assert "resource_type" in search.calls.last.request.url.params["extra_properties"].split(",")
    assert "resource_id" in search.calls.last.request.url.params["extra_properties"].split(",")
    assert [a.tenable_asset_id for a in skipped] == ["image"] and len(eligible) == 6
    assert result["general_resource_types"] == {"INSTANCE": 1, "CONTAINERIMAGE": 1}
    assert result["general_untyped_name_hints"] == {
        "registry tag reference": 1,
        "registry digest reference": 1,
        "AWS ECR repository ARN": 1,
        "unresolved": 2,
    }
    assert result["general_without_cloud_resource_type"] == 5
    assert result["general_untyped_provider_id_hints"] == {
        "AWS EC2 instance ARN": 1,
        "unresolved": 4,
    }


@respx.mock
def test_unsupported_extra_property_retries_same_scope_and_preserves_unknown_assets(app_config):
    url = app_config.tenable.base_url + "/api/v1/t1/inventory/assets"
    respx.get(url + "/properties").mock(return_value=httpx.Response(200, json={"data": []}))
    route = respx.post(url + "/search").mock(
        side_effect=[
            httpx.Response(400),
            httpx.Response(
                200,
                json={
                    "pagination": {"total": 1},
                    "data": [{"id": "a", "asset_class": "GENERAL"}],
                },
            ),
        ]
    )
    eligible, skipped, result = select_inventory_assets(app_config, ["Service-LITE"], preview=True)
    first, second = [call.request for call in route.calls]
    assert first.content == second.content
    assert second.url.params["extra_properties"] == "asset_id,asset_name,tag_names"
    assert len(eligible) == 1 and not skipped
    assert result["general_without_cloud_resource_type"] == 1


def test_old_unfiltered_checkpoint_starts_fresh_with_asset_exclusions(
    db_session, app_config, run_id
):
    db_session.add(PipelineRun(id=run_id, status="PARTIAL_FAILURE", last_offset=10000))
    db_session.commit()
    new_id, offset, resumed = _setup_or_resume_run(db_session, app_config)
    assert new_id != run_id and offset == 0 and not resumed
