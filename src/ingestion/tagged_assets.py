"""Read Tenable asset metadata before requesting findings for the selected assets."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from src.common.config import AppConfig, TenableConfig
from src.common.logging import get_logger
from src.exclusions.policy import utcnow

logger = get_logger("tagged_assets")


class TaggedAssetsError(Exception):
    """Raised when the assets/search call fails."""


class _RateLimitError(Exception):
    """Internal trigger for tenacity retry on 429."""


@dataclass
class InventoryAsset:
    tenable_asset_id: str
    asset_type: str | None
    asset_name: str | None
    cloud_resource_type: str | None
    tags: list[str]


def _cloud_type_key(client):
    """Resolve the property returned for the UI's Cloud Resource Type label."""
    response = client.get("/api/v1/t1/inventory/assets/properties")
    response.raise_for_status()
    for prop in response.json()["data"]:
        key = prop.get("key", "")
        label = (prop.get("readable_name") or "").strip().casefold()
        if key in ("cloud_resource_type", "cloud_resource_types") or label in (
            "cloud resource type",
            "cloud resource types",
        ):
            if isinstance(key, str) and re.fullmatch(r"[a-zA-Z0-9_]+", key):
                logger.info("inventory_cloud_resource_type_property", key=key)
                return key
    logger.warning("inventory_cloud_resource_type_unavailable")
    return None


def _build_advanced_query(tag_names: list[str]) -> str:
    """Build an advanced query string for one or more tag names (OR logic)."""
    parts = [f"Assets HAS tag_names = {json.dumps(tag, ensure_ascii=False)}" for tag in tag_names]
    if len(parts) == 1:
        return parts[0]
    return " OR ".join(f"({p})" for p in parts)


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=2, min=4, max=60),
    retry=retry_if_exception_type(_RateLimitError),
)
def _fetch_assets_page(
    client: httpx.Client,
    config: TenableConfig,
    text_query: str,
    offset: int,
    limit: int,
    properties: str,
) -> dict:
    """Fetch one page of assets matching the advanced query."""
    response = client.post(
        "/api/v1/t1/inventory/assets/search",
        params={
            "offset": offset,
            "limit": limit,
            "extra_properties": properties,
        },
        json={"query": {"mode": "advanced", "text": text_query}} if text_query else {},
    )
    if response.status_code == 429:
        raise _RateLimitError()
    if response.status_code >= 400:
        raise TaggedAssetsError(
            f"assets/search returned {response.status_code}: {response.text[:300]}"
        )
    return response.json()


def fetch_inventory_assets(
    config: TenableConfig,
    access_key: str,
    secret_key: str,
    tag_names: list[str],
    page_size: int = 1000,
    *,
    include_cloud_type: bool = True,
) -> dict[str, InventoryAsset]:
    """An empty tag list selects the whole asset inventory."""
    text_query = _build_advanced_query(tag_names)
    logger.info("tagged_assets_fetch_start", tags=tag_names, query=text_query)

    assets: dict[str, InventoryAsset] = {}
    offset = 0
    total: int | None = None

    with httpx.Client(
        base_url=config.base_url,
        headers={
            "X-ApiKeys": f"accessKey={access_key};secretKey={secret_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        timeout=config.request_timeout_seconds,
    ) as client:
        cloud_key = _cloud_type_key(client) if include_cloud_type else None
        fields = ["asset_id", "asset_name"]
        if tag_names:
            fields.append("tag_names")
        if cloud_key:
            fields.append(cloud_key)
        while True:
            data = _fetch_assets_page(
                client, config, text_query, offset, page_size, ",".join(fields)
            )

            if total is None:
                total = data["pagination"]["total"]
                logger.info("tagged_assets_total", total=total)

            page = data["data"]
            for a in page:
                extra = a.get("extra_properties") or {}
                aid = a.get("id") or a.get("asset_id") or extra.get("asset_id")
                if not aid:
                    raise TaggedAssetsError("Asset search returned a record without an asset ID")
                tags = extra.get("tag_names") or []
                resource_key = cloud_key or "cloud_resource_type"
                resource = extra.get(resource_key) or a.get(resource_key)
                if isinstance(resource, list) and len(resource) == 1:
                    resource = resource[0]
                assets[aid] = InventoryAsset(
                    aid,
                    a.get("asset_class") or extra.get("asset_class"),
                    a.get("name") or extra.get("asset_name"),
                    resource.strip() or None if isinstance(resource, str) else None,
                    tags if isinstance(tags, list) else [],
                )

            logger.info(
                "tagged_assets_page",
                offset=offset,
                fetched=len(page),
                cumulative=len(assets),
                total=total,
            )

            offset += len(page)
            if offset >= total:
                break
            if not page:
                raise TaggedAssetsError("Asset search ended before its reported total")

    logger.info("tagged_assets_fetch_complete", asset_count=len(assets))
    return assets


def select_inventory_assets(config: AppConfig, tag_names: list[str]):
    """Evaluate only active rules whose complete predicate is available on an asset."""
    now = utcnow()
    policy = config.exclusions
    asset_policy = policy.model_copy(update={"rules": policy.asset_rules(now)})
    need_cloud_type = policy.enabled and any(
        c.field == "asset_kind"
        for rule in policy.rules
        if rule.active(now)
        for c in rule.match.all + rule.match.any
    )
    assets = fetch_inventory_assets(
        config.tenable,
        config.settings.tenable_access_key.get_secret_value(),
        config.settings.tenable_secret_key.get_secret_value(),
        tag_names,
        include_cloud_type=need_cloud_type,
    )
    eligible, skipped = [], []
    rule_counts = {}
    for asset in assets.values():
        matches = asset_policy.matching_rules(asset, now)
        if matches:
            skipped.append(asset)
            for rule in matches:
                rule_counts[rule.id] = rule_counts.get(rule.id, 0) + 1
        else:
            eligible.append(asset)

    general = [a for a in assets.values() if (a.asset_type or "").strip().lower() == "general"]
    summary = {
        "matched_assets": len(assets),
        "assets_excluded": len(skipped),
        "assets_to_fetch": len(eligible),
        "rule_counts": rule_counts,
        "general_container_images": sum(
            policy.classification.container(a.asset_type, a.asset_name, a.cloud_resource_type)
            for a in general
        ),
        "general_without_cloud_resource_type": sum(not a.cloud_resource_type for a in general),
    }
    return eligible, skipped, summary


def fetch_tagged_assets_with_tags(
    config: TenableConfig,
    access_key: str,
    secret_key: str,
    tag_names: list[str],
    page_size: int = 1000,
) -> dict[str, list[str]]:
    if not tag_names:
        return {}
    assets = fetch_inventory_assets(
        config, access_key, secret_key, tag_names, page_size, include_cloud_type=False
    )
    return {aid: asset.tags for aid, asset in assets.items()}


def fetch_tagged_asset_ids(
    config: TenableConfig,
    access_key: str,
    secret_key: str,
    tag_names: list[str],
    page_size: int = 1000,
) -> set[str]:
    """Backward-compatible wrapper that returns just the set of asset_ids."""
    return set(
        fetch_tagged_assets_with_tags(config, access_key, secret_key, tag_names, page_size).keys()
    )
