"""Read Tenable asset metadata before requesting findings for the selected assets."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from src.common.config import AppConfig, TenableConfig
from src.common.logging import get_logger
from src.exclusions.policy import utcnow

logger = get_logger("tagged_assets")


class TaggedAssetsError(Exception):
    """Raised when the assets/search call fails or returns an incomplete page."""

    def __init__(self, message, *, status_code=None):
        super().__init__(message)
        self.status_code = status_code


class _RateLimitError(Exception):
    """Internal trigger for tenacity retry on 429."""


@dataclass
class InventoryAsset:
    tenable_asset_id: str
    asset_type: str | None
    asset_name: str | None
    cloud_resource_type: str | None
    tags: list[str]
    resource_id: str | None = None


_CLOUD_TYPE_KEYS = ("cloud_resource_type", "cloud_resource_types", "resource_type")


def _cloud_fields(client):
    """Some tenants publish the field only in the GENERAL property catalogue."""
    id_key = None
    for params in ({}, {"asset_classes": "GENERAL"}):
        response = client.get("/api/v1/t1/inventory/assets/properties", params=params)
        if params and response.status_code in (400, 422):
            break
        response.raise_for_status()
        keys = []
        for prop in response.json()["data"]:
            key = prop.get("key")
            label = (prop.get("readable_name") or "").strip().casefold()
            if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9_]+", key):
                continue
            if key in ("resource_id", "cloud_resource_id") or label == "cloud resource id":
                id_key = key
            if key in _CLOUD_TYPE_KEYS or label in ("cloud resource type", "cloud resource types"):
                keys.append(key)
        if keys:
            logger.info("inventory_cloud_resource_type_property", keys=keys)
            return keys, id_key
    return [], id_key


def _resource_type(asset, extra, keys):
    values = {}
    for key in keys:
        for source in (extra, asset):
            raw = source.get(key)
            for value in raw if isinstance(raw, list) else [raw]:
                if isinstance(value, str) and value.strip():
                    text = value.strip()
                    values[text.casefold()] = text
    return next(iter(values.values())) if len(values) == 1 else None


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
            f"assets/search returned {response.status_code}: {response.text[:300]}",
            status_code=response.status_code,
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
    include_resource_id: bool = False,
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
        cloud_keys, id_key = _cloud_fields(client) if include_cloud_type else ([], None)
        if not include_resource_id:
            id_key = None
        probe_resource_type = include_cloud_type and not cloud_keys
        if probe_resource_type:
            # Tenable documents resource_type as an asset filter. Verify that this
            # tenant also accepts it as an extra property on the actual tagged search.
            cloud_keys = ["resource_type"]
            logger.info("inventory_trying_resource_type_on_search")
        fields = ["asset_id", "asset_name"]
        if tag_names:
            fields.append("tag_names")
        while True:
            try:
                properties = fields + cloud_keys + ([id_key] if id_key else [])
                data = _fetch_assets_page(
                    client, config, text_query, offset, page_size, ",".join(properties)
                )
            except TaggedAssetsError as exc:
                if offset or exc.status_code not in (400, 422):
                    raise
                if id_key:
                    logger.warning("inventory_resource_id_request_rejected", key=id_key)
                    id_key = None
                    continue
                if not probe_resource_type:
                    raise
                logger.warning("inventory_resource_type_request_rejected", status=exc.status_code)
                cloud_keys = []
                probe_resource_type = False
                continue
            resource_keys = tuple(dict.fromkeys((*cloud_keys, *_CLOUD_TYPE_KEYS)))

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
                provider_id = (extra.get(id_key) or a.get(id_key)) if id_key else None
                assets[aid] = InventoryAsset(
                    aid,
                    a.get("asset_class") or extra.get("asset_class"),
                    a.get("name") or extra.get("asset_name"),
                    _resource_type(a, extra, resource_keys),
                    tags if isinstance(tags, list) else [],
                    provider_id if isinstance(provider_id, str) else None,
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


def _identifier_hint(name, registry_patterns):
    """Describe identifier syntax for review; these hints never drive exclusion."""
    name = (name or "").strip()
    arn = re.fullmatch(r"arn:(?:aws|aws-cn|aws-us-gov):([a-z0-9-]+):[^:]*:[0-9]*:(.+)", name)
    if arn:
        if arn[1] == "ecr" and arn[2].startswith("repository/"):
            return "AWS ECR repository ARN"
        if arn[1] == "ec2" and arn[2].startswith("instance/"):
            return "AWS EC2 instance ARN"
        return f"AWS {arn[1]} resource ARN"
    azure = re.fullmatch(
        r"/subscriptions/[0-9a-f-]+/resourcegroups/[^/]+/providers/"
        r"(Microsoft\.[a-z0-9.]+)/([a-z0-9]+)/[^/]+",
        name,
        re.IGNORECASE,
    )
    if azure:
        return f"Azure {azure[1].lower()}/{azure[2].lower()} resource ID"
    host, slash, path = name.partition("/")
    if (
        slash
        and path
        and any(
            host.casefold() == p.casefold().rstrip("/")
            or (p.startswith(".") and p.casefold() in host.casefold())
            for p in registry_patterns
        )
    ):
        if re.fullmatch(r"[^\s@]+@sha256:[0-9a-fA-F]{64}", path):
            return "registry digest reference"
        if re.fullmatch(r"[^\s@:]+:[\w][\w.-]{0,127}", path):
            return "registry tag reference"
        return "registry path"
    return "unresolved"


def select_inventory_assets(config: AppConfig, tag_names: list[str], *, preview=False):
    """Evaluate only active rules whose complete predicate is available on an asset."""
    now = utcnow()
    policy = config.exclusions
    asset_policy = policy.model_copy(update={"rules": policy.asset_rules(now)})
    need_cloud_type = (
        preview
        or policy.enabled
        and any(
            c.field == "asset_kind"
            for rule in policy.rules
            if rule.active(now)
            for c in rule.match.all + rule.match.any
        )
    )
    assets = fetch_inventory_assets(
        config.tenable,
        config.settings.tenable_access_key.get_secret_value(),
        config.settings.tenable_secret_key.get_secret_value(),
        tag_names,
        include_cloud_type=need_cloud_type,
        include_resource_id=preview,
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
    if preview:
        untyped = [a for a in general if not a.cloud_resource_type]
        summary["general_resource_types"] = dict(
            Counter(a.cloud_resource_type.upper() for a in general if a.cloud_resource_type)
        )
        summary["general_untyped_name_hints"] = dict(
            Counter(
                _identifier_hint(a.asset_name, policy.classification.container_name_patterns)
                for a in untyped
            )
        )
        summary["general_untyped_provider_id_hints"] = dict(
            Counter(
                _identifier_hint(a.resource_id, policy.classification.container_name_patterns)
                for a in untyped
            )
        )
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
