#!/usr/bin/env python3
"""Compare Tenable Inventory field sets on the same page of tagged findings."""

import argparse
import sys
from collections import Counter
from pathlib import Path
from statistics import median
from time import perf_counter

import httpx

if __name__ == "__main__" and __file__ != "<stdin>":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.common.config import AppConfig
from src.ingestion.tagged_assets import _build_advanced_query
from src.ingestion.tenable_client import TenableClient


def response_rows(response):
    response.raise_for_status()
    data = response.json()
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Expected a Tenable search response containing a data array of records.")
    return rows


def benchmark(client, config, tag, limit, offset, rounds):
    # Resolve one asset batch once. Measuring tag discovery would obscure field costs.
    response = client.post(
        "/api/v1/t1/inventory/assets/search",
        params={"offset": 0, "limit": 500, "extra_properties": "asset_id"},
        json={"query": {"mode": "advanced", "text": _build_advanced_query([tag])}},
    )
    assets = response_rows(response)
    ids = [
        row.get("id") or row.get("asset_id") or (row.get("extra_properties") or {}).get("asset_id")
        for row in assets
    ]
    if not ids or not all(ids):
        raise ValueError("No usable asset batch found. Check the exact Tenable tag.")
    asset_ids = sorted(set(ids))
    body = {
        "query": {"mode": "simple", "text": ""},
        "filters": [{"property": "asset_id", "operator": "=", "value": asset_ids}],
    }

    details = ["finding_description", "detection_output"]
    configured = [field.strip() for field in config.extra_properties.split(",")]
    base = [field for field in configured if field and field not in details]
    variants = [
        ("baseline", base),
        ("description", base + details[:1]),
        ("description+output", base + details),
    ]
    reference_ids = None
    solution_rows = None
    measurements = {label: [] for label, _ in variants}
    print(f"Sampling up to {limit} findings at offset {offset} across {len(asset_ids)} assets.")
    for index in range(rounds):
        # Each variant occupies each position once over three rounds.
        start = index % len(variants)
        for label, fields in variants[start:] + variants[:start]:
            print(f"Round {index + 1}/{rounds}  {label}", flush=True)
            before = perf_counter()
            response = client.post(
                config.findings_endpoint,
                json=body,
                params={"offset": offset, "limit": limit, "extra_properties": ",".join(fields)},
            )
            received = perf_counter()
            rows = response_rows(response)
            parsed = perf_counter()
            if not rows:
                raise ValueError("Empty findings page. Try a different tag or a smaller offset.")
            finding_ids = Counter(row.get("id") for row in rows)
            if any(not fid for fid in finding_ids):
                raise ValueError("Missing finding ID. Cannot compare the samples.")
            if reference_ids is not None and finding_ids != reference_ids:
                raise ValueError(
                    "Tenable returned different findings. Discard this comparison and retry."
                )
            reference_ids = finding_ids
            populated = Counter()
            for row in rows:
                extra = row.get("extra_properties") or {}
                for field in details:
                    if extra.get(field, row.get(field)):
                        populated[field] += 1
                solution = extra.get("finding_solution", row.get("finding_solution"))
                if isinstance(solution, str) and solution.strip():
                    populated["finding_solution"] += 1
            if label == "description+output" and "finding_solution" in fields:
                solution_rows = populated["finding_solution"]
            measurements[label].append(
                {
                    "http_s": received - before,
                    "parse_ms": (parsed - received) * 1000,
                    "wire_kib": response.num_bytes_downloaded / 1024,
                    "json_kib": len(response.content) / 1024,
                    "desc_rows": populated[details[0]],
                    "output_rows": populated[details[1]],
                }
            )

    count = sum(reference_ids.values())
    if solution_rows is None:
        print("finding_solution was absent from the configured request fields.")
    else:
        print(f"finding_solution on the last description+output request: "
              f"{solution_rows}/{count} findings ({100 * solution_rows / count:.1f}%)")
    print(f"Compared the same {count} findings. Medians over {rounds} round(s):")
    print(
        f"{'fields':<19} {'HTTP s':>8} {'parse ms':>9} {'wire KiB':>10} {'JSON KiB':>10}"
        f" {'desc rows':>10} {'output rows':>12}"
    )
    for label, samples in measurements.items():
        values = {key: median(sample[key] for sample in samples) for key in samples[0]}
        print(
            f"{label:<19} {values['http_s']:8.3f} {values['parse_ms']:9.1f}"
            f" {values['wire_kib']:10.1f} {values['json_kib']:10.1f}"
            f" {values['desc_rows']:10g} {values['output_rows']:12g}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="Exact Tenable asset tag")
    parser.add_argument("--limit", type=int, default=100, help="Findings per request (default 100)")
    parser.add_argument(
        "--offset", type=int, default=0, help="Finding offset within the sampled asset batch"
    )
    parser.add_argument("--rounds", type=int, default=3, help="Requests per field set (default 3)")
    args = parser.parse_args()
    if (
        not args.tag.strip()
        or args.offset < 0
        or not 1 <= args.limit <= 10000
        or not 1 <= args.rounds <= 9
    ):
        parser.error("Supply a non-blank tag, offset >= 0, limit 1–10000 and rounds 1–9.")

    config = AppConfig()
    access = config.settings.tenable_access_key.get_secret_value()
    secret = config.settings.tenable_secret_key.get_secret_value()
    if not access or not secret:
        parser.error("Set TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY in the worker environment.")
    tenable = TenableClient(config=config.tenable, access_key=access, secret_key=secret)
    try:
        benchmark(
            tenable.http_client,
            config.tenable,
            args.tag.strip(),
            args.limit,
            args.offset,
            args.rounds,
        )
    except httpx.HTTPStatusError as exc:
        parser.exit(1, f"Tenable returned HTTP {exc.response.status_code}. Comparison stopped.\n")
    except httpx.RequestError as exc:
        parser.exit(1, f"Tenable request failed ({type(exc).__name__}). Comparison stopped.\n")
    except ValueError as exc:
        parser.exit(1, f"{exc}\n")
    finally:
        tenable.close()


if __name__ == "__main__":
    main()
