import gzip
import json

import httpx
import pytest

from scripts.benchmark_finding_fields import benchmark
from src.common.config import TenableConfig


def test_compares_same_page_rotates_order_and_measures_compressed_bodies(capsys):
    config = TenableConfig()
    fields_seen = []
    sizes = {}

    def handler(request):
        body = json.loads(request.content)
        if request.url.path.endswith("/assets/search"):
            assert body["query"]["text"] == 'Assets HAS tag_names = "Service-A"'
            return httpx.Response(200, json={"data": [{"id": "asset1"}]})
        assert request.url.path == config.findings_endpoint
        assert body["filters"] == [{"property": "asset_id", "operator": "=", "value": ["asset1"]}]
        assert request.url.params["offset"] == "7" and request.url.params["limit"] == "100"
        fields = request.url.params["extra_properties"].split(",")
        assert "finding_solution" in fields
        extra = {}
        for field in ["finding_description", "detection_output"]:
            if field in fields:
                extra[field] = "PRIVATE_EVIDENCE" * 100
        fields_seen.append(len(extra))
        raw = json.dumps({"data": [
            {"id": "private-id", "extra_properties": {**extra, "finding_solution": "PRIVATE_FIX"}},
            {"id": "empty", "extra_properties": {"finding_solution": "  \n"}},
            {"id": "missing"},
        ]}).encode()
        compressed = gzip.compress(raw)
        sizes[len(extra)] = (len(compressed), len(raw))
        return httpx.Response(
            200, stream=httpx.ByteStream(compressed), headers={"Content-Encoding": "gzip"}
        )

    with httpx.Client(base_url=config.base_url, transport=httpx.MockTransport(handler)) as client:
        benchmark(client, config, "Service-A", limit=100, offset=7, rounds=3)

    assert fields_seen == [0, 1, 2, 1, 2, 0, 2, 0, 1]
    output = capsys.readouterr().out
    assert "finding_solution on the last description+output request: 1/3 findings (33.3%)" in output
    assert "PRIVATE_FIX" not in output
    assert "PRIVATE_EVIDENCE" not in output and "private-id" not in output
    for n, row in enumerate(output.splitlines()[-3:]):
        wire, decoded = sizes[n]
        assert row.split()[3:] == [
            f"{wire / 1024:.1f}",
            f"{decoded / 1024:.1f}",
            str(int(n >= 1)),
            str(int(n == 2)),
        ]


@pytest.mark.parametrize(
    "second_page,error",
    [
        ({"data": [{"id": "different-id"}]}, "different findings"),
        ({"data": []}, "Empty findings page"),
        ({"data": [{}]}, "Missing finding ID"),
    ],
)
def test_incomparable_samples_do_not_produce_a_summary(second_page, error, capsys):
    responses = iter([{"data": [{"id": "asset1"}]}, {"data": [{"id": "id1"}]}, second_page])
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json=next(responses)))
    config = TenableConfig()
    with httpx.Client(base_url=config.base_url, transport=transport) as client:
        with pytest.raises(ValueError, match=error):
            benchmark(client, config, "Service-A", limit=10, offset=0, rounds=1)
    assert "Medians" not in capsys.readouterr().out
