import asyncio
import gzip
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.backoff import Breaker
from backend.cache import Cache
from backend.discovery import EPSS_URL, KEV_FALLBACK_URL, KEV_URL, Discovery, epss_scores
from backend.errors import TooLarge
from backend.main import create_app
from backend.settings import Settings

FIXTURES = Path(__file__).parent / "fixtures"
KEV = (FIXTURES / "kev-excerpt.json").read_bytes()
EPSS = gzip.compress((FIXTURES / "epss-excerpt.csv").read_bytes())
NOW = 1796396400.0  # 2026-12-04 15:00 UTC
DAY = 86400


def run_job(tmp_path, responses, now=NOW):
    requested = []

    async def handler(request):
        requested.append(str(request.url))
        body = responses.get(str(request.url))
        if isinstance(body, int):
            return httpx.Response(body)
        return httpx.Response(200, content=body) if body is not None else httpx.Response(404)

    async def run():
        cache = Cache(tmp_path / "discovery.sqlite3", lambda: now)
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            job = Discovery(cache, client, lambda: now, Breaker(lambda: now, thresholds={"discovery": 1}))
            await job.tick()
            snapshot = job.snapshot()
        cache.close()
        return snapshot

    return asyncio.run(run()), requested


RESPONSES = {KEV_URL: KEV, EPSS_URL: EPSS}


def test_lists_recent_kev_additions_newest_first_with_epss(tmp_path):
    snapshot, requested = run_job(tmp_path, RESPONSES)
    assert KEV_FALLBACK_URL not in requested
    assert snapshot["error"] is None and snapshot["epssDate"] == "2026-12-04" and snapshot["windowDays"] == 14
    # The Synology entry was added on November 18, more than 14 days ago.
    typo3, geoserver = snapshot["candidates"]
    assert typo3 == {
        "id": "CVE-2026-125160",
        "title": "TYPO3 CMS Information Disclosure Vulnerability",
        "added": "2026-11-30",
        "ransomware": False,
        "epss": None,
    }
    assert geoserver["id"] == "CVE-2026-129243" and geoserver["added"] == "2026-11-27"
    assert geoserver["epss"] == {"score": 0.71195, "percentile": 0.99419}


def test_kev_falls_back_to_official_github_mirror(tmp_path):
    for i, primary in enumerate((403, b"<html>blocked</html>", b'{"error": "blocked"}')):
        path = tmp_path / f"case-{i}"
        path.mkdir()
        snapshot, requested = run_job(path, {KEV_URL: primary, KEV_FALLBACK_URL: KEV, EPSS_URL: EPSS})
        assert snapshot["error"] is None
        assert [c["id"] for c in snapshot["candidates"]] == ["CVE-2026-125160", "CVE-2026-129243"]
        assert requested[:2] == [KEV_URL, KEV_FALLBACK_URL]


def test_a_failing_feed_keeps_the_previous_list_and_old_entries_still_leave(tmp_path):
    run_job(tmp_path, RESPONSES)
    snapshot, requested = run_job(tmp_path, {KEV_URL: 503, KEV_FALLBACK_URL: 503}, now=NOW + DAY)
    assert snapshot["error"] and len(snapshot["candidates"]) == 2
    assert EPSS_URL in requested and snapshot["candidates"][1]["epss"]  # a new day; the failure keeps the scores
    # Two weeks after the GeoServer entry, while both KEV endpoints are still unreachable.
    snapshot, _ = run_job(tmp_path, {KEV_URL: 503, KEV_FALLBACK_URL: 503}, now=NOW + 8 * DAY)
    assert [c["id"] for c in snapshot["candidates"]] == ["CVE-2026-125160"]
    assert snapshot["candidates"][0]["epss"] is None


def test_epss_waits_for_a_new_day(tmp_path):
    _, requested = run_job(tmp_path, RESPONSES)
    _, requested = run_job(tmp_path, RESPONSES, now=NOW + 3600)
    assert requested == [KEV_URL]


def test_epss_rejects_unexpected_truncated_or_oversized_files():
    truncated = gzip.compress(b"#model_version:v2025.03.14,score_date:2026-12-04T00:00:00Z\ncve,epss,percentile\n" * 50)
    for data in (gzip.compress(b"cve,score\n"), b"not gzip", truncated[:-8]):
        with pytest.raises(ValueError):
            epss_scores(data, set())
    with pytest.raises(TooLarge):
        epss_scores(gzip.compress(b"0" * (65 * 1024 * 1024)), set())


def test_api_serves_the_list_or_reports_it_disabled(tmp_path):
    settings = Settings(admin_port=None, rate_limit_requests=0)
    with TestClient(create_app(tmp_path / "on.sqlite3", background=False, settings=settings)) as client:
        body = client.get("/api/discovery").json()
        assert body["enabled"] is True and body["candidates"] == [] and body["windowDays"] == 14
    settings = Settings(admin_port=None, discovery_enabled=False)
    with TestClient(create_app(tmp_path / "off.sqlite3", background=False, settings=settings)) as client:
        assert client.get("/api/discovery").json() == {"enabled": False}
        assert client.get("/api/config").json()["discovery"] is False
