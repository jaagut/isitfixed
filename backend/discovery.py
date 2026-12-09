"""Recent additions to the CISA Known Exploited Vulnerabilities catalog, as one shared list for every browser.

Each hour the job reads the KEV catalog and, once a day, the EPSS scores for the listed CVEs. The list is the same for
everyone, so the server learns nothing about who reads it.
"""

import asyncio
import json
import re
import time
import zlib
from datetime import UTC, datetime, timedelta

from .errors import TooLarge, log_failure
from .fetch import MIB, read_limited
from .jobs import HourlyJob

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_FALLBACK_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
KEV_URLS = (KEV_URL, KEV_FALLBACK_URL)
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_LIMIT, EPSS_LIMIT, EPSS_TEXT_LIMIT = 16 * MIB, 16 * MIB, 64 * MIB
DEADLINE = 120
EPSS_RETRY = 6 * 3600
WINDOW_DAYS = 14
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def text(value, limit=200):
    return " ".join(value.split())[:limit] if isinstance(value, str) else ""


def kev_entries(doc, since):
    """KEV entries added on or after the date ``since``, newest first."""
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise ValueError("Unexpected KEV format")
    result = []
    for item in doc["vulnerabilities"]:
        if not isinstance(item, dict):
            continue
        cve, added = item.get("cveID"), str(item.get("dateAdded"))[:10]
        if not isinstance(cve, str) or not CVE_ID.fullmatch(cve) or not DATE.fullmatch(added) or added < since:
            continue
        result.append(
            {
                "id": cve,
                "title": text(item.get("vulnerabilityName")),
                "added": added,
                "ransomware": item.get("knownRansomwareCampaignUse") == "Known",
            }
        )
    return sorted(result, key=lambda e: (e["added"], e["id"]), reverse=True)


def epss_scores(data, wanted):
    """``(score date, {cve: [epss, percentile]})`` for the ``wanted`` CVEs from the gzip-compressed EPSS CSV."""
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        raw = inflater.decompress(data, EPSS_TEXT_LIMIT)
    except zlib.error as error:
        raise ValueError("EPSS file is not gzip-compressed") from error
    if inflater.unconsumed_tail:
        raise TooLarge()
    if not inflater.eof:
        raise ValueError("EPSS file is truncated")
    lines = raw.decode("ascii", errors="replace").splitlines()
    header = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", lines[0] if lines else "")
    if not header or len(lines) < 2 or lines[1].strip() != "cve,epss,percentile":
        raise ValueError("Unexpected EPSS format")
    scores = {}
    for line in lines[2:]:
        cve, _, rest = line.partition(",")
        if cve in wanted:
            score, _, percentile = rest.partition(",")
            try:
                scores[cve] = [float(score), float(percentile)]
            except ValueError:
                continue
    return header[1], scores


class Discovery(HourlyJob):
    name = "discovery"
    step_deadline = DEADLINE + 30  # one download plus parsing

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.data = self.cache.get_meta("discovery", {})

    async def download(self, url, limit):
        self.beat = time.monotonic()
        return await read_limited(self.client, url, limit=limit, deadline=DEADLINE)

    async def fetch_kev(self, since):
        last_error = None
        for url in KEV_URLS:
            try:
                return kev_entries(json.loads(await self.download(url, KEV_LIMIT)), since)
            except Exception as error:  # noqa: BLE001 - try the official mirror before failing
                last_error = error
        raise last_error

    async def run(self):
        now = self.clock()
        today = datetime.fromtimestamp(now, UTC).date()
        since = (today - timedelta(days=WINDOW_DAYS)).isoformat()
        data, failure = self.data, None

        def failed(part, error):
            nonlocal failure
            log_failure(f"{self.name} ({part})", error)
            failure = failure or error

        try:
            data["kev"] = await self.fetch_kev(since)
        except Exception as error:  # noqa: BLE001 - keep the previous list
            failed("KEV", error)
        # Also while CISA is unreachable, so that old additions still leave the list.
        data["kev"] = [e for e in data.get("kev", []) if e["added"] >= since]

        # EPSS publishes once a day: fetch until today's scores are in, at most every few hours.
        if data.get("epssDate") != today.isoformat() and now - data.get("epssTried", 0) >= EPSS_RETRY:
            data["epssTried"] = now
            try:
                payload = await self.download(EPSS_URL, EPSS_LIMIT)
                wanted = {e["id"] for e in data["kev"]}
                data["epssDate"], data["epss"] = await asyncio.to_thread(epss_scores, payload, wanted)
            except Exception as error:  # noqa: BLE001 - keep the previous scores
                failed("EPSS", error)
        self.cache.set_meta("discovery", data)
        if failure:
            raise failure

    def snapshot(self):
        data, epss = self.data, self.data.get("epss", {})
        candidates = [
            {**e, "epss": {"score": epss[e["id"]][0], "percentile": epss[e["id"]][1]} if e["id"] in epss else None}
            for e in data.get("kev", [])
        ]
        return {
            "enabled": True,
            "candidates": candidates,
            "epssDate": data.get("epssDate"),
            "windowDays": WINDOW_DAYS,
            **self.status(),
        }
