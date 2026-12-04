"""Fetch official sources and normalize them to the browser's evidence schema."""

import asyncio
import hashlib
import json
import logging
import re
import sys
import tempfile
import time
from pathlib import Path

import httpx

from .errors import NotModified, NotPublished, TooLarge, describe
from .feedindex import alpine_index, arch_index, debian_advisory_index, debian_index
from .fetch import MIB, Budget, Validator, download_to, read_limited

__all__ = ["DEADLINES", "FAMILIES", "HOUR", "PRODUCTS", "NotPublished", "Providers", "describe"]

HOUR = 3600
logger = logging.getLogger("isitfixed.providers")
# Per-CVE documents should answer quickly; bulk feeds are large shared downloads.
DEADLINES = {
    **dict.fromkeys(("record", "rhel", "sles", "ubuntu", "oracle", "rocky"), 30),
    **dict.fromkeys(("debian", "alpine", "arch", "alma"), 150),
}
# Per-CVE documents that answer conditional requests, and the validator kept for each (Red Hat and Oracle ignore
# If-None-Match; Rocky's API and Ubuntu send no validators).
VALIDATORS = {"record": "etag", "rhel": "last-modified", "sles": "etag", "oracle": "last-modified"}
# Bulk feeds that answer conditional requests (the Debian tracker sends no ETag, Salsa's raw files no Last-Modified, and
# Arch no validators). An expired index with a validator is kept for one more hour to revalidate it.
FEED_VALIDATORS = {**dict.fromkeys(("debian", "almalinux", "alpine"), "last-modified"), "debian-advisories": "etag"}
# A stored validator is only reused by the code that parsed its document; any change to this file refetches in full.
NORMALIZER = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16]
# Overall limits for one shared download, independent of how long any requester waits for it.
DOCUMENT_DEADLINE, BULK_DEADLINE = 30, 150
DOCUMENT_LIMIT = 128 * MIB
# Memory: per-CVE documents and the Alpine and Arch feeds are buffered in memory and share one byte budget; at most a few documents
# download at once. Bulk feeds are fetched one at a time; the Debian dump (~90 MB) and the AlmaLinux errata (up to
# ~50 MB per release) are spooled to disk and indexed by a child process (feedindex.py), and only compact per-CVE
# indexes are kept for up to an hour.
IN_FLIGHT_LIMIT = 192 * MIB
DOCUMENT_CONCURRENCY = 6
DEBIAN_LIMIT = 512 * MIB  # on disk
ALMALINUX_LIMIT = 256 * MIB  # on disk
ALPINE_LIMIT = 32 * MIB
ARCH_LIMIT = 16 * MIB
INDEX_LIMIT = 64 * MIB  # compact Debian index returned by the child process
INDEXER = Path(__file__).with_name("feedindex.py")
DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
# Debian Security Advisories (stable) and Debian LTS Advisories (LTS releases, such as Debian 12 since June 2026):
# the tracker's JSON has no advisory IDs, so they come from the tracker's own advisory lists (~1 MB each).
DEBIAN_ADVISORY_URLS = tuple(
    f"https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/{kind}/list"
    for kind in ("DSA", "DLA")
)
DEBIAN_ADVISORY_LIMIT = 16 * MIB
DEBIAN_ADVISORY_PAGE = "https://security-tracker.debian.org/tracker/{}"
ALPINE_URL = "https://secdb.alpinelinux.org/"
# The per-CVE JSON has no status, only group IDs; the bulk list (~1 MB) has every group with its status and versions.
ARCH_URL = "https://security.archlinux.org/issues/all.json"
ARCH_PAGE = "https://security.archlinux.org/{}"
# AlmaLinux publishes all errata of a release as one document; it has no per-CVE source.
ALMALINUX_URL = "https://errata.almalinux.org/{}/errata.json"
ALMALINUX_PAGE = "https://errata.almalinux.org/{}/{}.html"
# Rocky Linux errata (Apollo) answer per CVE with every advisory that lists it; 100 is the largest page.
ROCKY_URL = "https://apollo.build.resf.org/api/v3/advisories/?cve={}&size=100"
ROCKY_PAGE = "https://errata.rockylinux.org/{}"
ROCKY_ADVISORY = re.compile(r"^RL[SBE]A-\d{4}:\d+$")
ROCKY_PRODUCT = re.compile(r"^Rocky Linux (\d+)\b")
ORACLE_URL = "https://linux.oracle.com/csaf/beta/vex/{}/{}.json"
# SUSE files each CVE document under the year it was first generated (2023 for the initial export), not the CVE's year:
# CVE-2023-0011 is in 2024/. The index lists every document (~2 MB); only CVEs outside the guessed folder are kept.
SUSE_URL = "https://ftp.suse.com/pub/projects/security/csaf-vex/"
SUSE_INDEX_URL = SUSE_URL + "index.txt"
SUSE_INDEX_LIMIT = 16 * MIB
SUSE_INDEX_DEADLINE = 10  # leaves most of the SLES deadline for the document itself
SUSE_INDEX_RETRY = 300  # after a failed index download, guess folders for this long before trying again
# SUSE lists public-cloud container-host images alongside the OS. They are
# separate products, so they are excluded from the SLES rows and counted instead.
SUSE_IMAGE = re.compile(r"\bimages? for\b|\bCHOST\b", re.I)
# Red Hat publishes this "workaround" when there is no usable mitigation; it is not a mitigation.
NO_MITIGATION = re.compile(
    r"^\s*Mitigation for this issue is either not available or the currently available options", re.I
)
# CSAF remediations that explain why an affected product has no fix: Red Hat "Will not fix", "Out of support
# scope" (no_fix_planned), "Fix deferred" (none_available); SUSE "There is no fix planned for these products.".
# Red Hat's plain none_available "Affected" only restates the status and is not kept.
NO_FIX = ("no_fix_planned", "none_available")


FAMILIES = {"rhel", "sles", "debian", "ubuntu", "alpine", "arch", "alma", "rocky", "oracle"}
PRODUCTS = {
    **{
        f"rhel{v}": ("rhel", re.compile(rf"\bred hat enterprise linux(?: {v}\b|[^()]*\(v\. {v}\))", re.I))
        for v in (8, 9, 10)
    },
    **{f"sles{v}": ("sles", re.compile(rf"\b(?:suse linux enterprise server|sles) {v}\b", re.I)) for v in (15, 16)},
    **{f"debian{v}": ("debian", code) for v, code in ((12, "bookworm"), (13, "trixie"))},
    **{
        f"ubuntu{v}": ("ubuntu", code)
        for v, code in (("2004", "focal"), ("2204", "jammy"), ("2404", "noble"), ("2604", "resolute"))
    },
    **{f"alpine{v.replace('.', '')}": ("alpine", v) for v in ("3.20", "3.21", "3.22", "3.23", "3.24")},
    "arch": ("arch", None),  # rolling release
    **{f"alma{v}": ("alma", v) for v in (8, 9, 10)},
    **{f"rocky{v}": ("rocky", str(v)) for v in (8, 9, 10)},
    **{f"oracle{v}": ("oracle", re.compile(rf"\boracle linux {v}\b", re.I)) for v in (8, 9, 10)},
}
CSAF_SOURCES = {"rhel": "Red Hat VEX", "sles": "SUSE CSAF", "oracle": "Oracle VEX"}


def evidence(name, status, source, **kwargs):
    return dict(
        name=name, status=status, source=source, affected=[], unaffected=[], fix=[], mitigation=[], links=[], **kwargs
    )


def csaf(doc, cve, family):
    if doc.get("document", {}).get("csaf_version") != "2.0":
        raise ValueError("Expected CSAF 2.0")
    vulnerabilities = doc.get("vulnerabilities") or []
    vulnerability = next((v for v in vulnerabilities if v.get("cve", "").upper() == cve), None)
    if vulnerability is None:
        # SUSE publishes a document without vulnerabilities for CVEs it tracks but has not assessed for any product.
        if vulnerabilities or doc["document"].get("tracking", {}).get("id", "").upper() != cve:
            raise ValueError("CSAF document does not contain the requested CVE")
        vulnerability = {}
    tree = doc.get("product_tree", {})
    names, short = {}, {}

    def walk(branches, path=()):
        for branch in branches:
            context = (*path, branch.get("name", ""))
            if product := branch.get("product"):
                pid = product["product_id"]
                # Oracle names each product after the release; its branch names the source package build.
                short[pid] = branch["name"] if family == "oracle" else product.get("name", branch.get("name", ""))
                names[pid] = " ".join((*context, short[pid]))
            walk(branch.get("branches", []), context)

    walk(tree.get("branches", []))
    for product in tree.get("full_product_names", []):
        names[product["product_id"]] = short[product["product_id"]] = product["name"]
    relationships = {r["full_product_name"]["product_id"]: r for r in tree.get("relationships", [])}

    # Resolve references recursively, including relationships listed out of order.
    def resolve(pid, seen=None):
        seen = seen or set()
        if pid in seen:
            return ""
        if relation := relationships.get(pid):
            seen = seen | {pid}
            return " ".join(
                (
                    resolve(relation["product_reference"], seen),
                    resolve(relation["relates_to_product_reference"], seen),
                    relation["full_product_name"]["name"],
                )
            )
        return names.get(pid, pid.replace("_", " "))

    groups = {g["group_id"]: g.get("product_ids", []) for g in tree.get("product_groups", [])}
    source = CSAF_SOURCES[family]
    result, images = {}, set()
    for product, (group, pattern) in PRODUCTS.items():
        if group != family:
            continue
        items = []
        for key, base in (
            ("known_affected", "affected"),
            ("known_not_affected", "unaffected"),
            ("fixed", "fixed"),
            ("recommended", "recommended"),
            ("under_investigation", "unknown"),
        ):
            for pid in vulnerability.get("product_status", {}).get(key, []):
                full = resolve(pid)
                if not pattern.search(full):
                    continue
                if family == "sles" and SUSE_IMAGE.search(full):
                    images.add(pid)
                    continue
                rem = [
                    r
                    for r in vulnerability.get("remediations", [])
                    if (not r.get("product_ids") and not r.get("group_ids"))
                    or pid in r.get("product_ids", [])
                    or any(pid in groups.get(g, []) for g in r.get("group_ids", []))
                ]
                fixes = [r for r in rem if r.get("category") == "vendor_fix"]
                status = ("fixed" if fixes else "unknown") if base == "recommended" else base
                name = (
                    short.get(pid)
                    or relationships.get(pid, {}).get("full_product_name", {}).get("name")
                    or resolve(pid)
                )
                item = evidence(name, status, source)
                item.update(
                    affected=[name] if status == "affected" else [],
                    fix=[name] if status == "fixed" else [r["details"] for r in fixes if r.get("details")],
                    mitigation=[
                        r["details"]
                        for r in rem
                        if r.get("category") in ("mitigation", "workaround")
                        and r.get("details")
                        and not NO_MITIGATION.match(r["details"])
                    ],
                    links=[r["url"] for r in fixes if r.get("url")],
                )
                if status == "affected" and (
                    reasons := [
                        " ".join(r["details"].split())
                        for r in rem
                        if r.get("category") in NO_FIX and r.get("details") and r["details"].strip() != "Affected"
                    ]
                ):
                    item["note"] = "; ".join(dict.fromkeys(reasons))
                if base == "recommended":
                    item["note"] = (
                        "Recommended patched build; vendor-fix remediation published."
                        if fixes
                        else "Recommended build; no explicit vendor-fix remediation published."
                    )
                items.append(item)
        # Oracle lists every binary package of a build; they share one entry.
        result[product] = list({json.dumps(item, sort_keys=True): item for item in items}.values())
    metadata = {"sourceUpdated": doc.get("document", {}).get("tracking", {}).get("current_release_date")}
    if images:
        metadata["excludedImages"] = len(images)
    if family == "sles":
        metadata["advisories"] = [
            {"url": r["url"], "label": r["summary"].removeprefix("Advisory link for ")}
            for r in doc["document"].get("references", [])
            if r.get("summary", "").startswith("Advisory link for ") and r.get("url")
        ]
    return result, metadata


UBUNTU_PRO = {
    "esm-infra": "Ubuntu Pro (ESM Infra)",
    "esm-apps": "Ubuntu Pro (ESM Apps)",
    "fips": "Ubuntu Pro FIPS",
    "fips-updates": "Ubuntu Pro FIPS updates",
    "fips-preview": "Ubuntu Pro FIPS preview",
    "realtime": "Ubuntu Pro real-time kernel",
    "soss": "Ubuntu Pro SOSS",
}
VERSION = re.compile(r"^\d[\w.:~+-]*$")


def ubuntu_note(state, description, pocket):
    """Short, plain-language note for one Ubuntu package status (see ubuntu.com/security/cves/about)."""
    description = " ".join((description or "").split())
    pro = UBUNTU_PRO.get(pocket or "")
    if state == "released":
        return f"Fix requires {pro}" if pro else ""
    if state == "DNE":
        return ""  # The package is not in this release.
    if state == "not-affected":
        if not description:
            return ""
        return f"Not affected in {description}" if VERSION.match(description) else f"Not affected: {description}"
    if state == "needs-triage":
        return "Not yet triaged by Ubuntu"
    if state == "needed":
        return "Vulnerable; no fix released yet"
    if state == "pending":
        return f"Fix pending{' in ' + description if description else ''}; not yet released"
    if state == "deferred":
        return f"Fix deferred by Ubuntu{' (' + description + ')' if description else ''}"
    if state == "ignored":
        return f"Ubuntu will not fix this{': ' + description if description else ''}"
    return f"{state}{': ' + description if description else ''}"


def ubuntu(doc, cve):
    if doc.get("id") != cve:
        raise ValueError("Ubuntu document does not match the CVE")
    # Ubuntu Security Notices (USN) per release codename and source package.
    notices = {}
    for notice in doc.get("notices") or []:
        nid = notice.get("id") if isinstance(notice, dict) else None
        if not isinstance(nid, str) or not re.fullmatch(r"(?:USN|LSN)-\d+-\d+", nid):
            continue
        releases = notice.get("release_packages")
        for codename, packages in releases.items() if isinstance(releases, dict) else ():
            for package in packages if isinstance(packages, list) else []:
                if isinstance(package, dict) and package.get("is_source", True) and package.get("name"):
                    notices.setdefault((codename, package["name"]), []).append(nid)
    result = {}
    for product, (family, code) in PRODUCTS.items():
        if family != "ubuntu":
            continue
        items = []
        for package in doc.get("packages", []):
            for status in package.get("statuses", []):
                if status.get("release_codename") != code:
                    continue
                state = status.get("status")
                mapped = (
                    "fixed"
                    if state == "released"
                    else "unaffected"
                    if state in ("not-affected", "DNE")
                    else "affected"
                    if state in ("needed", "pending", "ignored", "deferred")
                    else "unknown"
                )
                item = evidence(package["name"], mapped, "Ubuntu security tracker")
                item["note"] = ubuntu_note(state, status.get("description"), status.get("pocket"))
                if state == "released":
                    item["fix"] = [f"{package['name']} {status.get('description', '')}".strip()]
                    item["links"] = [
                        f"https://ubuntu.com/security/notices/{nid}"
                        for nid in dict.fromkeys(notices.get((code, package["name"]), []))
                    ]
                items.append(item)
        if items and doc.get("mitigation"):
            items[0]["mitigation"] = [doc["mitigation"]]
        result[product] = items
    return result


def debian_codes():
    return [code for family, code in PRODUCTS.values() if family == "debian"]


def debian_note(state, nodsa, reason, urgency, point_update):
    """Short, plain-language note for one Debian release status (see the security tracker's data/CVE/list)."""
    nodsa = " ".join((nodsa or "").split())
    detail = f" ({nodsa})" if nodsa else ""
    if state == "undetermined":
        return "Debian has not determined whether this release is affected"
    if state != "open":
        return ""
    if point_update:
        return f"Fix scheduled for the next point release{detail}"
    if urgency == "end-of-life":
        return "Not covered by Debian security support in this release"
    if reason == "ignored":
        return f"Debian will not fix this{detail}"
    if reason == "postponed":
        return f"Fix postponed to a later update{detail}"
    if nodsa:
        return f"No security advisory planned{detail}; may be fixed in a point release"
    if urgency == "unimportant":
        return "Rated unimportant by Debian; not fixed via security updates"
    return ""


def debian_evidence(entries, advisories=()):
    """Evidence per Debian product from the index entries (see ``feedindex.debian_index``).

    ``advisories`` are ``[advisory, codename, package, version]`` entries (``feedindex.debian_advisory_index``); one
    links a fixed release when it shipped exactly that release's fixed version of the package.
    """
    shipped = {}
    for advisory, codename, package, version in advisories:
        shipped.setdefault((codename, package, version), []).append(advisory)
    result = {}
    for product, (family, code) in PRODUCTS.items():
        if family != "debian":
            continue
        items = []
        for entry in entries:
            package, codename, state, version, nodsa = entry[:5]
            reason, urgency, point_update = (list(entry[5:8]) + [None, None, False])[:3]
            if codename != code:
                continue
            status = (
                ("unaffected" if version == "0" else "fixed" if version else "unknown")
                if state == "resolved"
                else "affected"
                if state == "open"
                else "unknown"
            )
            item = evidence(package, status, "Debian security tracker")
            item.update(
                fix=[f"{package} {version}"] if version and version != "0" else [],
                note=debian_note(state, nodsa, reason, urgency, point_update),
                links=[
                    DEBIAN_ADVISORY_PAGE.format(advisory)
                    for advisory in dict.fromkeys(shipped.get((codename, package, version), []))
                ]
                if status == "fixed"
                else [],
            )
            items.append(item)
        result[product] = items
    return result


def debian(doc, cve, advisories=()):
    """Evidence from a full Debian tracker document (the app itself uses the compact index)."""
    return debian_evidence(debian_index(doc, debian_codes()).get(cve, []), advisories)


def suse_folder(cve):
    """The folder a SUSE CSAF document is in unless the index says otherwise."""
    return max(2023, int(cve.split("-")[1]))


def suse_index(text):
    """CVE -> folder for the documents that are not in ``suse_folder(cve)``."""
    index = {}
    for line in text.splitlines():
        folder, _, name = line.strip().partition("/")
        cve = name.removesuffix(".json").upper()
        if folder.isdigit() and re.fullmatch(r"CVE-\d{4}-\d+", cve) and int(folder) != suse_folder(cve):
            index[cve] = int(folder)
    return index


def alpine_evidence(entries):
    items = []
    for name, version in entries:
        item = evidence(name, "fixed", "Alpine secdb")
        item["fix"] = [f"{name} {version}"]
        items.append(item)
    return items


def alpine(doc, cve):
    return alpine_evidence(alpine_index(doc).get(cve, []))


ARCH_STATUS = {"Fixed": "fixed", "Not affected": "unaffected", "Vulnerable": "affected", "Testing": "affected"}


def arch_evidence(entries):
    """Evidence for Arch Linux from the index entries (see ``feedindex.arch_index``), one per advisory group and package.

    "Testing" means the fix is only in the testing repositories, so it is not a released fix. "Unknown" and any other
    status stay undetermined, and a version is listed as a fix only for "Fixed" groups.
    """
    items = []
    for packages, state, version, advisories in entries:
        status = ARCH_STATUS.get(state, "unknown")
        if status == "fixed" and not version:
            status = "unknown"
        for package in packages:
            item = evidence(package, status, "Arch security tracker")
            if status == "fixed":
                item["fix"] = [f"{package} {version}"]
                item["links"] = [
                    ARCH_PAGE.format(a) for a in dict.fromkeys(advisories) if re.fullmatch(r"ASA-\d{6}-\d+", a)
                ]
            elif state == "Testing":
                item["note"] = f"Fix{' ' + version if version else ''} in testing; not yet released"
            items.append(item)
    return items


def arch(doc, cve):
    return arch_evidence(arch_index(doc).get(cve, []))


def rpm_fixes(entries, source, page):
    """Fixed evidence from advisory ``entries`` ``(advisory, package, build)``; one entry per build."""
    builds = {}
    for advisory, package, build in entries:
        builds.setdefault((package, build), []).append(page(advisory))
    items = []
    for (package, build), links in builds.items():
        item = evidence(package, "fixed", source)
        item.update(fix=[build], links=list(dict.fromkeys(links)))
        items.append(item)
    return items


def almalinux_evidence(entries, version):
    return rpm_fixes(
        entries, "AlmaLinux errata", lambda advisory: ALMALINUX_PAGE.format(version, advisory.replace(":", "-"))
    )


def rocky(doc, cve):
    """Evidence per Rocky Linux product from the Apollo advisories that list the CVE (fix records only)."""
    advisories = doc.get("advisories") if isinstance(doc, dict) else None
    if not isinstance(advisories, list):
        raise ValueError("Unexpected Rocky Linux errata response")
    entries = {}
    for advisory in advisories:
        name = advisory.get("name") if isinstance(advisory, dict) else None
        if not isinstance(name, str) or not ROCKY_ADVISORY.match(name):
            continue
        if cve not in {c.get("cve") for c in advisory.get("cves") or [] if isinstance(c, dict)}:
            continue
        for package in advisory.get("packages") or []:
            nevra, release = package.get("nevra"), ROCKY_PRODUCT.match(package.get("product_name") or "")
            if not release or not isinstance(nevra, str) or not nevra.endswith(".src.rpm"):
                continue
            build = nevra.removesuffix(".src.rpm")
            if package.get("module_name") and package.get("module_stream"):
                build += f" ({package['module_name']}:{package['module_stream']})"
            entries.setdefault(release[1], []).append((name, package.get("package_name") or build, build))
    return {
        product: rpm_fixes(entries.get(version, []), "Rocky Linux errata", ROCKY_PAGE.format)
        for product, (family, version) in PRODUCTS.items()
        if family == "rocky"
    }


async def _read_capped(stream, limit):
    data = bytearray()
    while chunk := await stream.read(1 << 20):
        data.extend(chunk)
        if len(data) > limit:
            raise TooLarge()
    return bytes(data)


class Providers:
    def __init__(self, client: httpx.AsyncClient, clock=time.time, spool_dir=None):
        self.client, self.clock, self.spool_dir = client, clock, spool_dir
        # url -> (compact index, fetched at, validator value); url -> shared download task
        self.feeds, self.pending = {}, {}
        self.memory = Budget(IN_FLIGHT_LIMIT)
        self.documents = asyncio.Semaphore(DOCUMENT_CONCURRENCY)
        self.bulk = asyncio.Semaphore(1)

    def prune(self, clear=False):
        now = self.clock()
        self.feeds = {
            url: item
            for url, item in self.feeds.items()
            if not clear and now - item[1] < (2 * HOUR if item[2] else HOUR)
        }

    async def shared(self, url, work):
        """Run ``work()`` once per URL for all concurrent requesters; a cancelled requester does not cancel it."""
        if url in self.pending:
            return await asyncio.shield(self.pending[url])
        task = self.pending[url] = asyncio.create_task(work())
        # Mark the outcome as retrieved even when every requester has already given up.
        task.add_done_callback(lambda done: done.cancelled() or done.exception())
        try:
            return await asyncio.shield(task)
        finally:
            if task.done():
                self.pending.pop(url, None)
            else:
                task.add_done_callback(lambda _: self.pending.pop(url, None))

    async def get_json(self, url, validator=None):
        """A per-CVE document; the deadline bounds the shared task itself, including waiting for admission.

        With a ``validator``, the request is conditional (see ``read_limited``) and the validator is updated.
        """
        if validator and validator.url != url:
            validator.value = None  # validators are per URL, and SUSE's folder for a CVE can change
        key = (url, validator.value) if validator else url

        async def download():
            async with asyncio.timeout(DOCUMENT_DEADLINE), self.documents:
                with self.memory.hold() as take:
                    data = await read_limited(self.client, url, limit=DOCUMENT_LIMIT, take=take, validator=validator)
                    return await asyncio.to_thread(json.loads, data), validator and validator.value

        doc, value = await self.shared(key, download)
        if validator:
            validator.value, validator.url = value, url  # also for requesters that joined another's download
        return doc

    async def get_feed(self, url, kind):
        """The compact index of a bulk feed, kept in memory for up to an hour and then revalidated if possible."""
        self.prune()
        entry = self.feeds.get(url)
        if entry and self.clock() - entry[1] < HOUR:
            return entry[0]

        async def download():
            validator = Validator(FEED_VALIDATORS[kind], entry and entry[2]) if kind in FEED_VALIDATORS else None
            try:
                async with asyncio.timeout(BULK_DEADLINE), self.bulk:
                    index = await (
                        self._spooled_index(url, "debian", DEBIAN_LIMIT, validator, *debian_codes())
                        if kind == "debian"
                        else self._advisory_index(url, validator)
                        if kind == "debian-advisories"
                        else self._arch_index(url)
                        if kind == "arch"
                        else self._spooled_index(url, "almalinux", ALMALINUX_LIMIT, validator)
                        if kind == "almalinux"
                        else self._alpine_index(url, validator)
                    )
            except NotModified:
                index = entry[0]
            self.feeds[url] = (index, self.clock(), validator and validator.value)
            return index

        return await self.shared(url, download)

    async def _advisory_index(self, url, validator):
        with self.memory.hold() as take:
            data = await read_limited(self.client, url, limit=DEBIAN_ADVISORY_LIMIT, take=take, validator=validator)
            return await asyncio.to_thread(
                lambda: debian_advisory_index(data.decode("utf-8", errors="replace"), debian_codes())
            )

    async def suse_url(self, cve):
        """The SUSE CSAF document URL; without the index, the folder is guessed from the CVE year."""
        self.prune()
        if SUSE_INDEX_URL not in self.feeds:

            async def download():
                try:
                    async with asyncio.timeout(SUSE_INDEX_DEADLINE), self.documents:
                        with self.memory.hold() as take:
                            data = await read_limited(self.client, SUSE_INDEX_URL, limit=SUSE_INDEX_LIMIT, take=take)
                            index = await asyncio.to_thread(suse_index, data.decode("utf-8", errors="replace"))
                    self.feeds[SUSE_INDEX_URL] = (index, self.clock(), None)
                except Exception as error:  # noqa: BLE001 - most documents are in the guessed folder
                    logger.warning("SUSE CSAF index unavailable: %s", describe(error))
                    self.feeds[SUSE_INDEX_URL] = ({}, self.clock() - HOUR + SUSE_INDEX_RETRY, None)

            await self.shared(SUSE_INDEX_URL, download)
        folder = self.feeds.get(SUSE_INDEX_URL, ({},))[0].get(cve, suse_folder(cve))
        return f"{SUSE_URL}{folder}/{cve.lower()}.json"

    async def debian_advisories(self, cve):
        """DSA/DLA entries for one CVE; the advisory lists are optional, so a failure only drops the links."""
        found = []
        for url in DEBIAN_ADVISORY_URLS:
            try:
                found += (await self.get_feed(url, "debian-advisories")).get(cve, [])
            except Exception as error:  # noqa: BLE001 - evidence without advisory links is still correct
                logger.warning("Debian advisory list unavailable (%s): %s", url, describe(error))
        return found

    async def _alpine_index(self, url, validator):
        with self.memory.hold() as take:
            data = await read_limited(self.client, url, limit=ALPINE_LIMIT, take=take, validator=validator)
            return await asyncio.to_thread(lambda: alpine_index(json.loads(data)))

    async def _arch_index(self, url):
        with self.memory.hold() as take:
            data = await read_limited(self.client, url, limit=ARCH_LIMIT, take=take)
            return await asyncio.to_thread(lambda: arch_index(json.loads(data)))

    async def _spooled_index(self, url, kind, limit, validator, *codes):
        with tempfile.NamedTemporaryFile(prefix="isitfixed-feed-", suffix=".json", dir=self.spool_dir) as spool:
            await download_to(self.client, url, spool, limit=limit, validator=validator)
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-I",
                "-S",
                str(INDEXER),
                kind,
                spool.name,
                *codes,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                output = await _read_capped(process.stdout, INDEX_LIMIT)
                if await process.wait() != 0:
                    raise ValueError("Vendor data could not be indexed")
            finally:
                if process.returncode is None:
                    process.kill()
                # Drain the PIPE after killing: wait() alone can deadlock on buffered stdout.
                await process.communicate()
        index = {}
        for line in output.splitlines():
            cve, _, entries = line.partition(b"\t")
            index[cve.decode()] = entries
        return index

    async def get_document(self, url, missing, validator=None):
        try:
            return await self.get_json(url, validator)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                raise NotPublished(missing) from None
            raise

    async def record(self, cve, validator=None):
        doc = await self.get_document(
            f"https://cveawg.mitre.org/api/cve/{cve}",
            "CVE ID not found in the CVE Program (not published, reserved or mistyped).",
            validator,
        )
        if doc.get("cveMetadata", {}).get("cveId") != cve or not doc.get("containers"):
            raise ValueError("Invalid CVE record")
        return doc

    async def vendor(self, family, cve, validator=None):
        year = cve.split("-")[1]
        metadata = {}
        if family in CSAF_SOURCES:
            url = (
                f"https://security.access.redhat.com/data/csaf/v2/vex/{year}/{cve.lower()}.json"
                if family == "rhel"
                else ORACLE_URL.format(year, cve.lower())
                if family == "oracle"
                else await self.suse_url(cve)
            )
            vendor = {"rhel": "Red Hat", "sles": "SUSE", "oracle": "Oracle"}[family]
            result, metadata = csaf(
                await self.get_document(url, f"{vendor} has not published a document for this CVE yet.", validator),
                cve,
                family,
            )
        elif family == "ubuntu":
            url = f"https://ubuntu.com/security/cves/{cve}.json"
            result = ubuntu(
                await self.get_document(url, "Ubuntu has not published a tracker entry for this CVE yet."), cve
            )
        elif family == "debian":
            url = DEBIAN_URL
            entries = (await self.get_feed(url, "debian")).get(cve)
            result = debian_evidence(json.loads(entries) if entries else [], await self.debian_advisories(cve))
        elif family == "alpine":
            url, result = ALPINE_URL, {}
            for product, (group, version) in PRODUCTS.items():
                if group != "alpine":
                    continue
                indexes = await asyncio.gather(
                    *(self.get_feed(f"{url}v{version}/{repo}.json", "alpine") for repo in ("main", "community"))
                )
                result[product] = [item for index in indexes for item in alpine_evidence(index.get(cve, []))]
        elif family == "arch":
            url = ARCH_URL
            result = {"arch": arch_evidence((await self.get_feed(url, "arch")).get(cve, []))}
        elif family == "alma":
            url, result = "https://errata.almalinux.org/", {}
            for product, (group, version) in PRODUCTS.items():
                if group == "alma":
                    entries = (await self.get_feed(ALMALINUX_URL.format(version), "almalinux")).get(cve)
                    result[product] = almalinux_evidence(json.loads(entries) if entries else [], version)
        elif family == "rocky":
            url = ROCKY_URL.format(cve)
            result = rocky(await self.get_json(url), cve)
        else:
            raise ValueError("Unsupported vendor")
        return result, dict(url=url, checked=int(self.clock() * 1000), mode="API cache", **metadata)
