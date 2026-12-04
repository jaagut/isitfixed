"""Compact bulk vendor feeds into per-CVE indexes.

The Debian security tracker dump (~90 MB of JSON) and the AlmaLinux errata (up to ~50 MB per release) decode to
several hundred MB of Python objects. The app runs this module as a short-lived child process (``python -I -S
feedindex.py debian <file> <codename>...`` or ``... almalinux <file>``), so that peak and the allocator fragmentation
it leaves behind stay out of the long-running server; only the compact index (one line per CVE: ``CVE-ID<TAB>`` and
the JSON entries) comes back. The functions are also imported by the app. Standard library only: the child
runs without site-packages.
"""

import json
import re
import sys


def debian_index(doc, codes):
    """``{cve: [[package, codename, status, fixed_version, nodsa, nodsa_reason, urgency, next_point_update], ...]}``.

    Only the given release codenames are kept. ``nodsa_reason`` ("", "postponed" or "ignored"), ``urgency`` (such
    as "unimportant" or "end-of-life") and ``next_point_update`` qualify an open issue.
    """
    if not isinstance(doc, dict):
        raise ValueError("Debian tracker data is not an object")
    index = {}
    for package, records in doc.items():
        if not isinstance(records, dict):
            continue
        for cve, record in records.items():
            releases = record.get("releases") if isinstance(record, dict) else None
            if not isinstance(releases, dict):
                continue
            for code in codes:
                release = releases.get(code)
                if isinstance(release, dict):
                    entry = [
                        package,
                        code,
                        release.get("status"),
                        release.get("fixed_version"),
                        release.get("nodsa"),
                        release.get("nodsa_reason"),
                        release.get("urgency"),
                        bool(release.get("next_point_update")),
                    ]
                    index.setdefault(cve, []).append(entry)
    return index


ADVISORY_HEAD = re.compile(r"^\[[^\]]*\]\s+((?:DSA|DLA)-\d+(?:-\d+)?)\b")
ADVISORY_CVES = re.compile(r"^\s+\{([^}]*)\}")
ADVISORY_FIX = re.compile(r"^\s+\[(\w+)\]\s+-\s+(\S+)\s+([^\s<]\S*)\s*$")


def debian_advisory_index(text, codes):
    """``{cve: [[advisory, codename, package, version], ...]}`` from the tracker's data/DSA/list or data/DLA/list.

    Each advisory starts with ``[date] DSA-1234-1 package - title``, followed by ``{CVE-...}`` and one
    ``[codename] - package version`` line per fixed release; other lines (NOTE:, <not-affected>) are skipped.
    """
    index, current, cves = {}, None, []
    for line in text.splitlines():
        if head := ADVISORY_HEAD.match(line):
            current, cves = head[1], []
        elif current and (found := ADVISORY_CVES.match(line)):
            cves = [token for token in found[1].split() if token.startswith("CVE-")]
        elif current and (fix := ADVISORY_FIX.match(line)) and fix[1] in codes:
            for cve in cves:
                index.setdefault(cve, []).append([current, fix[1], fix[2], fix[3]])
    return index


def alpine_index(doc):
    """``{cve: [(package, version), ...]}`` from one Alpine secdb document."""
    index = {}
    for package in doc.get("packages", []):
        pkg = package["pkg"]
        for version, ids in pkg.get("secfixes", {}).items():
            found = {token for value in ids for token in value.split()}
            for cve in found:
                index.setdefault(cve, []).append((pkg["name"], version))
    return index


def arch_index(doc):
    """``{cve: [[packages, status, fixed_version, advisories], ...]}`` from the Arch tracker's issues/all.json.

    Arch tracks status per advisory group (AVG), which covers one or more CVEs and binary packages.
    """
    if not isinstance(doc, list):
        raise ValueError("Arch tracker data is not a list")
    index = {}
    for group in doc:
        if not isinstance(group, dict) or not isinstance(group.get("issues"), list):
            continue
        packages = [p for p in group.get("packages") or [] if isinstance(p, str)]
        advisories = [a for a in group.get("advisories") or [] if isinstance(a, str)]
        entry = [packages, group.get("status"), group.get("fixed"), advisories]
        for cve in group["issues"]:
            if isinstance(cve, str):
                index.setdefault(cve, []).append(entry)
    return index


ALMALINUX_ADVISORY = re.compile(r"^AL[SBE]A-\d{4}:\d+$")


def almalinux_index(doc):
    """``{cve: [[advisory, package, build], ...]}`` from one AlmaLinux release's errata.json.

    ``build`` is the source package's name-version-release, followed by `` (module:stream)`` for modular packages.
    """
    if not isinstance(doc, list):
        raise ValueError("AlmaLinux errata are not a list")
    index = {}
    for erratum in doc:
        advisory = erratum.get("updateinfo_id") if isinstance(erratum, dict) else None
        if not isinstance(advisory, str) or not ALMALINUX_ADVISORY.match(advisory):
            continue
        cves = {r.get("id") for r in erratum.get("references") or [] if isinstance(r, dict) and r.get("type") == "cve"}
        pkglist = erratum.get("pkglist") or {}
        module = pkglist.get("module") or {}
        stream = f" ({module['name']}:{module['stream']})" if module.get("name") and module.get("stream") else ""
        builds = {}
        for package in pkglist.get("packages") or []:
            src = package.get("src") if isinstance(package, dict) else None
            if isinstance(src, str) and src.endswith(".src.rpm"):
                build = src.removesuffix(".src.rpm")
                builds[build + stream] = build.rsplit("-", 2)[0]
        for cve in cves:
            if isinstance(cve, str) and cve.startswith("CVE-"):
                index.setdefault(cve, []).extend([advisory, name, build] for build, name in builds.items())
    return index


def main(argv):
    kind, path, *codes = argv
    if (kind, bool(codes)) not in (("debian", True), ("almalinux", False)):
        return 2
    try:
        with open(path, "rb") as source:
            doc = json.load(source)
            index = debian_index(doc, codes) if kind == "debian" else almalinux_index(doc)
    except (ValueError, UnicodeDecodeError):
        return 3
    out = sys.stdout
    for cve, entries in index.items():
        if "\t" in cve or "\n" in cve:
            continue
        out.write(f"{cve}\t{json.dumps(entries, separators=(',', ':'))}\n")
    out.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
