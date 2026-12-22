"""Audit a committed npm v3 lockfile. Never install packages or run their scripts."""
import base64
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib import error, request

NAME = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
SPEC = r"(?:[0-9v~^<>*=xX][0-9a-zA-Z .~^<>=*|+-]*|[a-zA-Z][a-zA-Z0-9._-]*)"
DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
LEVELS = ("critical", "high", "moderate", "low", "info")
OSV = "https://api.osv.dev/v1/querybatch"
# A waiver lifts an npm audit finding from the gate while every affected lockfile entry is a
# development dependency, until its review date. Waived findings stay in the summary.
WAIVERS = (
    {"package": "tar", "versions": r"7\.[0-9]+\.[0-9]+", "until": "2027-01-15",
     "reason": "No tar 7 release fixes these advisories and tar 8 has a new API. electron-builder, "
               "node-gyp, eas-cli and @mapbox/node-pre-gyp still require tar 7; the fork build "
               "unpacks no untrusted archive with them."},
    {"package": "parse5", "versions": r"7\.[0-9]+\.[0-9]+", "until": "2027-01-15",
     "reason": "No parse5 7 release fixes GHSA-wp8c-jm64-5g84. jsdom 20, which jest-environment-jsdom "
               "29 requires for the app's tests, still needs parse5 7; the daemon and the renderer "
               "use parse5 8.1.1."},
)


# A development dependency that upstream takes from outside the npm registry, allowed only at this
# URL and SHA-512. OSV and npm audit cannot see it; it was reviewed by hand instead.
EXTERNAL_TARBALLS = {
    "zod-aot": {
        "version": "0.21.9",
        "resolved": "https://github.com/getpaseo/zod-aot/releases/download/v0.21.9-paseo.1/"
                    "zod-aot-0.21.9-paseo.1.tgz",
        "integrity": "sha512-+Ohrpy4hVcBJZEt3nYX9s7weJxbPPh+KQ/9u0up3uRPU0sabr2vTNvhliVP+Mt1NFf4s7tWzTq2IsC"
                     "CSIFByvg==",
        "reason": "Paseo's build of zod-aot 0.21.9 with its pending upstream changes (wakita181009/zod-aot"
                  "#330 and #332); @getpaseo/protocol uses it only to generate validators at build time.",
    },
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_spec(value):
    if any(value == tarball["resolved"] for tarball in EXTERNAL_TARBALLS.values()):
        return
    require(re.fullmatch(rf"(?:npm:{NAME}@)?{SPEC}", value), "unsupported dependency specifier")


def check_overrides(overrides):
    for key, value in overrides.items():
        require(key == "." or re.fullmatch(rf"{NAME}(?:@{SPEC})?", key), "invalid npm override")
        if isinstance(value, dict):
            check_overrides(value)
        else:
            check_spec(value)


def local_name(path, item):
    # npm omits a local package's name when it matches the directory name.
    return item.get("name", path.rsplit("/", 1)[-1])


def public_packages(lock):
    require(lock.get("lockfileVersion") == 3 and "dependencies" not in lock, "expected npm lockfile v3")
    entries = lock["packages"]
    workspaces = entries[""]["workspaces"]
    require(isinstance(workspaces, list) and "packages/desktop" in workspaces
            and "packages/server" in workspaces and "packages/cli" in workspaces, "missing Desktop workspace")
    names = {}
    for path in workspaces:
        require(re.fullmatch(r"plugins|packages/[a-z0-9][a-z0-9_-]*", path), "invalid local workspace path")
        names[path] = local_name(path, entries[path])
        require(re.fullmatch(NAME, names[path]), "invalid workspace name")
        link = entries.get("node_modules/" + names[path], {})
        require(link.get("link") is True and link["resolved"] == path, "missing workspace link")
    require(names["packages/desktop"] == "@getpaseo/desktop" and
            {"@getpaseo/cli", "@getpaseo/server"} <= entries["packages/desktop"]["dependencies"].keys(),
            "unexpected Desktop workspace dependencies")
    registry_packages = set()
    for path, item in entries.items():
        for field in DEP_FIELDS:
            for dep, spec in item.get(field, {}).items():
                require(re.fullmatch(NAME, dep), "invalid dependency name")
                check_spec(spec)
        if path in names or path == "":
            require("resolved" not in item and not item.get("link"), "invalid local workspace entry")
            require(re.fullmatch(NAME, local_name(path, item)) and re.fullmatch(VERSION, item["version"]),
                    "invalid local package identity")
            continue
        prefix, *components = path.split("node_modules/")
        require(components and (not prefix or prefix.endswith("/") and prefix[:-1] in names)
                and all(c.endswith("/") and re.fullmatch(NAME, c[:-1]) for c in components[:-1])
                and re.fullmatch(NAME, components[-1]), "invalid lockfile package path")
        if item.get("link"):
            target = item["resolved"]
            require(target in names and path == "node_modules/" + names[target], "invalid workspace link")
            continue
        name, version = item.get("name", components[-1]), item["version"]
        require(re.fullmatch(NAME, name) and re.fullmatch(VERSION, version), "invalid npm identity")
        external = EXTERNAL_TARBALLS.get(name)
        if external and item["resolved"] == external["resolved"]:
            require(item.get("dev") is True and all(item[k] == external[k] for k in ("version", "integrity")),
                    "external tarball differs from its reviewed version")
            continue
        filename = name.rsplit("/", 1)[-1] + "-" + version + ".tgz"
        require(item["resolved"] == f"https://registry.npmjs.org/{name}/-/{filename}",
                "package URL does not match its public npm identity")
        algorithm, digest = item["integrity"].split("-", 1)
        require(algorithm == "sha512" and len(base64.b64decode(digest, validate=True)) == 64,
                "missing SHA-512 integrity")
        registry_packages.add((name, version))
    require(registry_packages, "empty registry package inventory")
    return sorted(registry_packages)


def prepare(archive, directory):
    def read_file(name):
        member = archive.getmember(name)
        require(member.isfile(), "expected a regular committed manifest")
        return archive.extractfile(member).read()

    raw = read_file("package-lock.json")
    lock = json.loads(raw)
    inventory = public_packages(lock)
    (directory / "package-lock.json").write_bytes(raw)
    for workspace in ["", *lock["packages"][""]["workspaces"]]:
        dest = directory / workspace / "package.json"
        manifest = json.loads(read_file(str(dest.relative_to(directory))))
        entry = {**lock["packages"][workspace], "name": local_name(workspace, lock["packages"][workspace])}
        fields = ("name", "version", "workspaces", *DEP_FIELDS)
        require(all(manifest.get(k) == entry.get(k) for k in fields), "manifest disagrees with lockfile")
        # Project config, lifecycle hooks and unrelated package fields are unnecessary for audit.
        manifest = {k: manifest[k] for k in (*fields, "overrides") if k in manifest}
        check_overrides(manifest.get("overrides", {}))
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_text(json.dumps(manifest))
    return inventory, hashlib.sha256(raw).hexdigest()


def effective_levels(findings, waived):
    """Severity of each finding without the waived ones: npm derives a dependent's severity
    from the findings it reaches, so a finding reached only through a waiver drops too."""
    rank = {level: index for index, level in enumerate(LEVELS)}
    levels = {}
    for name, finding in findings.items():
        own = [item.get("severity", finding["severity"]) for item in finding["via"] if isinstance(item, dict)]
        require(all(level in rank for level in own), "invalid npm advisory severity")
        levels[name] = None if name in waived else min(own, key=rank.get, default=None)
    changed = True
    while changed:
        changed = False
        for name, finding in findings.items():
            for item in finding["via"]:
                level = levels.get(item) if isinstance(item, str) and name not in waived else None
                if level and (levels[name] is None or rank[level] < rank[levels[name]]):
                    levels[name] = level
                    changed = True
    return levels


def npm_audit(directory, reports, scope, args, lines, today=None):
    command = ["npm", "audit", "--package-lock-only", "--ignore-scripts", "--json", "--audit-level=high",
               "--registry=https://registry.npmjs.org/", *args]
    proc = subprocess.run(command, cwd=directory, capture_output=True, timeout=480)
    (reports / f"npm-{scope}.json").write_bytes(proc.stdout)
    if proc.stderr:
        (reports / f"npm-{scope}.log").write_bytes(proc.stderr)
    report = json.loads(proc.stdout)
    require(report.get("auditReportVersion") == 2 and "error" not in report, "npm registry audit failed")
    findings = report["vulnerabilities"]
    packages = json.loads((directory / "package-lock.json").read_bytes())["packages"]
    counts = Counter()
    details = []
    waived = {}
    today = today or datetime.now(timezone.utc).date().isoformat()
    for package, finding in findings.items():
        level = finding["severity"]
        require(re.fullmatch(NAME, package) and level in LEVELS, "invalid npm finding")
        versions = set()
        dev_only = True
        for node in finding["nodes"]:
            entry = packages[node]
            if entry.get("link"):
                entry = packages[entry["resolved"]]
            versions.add(entry["version"])
            dev_only &= entry.get("dev") is True
        require(versions, "npm finding missing affected lockfile nodes")
        for waiver in WAIVERS:
            if (package == waiver["package"] and dev_only and today <= waiver["until"]
                    and all(re.fullmatch(waiver["versions"], version) for version in versions)):
                waived[package] = (waiver, sorted(versions))
        counts[level] += 1
        via = set()
        for item in finding["via"]:
            if isinstance(item, str) and re.fullmatch(NAME, item):
                via.add(item)
            elif isinstance(item, dict):
                url = item.get("url", "")
                if re.fullmatch(r"https://github\.com/advisories/GHSA-[a-z0-9-]+", url):
                    via.add(url)
        details.append((LEVELS.index(level), package + "@" + ", ".join(sorted(versions)), ", ".join(sorted(via))))
    meta = report["metadata"]["vulnerabilities"]
    require(all(counts[s] == meta[s] for s in LEVELS) and len(findings) == meta["total"],
            "inconsistent npm advisory counts")
    reported = bool(counts["high"] + counts["critical"])
    require(proc.returncode == int(reported), "npm audit process did not complete successfully")
    lines.append("  " + ", ".join(f"{s} {counts[s]}" for s in LEVELS))
    for severity, package, via in sorted(details):
        lines.append(f"  {LEVELS[severity]} {package}" + (f" via {via}" if via else ""))
    for package, (waiver, versions) in sorted(waived.items()):
        lines.append(f"  Waived until {waiver['until']}, development dependencies only: "
                     f"{package}@{', '.join(versions)}. {waiver['reason']}")
    levels = effective_levels(findings, waived)
    blocking = sorted(name for name, level in levels.items() if level in ("critical", "high"))
    if waived:
        lines.append("  High or critical after waivers: " + (", ".join(blocking) or "none"))
    return bool(blocking)


def desktop_findings(directory, reports, lines):
    helper = Path(__file__).with_name("security-runtime.cjs")
    proc = subprocess.run(["node", str(helper), str(reports / "npm-workspace.json")],
                          cwd=directory, capture_output=True, timeout=120)
    if proc.stderr:
        (reports / "npm-desktop-production.log").write_bytes(proc.stderr)
    require(proc.returncode == 0, "unable to determine Desktop production dependencies")
    data = json.loads(proc.stdout)
    (reports / "npm-desktop-production.json").write_bytes(proc.stdout)
    lines.append(f"  {len(data['runtimePaths'])} lockfile paths via runtime dependency and peer edges.")
    lines.append("  Includes compatible optional dependencies. Packaging can prune optional components.")
    lines.append("  The full lock covers the renderer workspace. Its bundled JavaScript module list is unverified.")
    for label, matches in [("Direct runtime advisories", data["runtimeAdvisories"]),
                           ("Shipped Electron " + data["electron"]["version"], data["electron"]["advisories"])]:
        lines.append(f"  {label}: {len(matches)} advisory/version matches")
        for hit in matches:
            require(hit["severity"] in LEVELS and re.fullmatch(NAME, hit["name"])
                    and re.fullmatch(VERSION, hit["version"]), "invalid matched advisory")
            url = hit.get("url", "")
            link = url if re.fullmatch(r"https://github\.com/advisories/GHSA-[a-z0-9-]+", url) else ""
            lines.append(f"  {hit['severity']} {hit['name']}@{hit['version']} {link}".rstrip())


def query_osv(queries):
    data = json.dumps({"queries": queries}).encode()
    req = request.Request(OSV, data=data, headers={"Content-Type": "application/json"})
    for attempt in range(3):
        try:
            with request.urlopen(req, timeout=60) as response:
                return json.load(response)
        except (error.URLError, TimeoutError) as exc:
            if attempt == 2 or isinstance(exc, error.HTTPError) and exc.code < 500 and exc.code != 429:
                raise
            time.sleep(2 ** attempt)


def malware_scan(inventory, result, query=query_osv):
    for start in range(0, len(inventory), 100):
        batch = [{"package": {"ecosystem": "npm", "name": name}, "version": version}
                 for name, version in inventory[start:start + 100]]
        seen = set()
        while batch:
            answer = query(batch)
            require(isinstance(answer, dict) and set(answer) == {"results"}, "invalid OSV batch response")
            rows = answer["results"]
            require(isinstance(rows, list) and len(rows) == len(batch), "OSV returned an incomplete batch")
            next_batch = []
            for pin, row in zip(batch, rows):
                require(isinstance(row, dict) and set(row) <= {"vulns", "next_page_token"},
                        "OSV returned a package error")
                vulns = row.get("vulns", [])
                require(isinstance(vulns, list), "invalid OSV vulnerabilities")
                for vuln in vulns:
                    id_ = vuln["id"]
                    require(re.fullmatch(r"[A-Za-z0-9._:-]+", id_), "invalid OSV advisory ID")
                    if id_.startswith("MAL-"):
                        require(re.fullmatch(r"MAL-\d{4}-\d+", id_), "invalid OSV malware ID")
                        result["findings"].append({"package": pin["package"]["name"], "version": pin["version"],
                                                   "id": id_, "url": "https://osv.dev/vulnerability/" + id_})
                if "next_page_token" in row:
                    token = row["next_page_token"]
                    key = (pin["package"]["name"], pin["version"], token)
                    require(isinstance(token, str) and token and key not in seen, "invalid OSV pagination")
                    seen.add(key)
                    next_batch.append({**pin, "page_token": token})
                else:
                    result["packagesChecked"] += 1
            batch = next_batch


def main(commit, reports, inputs):
    lines = ["Npm dependency security scan", f"Commit {commit}",
             "Gate: high/critical npm advisories anywhere in the lock that no dated waiver covers, "
             "or any OSV MAL match.",
             "Severity counts represent affected package names."]
    errors = {}

    def record_error(stage, exc):
        errors[stage] = f"{type(exc).__name__}: {exc}"
        # Keep arbitrary registry and manifest text out of Actions log commands and Markdown.
        cause = f"HTTP {exc.code}" if isinstance(exc, error.HTTPError) else type(exc).__name__
        lines.append(f"  INCOMPLETE: {stage} ({cause}). See security-errors.json.")

    blocked = incomplete = False
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        try:
            with tarfile.open(inputs) as archive:
                inventory, digest = prepare(archive, directory)
            lines.append(f"Lock SHA-256 {digest}")
        except Exception as exc:
            record_error("lockfile validation", exc)
            incomplete = True
        if not incomplete:
            try:
                lines.append("All workspaces, build and development dependencies (npm audit)")
                blocked |= npm_audit(directory, reports, "workspace", [], lines)
                lines.append("Desktop ARM64 declared production dependencies, including CLI and daemon")
                desktop_findings(directory, reports, lines)
            except Exception as exc:
                record_error("npm audit or Desktop attribution", exc)
                incomplete = True
            result = {"ecosystem": "npm", "packagesExpected": len(inventory), "packagesChecked": 0, "findings": []}
            try:
                malware_scan(inventory, result)
            except Exception as exc:
                record_error("OSV malware", exc)
                result["error"] = errors["OSV malware"]
                incomplete = True
            (reports / "osv-malware.json").write_text(json.dumps(result, indent=2) + "\n")
            lines.append(f"OSV malware: {len(result['findings'])} matches, "
                         f"{result['packagesChecked']}/{len(inventory)} exact npm package versions checked")
            for finding in result["findings"]:
                lines.append("  {package}@{version} {url}".format(**finding))
            blocked |= bool(result["findings"])
    if errors:
        (reports / "security-errors.json").write_text(json.dumps(errors, indent=2) + "\n")
    lines.append("Gate " + ("INCOMPLETE" if incomplete else "BLOCKED" if blocked else "PASSED"))
    summary = "\n".join(lines) + "\n"
    (reports / "security-summary.txt").write_text(summary)
    print(summary, end="")
    return 2 if incomplete else int(blocked)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], Path("/reports"), "/inputs.tar"))
