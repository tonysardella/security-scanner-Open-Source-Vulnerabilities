"""
Dependency Vulnerability Scanner - Educational Project
=======================================================

A small Flask web application that scans Python (requirements.txt) and
JavaScript (package.json) dependency files against the OSV.dev vulnerability
database, then shows results in a browser.

Architecture (read top-to-bottom):
  1.  parse_*()     : turn a manifest file into a list of (ecosystem, name, version)
  2.  query_osv()   : ask https://api.osv.dev/v1/querybatch which packages are vulnerable
  3.  summarize()   : turn the OSV response into a small, UI-friendly structure
  4.  Flask routes  : glue the pieces together and render templates/index.html
"""

import json
import re
from pathlib import Path

import requests
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"

# Limit upload size so a hostile user cannot exhaust memory.
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB


# ---------------------------------------------------------------------------
# 1. Manifest parsers
# ---------------------------------------------------------------------------

# Match the common "package==1.2.3" / "package===1.2.3" / "package~=1.2" forms
# we will simply pin the lower bound (anything more is overkill for a demo).
PIP_LINE = re.compile(
    r"""^
        \s*
        (?P<name>[A-Za-z0-9_.\-]+)        # package name
        \s*
        (?:\[[^\]]+\])?                    # optional extras like [dev]
        \s*
        (?:==|===|~=|>=)                   # operator we will treat as pinned
        \s*
        (?P<version>[A-Za-z0-9_.\-+!]+)
    """,
    re.VERBOSE,
)


def parse_requirements_txt(text: str):
    """Parse pip's requirements.txt into a list of dependency dicts."""
    deps = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()  # strip comments + whitespace
        if not line or line.startswith("-"):       # skip flags like -r, -e
            continue
        m = PIP_LINE.match(line)
        if m:
            deps.append(
                {
                    "ecosystem": "PyPI",
                    "name": m.group("name"),
                    "version": m.group("version"),
                }
            )
    return deps


def parse_package_json(text: str):
    """Parse an npm package.json into a list of dependency dicts."""
    data = json.loads(text)
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, version in (data.get(section) or {}).items():
            # Strip semver range operators like ^, ~, >= to get a concrete version.
            cleaned = re.sub(r"^[\^~>=<\s]+", "", str(version)).split(" ", 1)[0]
            if cleaned and cleaned[0].isdigit():
                deps.append(
                    {"ecosystem": "npm", "name": name, "version": cleaned}
                )
    return deps


# ---------------------------------------------------------------------------
# 2. OSV.dev query
# ---------------------------------------------------------------------------

def query_osv(dependencies):
    """Send a batched query to OSV.dev and return its raw response."""
    if not dependencies:
        return {"results": []}

    payload = {
        "queries": [
            {
                "version": d["version"],
                "package": {"name": d["name"], "ecosystem": d["ecosystem"]},
            }
            for d in dependencies
        ]
    }
    resp = requests.post(OSV_BATCH_URL, json=payload, timeout=20)
    resp.raise_for_status()
    return resp.json()


def fetch_vuln_detail(vuln_id: str):
    """Look up the full record for a single vulnerability id (CVE / GHSA / etc)."""
    resp = requests.get(OSV_VULN_URL + vuln_id, timeout=15)
    resp.raise_for_status()
    return resp.json()


# ---------------------------------------------------------------------------
# 3. Summarisation
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def cvss_to_label(score: float) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MODERATE"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def extract_severity(vuln: dict) -> str:
    """OSV records can carry severity in several places. Try the common ones."""
    # 1. database_specific.severity (used by GHSA records)
    label = (vuln.get("database_specific") or {}).get("severity")
    if label:
        return label.upper()

    # 2. severity[].score = "CVSS:3.1/..."  – pull out the numeric base score
    for sev in vuln.get("severity") or []:
        vec = sev.get("score", "")
        m = re.search(r"/AV:.*?/A:[NLH]", vec)  # rough CVSS v3 vector check
        if m:
            # crude: find the explicit base score if present in the vector
            base = re.search(r"CVSS:3\.[01]/.*?([0-9]\.[0-9])", vec)
            if base:
                return cvss_to_label(float(base.group(1)))
    return "UNKNOWN"


def extract_fixed_version(vuln: dict):
    """Return the first 'fixed' version we can find in the OSV ranges."""
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    return event["fixed"]
    return None


def summarize(dependencies, osv_response):
    """Combine the dep list and OSV response into a UI-friendly report."""
    results = osv_response.get("results") or []
    findings = []

    for dep, result in zip(dependencies, results):
        vulns = (result or {}).get("vulns") or []
        for v in vulns:
            # The batch response only contains ids/modified. Fetch full record.
            try:
                detail = fetch_vuln_detail(v["id"])
            except requests.RequestException:
                detail = {"id": v["id"], "summary": "(could not fetch detail)"}

            findings.append(
                {
                    "package": dep["name"],
                    "version": dep["version"],
                    "ecosystem": dep["ecosystem"],
                    "id": detail.get("id"),
                    "aliases": detail.get("aliases", []),
                    "summary": detail.get("summary")
                    or (detail.get("details", "")[:200] + "…"
                        if detail.get("details") else "No description provided."),
                    "severity": extract_severity(detail),
                    "fixed_version": extract_fixed_version(detail),
                    "references": [r.get("url") for r in (detail.get("references") or []) if r.get("url")][:5],
                }
            )

    # Sort findings worst-first so the UI puts critical issues at the top.
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 0), reverse=True)

    counts = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0, "UNKNOWN": 0}
    for f in findings:
        key = "MODERATE" if f["severity"] == "MEDIUM" else f["severity"]
        counts[key] = counts.get(key, 0) + 1

    return {
        "scanned": len(dependencies),
        "vulnerable_packages": len({f["package"] for f in findings}),
        "findings": findings,
        "counts": counts,
    }


# ---------------------------------------------------------------------------
# 4. Flask routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Accept a manifest (either uploaded file or pasted text) and scan it."""
    filename = ""
    content = ""

    if "file" in request.files and request.files["file"].filename:
        f = request.files["file"]
        filename = f.filename
        content = f.read().decode("utf-8", errors="replace")
    else:
        filename = request.form.get("filename", "")
        content = request.form.get("content", "")

    if not content.strip():
        return jsonify({"error": "No manifest content was provided."}), 400

    try:
        if filename.endswith("package.json") or content.lstrip().startswith("{"):
            dependencies = parse_package_json(content)
            kind = "npm package.json"
        else:
            dependencies = parse_requirements_txt(content)
            kind = "pip requirements.txt"
    except Exception as exc:  # noqa: BLE001 - report any parse error to UI
        return jsonify({"error": f"Could not parse manifest: {exc}"}), 400

    if not dependencies:
        return jsonify({"error": f"No pinned dependencies found in the {kind}."}), 400

    try:
        osv_response = query_osv(dependencies)
    except requests.RequestException as exc:
        return jsonify({"error": f"OSV.dev request failed: {exc}"}), 502

    report = summarize(dependencies, osv_response)
    report["manifest_kind"] = kind
    report["dependencies"] = dependencies
    return jsonify(report)


@app.route("/api/sample/<name>")
def api_sample(name: str):
    """Serve a built-in sample manifest so users can try the scanner instantly."""
    safe = re.sub(r"[^A-Za-z0-9_.-]", "", name)
    path = Path(__file__).parent / "samples" / safe
    if not path.exists():
        return jsonify({"error": "Sample not found."}), 404
    return path.read_text(), 200, {"Content-Type": "text/plain; charset=utf-8"}


if __name__ == "__main__":
    # Listen on localhost only - this tool is educational, not production-ready.
    app.run(host="127.0.0.1", port=5000, debug=True)
