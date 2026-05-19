# Dependency Vulnerability Scanner

A small, educational Python web app that scans dependency manifests (`requirements.txt` for pip, `package.json` for npm) against the [OSV.dev](https://osv.dev) vulnerability database and shows results in your browser.

It is intentionally small (one Flask file, one HTML file) so you can read it end-to-end and understand exactly how a modern dependency scanner works.

## What it does

1. You paste or upload a dependency manifest.
2. The backend parses it into a list of `(ecosystem, package, version)` triples.
3. It sends a single batched query to the public OSV.dev API.
4. For every vulnerable package OSV returns, it fetches the full advisory and extracts severity, summary, fixed version, and references.
5. The web UI displays the findings, sorted worst-first.

No data is stored on disk. All scanning happens in-memory.

## Run it

```bash
cd security-scanner
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open <http://127.0.0.1:5000> and click "Load sample requirements.txt" to try it instantly.

## File layout

```
security-scanner/
├── app.py                 # Flask backend + scanner logic (all in one file)
├── requirements.txt       # Dependencies for the scanner itself
├── templates/
│   └── index.html         # Single-page UI (vanilla HTML/CSS/JS)
├── samples/
│   ├── requirements.txt   # Pre-made pip manifest with known-vulnerable versions
│   └── package.json       # Pre-made npm manifest with known-vulnerable versions
└── README.md
```

## How it works — annotated tour

The code in `app.py` is split into four numbered sections that map directly to the steps a real scanner takes.

### 1. Parsing the manifest

For pip we use a regular expression that accepts the common pinning operators (`==`, `===`, `~=`, `>=`). Anything more (full PEP 508 marker parsing, environment constraints, etc.) is intentionally out of scope.

For npm we read the `dependencies`, `devDependencies`, and `optionalDependencies` sections of `package.json`. Semver range prefixes like `^` and `~` are stripped to get a concrete lower-bound version.

Real-world scanners also resolve full lock files (`poetry.lock`, `package-lock.json`, `Pipfile.lock`) so that transitive dependencies are checked too. That is the single biggest improvement you could make to this codebase.

### 2. Querying OSV.dev

OSV is a unified database of vulnerabilities across many ecosystems (PyPI, npm, Maven, Go, RubyGems, crates.io, and more). Two important properties for an educational scanner:

- It is **free and unauthenticated** — no API key needed.
- It supports a **batch query** endpoint, so we can ask about every dependency in a single round-trip instead of one HTTP request per package.

The batch response only contains vulnerability IDs (`CVE-…`, `GHSA-…`, `PYSEC-…`). To show severity and remediation info in the UI, we follow up with one `GET /v1/vulns/<id>` per finding.

### 3. Summarising findings

OSV records carry severity in a few different places depending on who imported them. We try, in order:

1. `database_specific.severity` — used by GitHub-sourced GHSA records.
2. The numeric base score inside a CVSS v3 vector under `severity[].score`.

If neither is present, we mark the finding `UNKNOWN`. A real scanner would also normalise EPSS scores, deduplicate aliases, and apply your project's policy (e.g. "fail CI on HIGH or above").

The "fixed version" comes from the OSV `ranges[].events[].fixed` field, which tells you the minimum version that contains the patch.

### 4. Serving the UI

`/api/scan` accepts either an uploaded file or pasted text. It returns a JSON report that the front-end renders.

`/api/sample/<name>` serves the bundled sample manifests so you can try the scanner with one click.

## Things to try (suggested exercises)

If you want to keep learning, here are some natural extensions in increasing difficulty:

1. Add support for `poetry.lock` and `package-lock.json` so transitive deps are scanned.
2. Cache the OSV detail responses (they rarely change) in a small SQLite file.
3. Add a CLI mode (`python app.py scan path/to/requirements.txt`) that re-uses the same parsing/query functions.
4. Add a CycloneDX or SARIF export option so the report can be fed into other tools.
5. Add a "fail threshold" flag for CI (e.g. exit non-zero if any HIGH finding is present).
6. Add SAST-style checks: a regex pass over uploaded source for hardcoded secrets.

## Security notes

This project is **for learning, not for production**. In particular:

- It binds to `127.0.0.1` only. Don't expose it on the public internet without authentication, rate limiting, and stricter input validation.
- It runs Flask in debug mode for easier iteration. Turn `debug=False` and serve via a real WSGI server (gunicorn, uWSGI) before sharing it.
- OSV findings have false negatives. Always cross-reference critical findings with the upstream advisory linked in the references list.

## Credits

- Vulnerability data: [OSV.dev](https://osv.dev) (Open Source Vulnerabilities, maintained by Google with contributions from GitHub, PyPA, RustSec, and others).
- The scanner code is original and MIT-licensed; do whatever you like with it.
