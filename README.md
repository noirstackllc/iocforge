# IOCForge

[![PyPI](https://img.shields.io/pypi/v/iocforge-cli)](https://pypi.org/project/iocforge-cli/) [![GitHub](https://img.shields.io/badge/source-GitHub-181717)](https://github.com/noirstackllc/iocforge)

Offline threat indicator extraction and normalization for incident responders, threat-intelligence analysts, and OSINT workflows.

**Features:** extracts IPv4 addresses, domains, HTTP(S) URLs, MD5, SHA-1, and SHA-256 hashes; refangs common `hxxp`, `[.]`, `(.)`, and `[:]` notation; deduplicates; exports JSON, CSV, and basic STIX 2.1 Indicator bundles. Does **not** make network requests, scan hosts, or enrich indicators.

## Installation

Python 3.10+:

```bash
pip install iocforge-cli
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Examples

```bash
iocforge extract report.txt
iocforge extract report.txt --format csv --output indicators.csv
iocforge extract report.txt --format stix --output indicators.stix.json
cat report.txt | iocforge extract - --include-private
python -m iocforge extract report.txt
```

## Library API

```python
from iocforge import extract, export_json
print(export_json(extract("Observed hxxps://bad[.]example/path and 8.8.8.8")))
```

## Development

```bash
python -m pytest -q
ruff check .
python -m build
```

## Security and limitations

- Only process reports you have permission to handle. Reports may contain sensitive URLs or identifiers; review output before sharing.
- No automatic threat verdict: a matched indicator is **not** proof of malicious activity.
- Domain parsing is heuristic (not Public Suffix List-aware). IPv6, emails, and nested URL artifacts are not supported in v0.1.0.
- URLs containing embedded credentials are skipped. URL fragments are removed.
- By default, non-global IPv4 addresses are excluded; `--include-private` includes them.
- STIX output is a minimal Indicator bundle, not a complete threat-intelligence knowledge model. Consumers should validate it against their own STIX tooling.
- Extracted indicators are never queried or contacted by IOCForge.

## Publishing

After updating the package version, push the matching tag (for example,
`v0.1.1`). GitHub Actions verifies the tag, builds the distributions, validates
them with Twine, and publishes using the repository's `PYPI_API_TOKEN` Actions
secret. Ordinary branch pushes never publish a release.

Copyright © 2026 Hira Barton and Noir Stack LLC. Licensed under the
[Proprietary Software License - Free Use, No Modification](https://github.com/noirstackllc/iocforge/blob/main/LICENSE).

## Notice

Copyright (c) 2026 Hira Barton and Noir Stack LLC. All rights reserved. See
[NOTICE](https://github.com/noirstackllc/iocforge/blob/main/NOTICE).
