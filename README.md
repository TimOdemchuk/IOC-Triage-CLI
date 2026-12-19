# ioc-triage-cli

Simple python CLI tool that formats links/IPs safely, checks IP addresses with AbuseIPDB. Caches results locally for 24 hours, and prints a risk level.

## Features
- Detects IP, domain, URL, and SHA256 hashes
- Safely formats links/IPs (`8[.]8[.]8[.]8`, `hxxps://...`)
- Checks IPs with AbuseIPDB and rates them from LOW to CRITICAL (easy to modify in `scorer.py`)
- Caches lookups in `cache.json` to avoid repeated API calls and rate limits
- Batch mode (`csv`) to run through `sample_alerts.csv` and sort by risk

## Demo
![Demo](assets/screenshot.png)