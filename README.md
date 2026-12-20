# ioc-triage-cli

![Tests](https://github.com/TimOdemchuk/IOC-Triage-CLI/actions/workflows/tests.yml/badge.svg)

Python CLI tool that defangs IOCs, enriches IPs with AbuseIPDB and domains/Urls/Hashes with VirusTotal v3, caches results for 24 hours, and exports risk scored CSV reports.

## Features
- Detects IP, domain, URL, and SHA256 hashes
- Safely formats links/IPs (`8[.]8[.]8[.]8`, `hxxps://...`)
- Checks IPs with AbuseIPDB and domains, URLs, and hashes with VirusTotal v3, rating them from LOW to CRITICAL (modify in `src/scorer.py`)
- Caches lookups in `data/cache.json` for 24 hours to avoid rate limits
- Batch mode (`csv` or `--csv`) to run through `data/sample_alerts.csv`, sort by its risk and export its results to `data/report.csv`
- Direct CLI flags via `argparse` (`--csv`, `--out`, `--no-cache`) plus a interactive menu

## Setup
```bash
pip install -r requirements.txt
cp .env.example .env
```

Add your `ABUSEIPDB_API_KEY` and `VIRUSTOTAL_API_KEY` to `.env`.

## Usage
```bash
# Single lookup
python main.py 8.8.8.8
python main.py https://google.com

# Batch CSV mode (exports go to data/report.csv by default)
python main.py --csv data/sample_alerts.csv
python main.py --csv data/sample_alerts.csv --out data/custom_report.csv

# Extract and triage IOCs from a file
python main.py --extract C:\Windows\System32\drivers\etc\hosts --out data\report.csv
"SRC=192.168.1.5 DST=8.8.8.8 url=hxxp[:]//example[.]com/test" | python main.py --extract - --out data\report.csv

# Bypass cache for a fresh lookup
python main.py 8.8.8.8 --no-cache
python main.py --csv data/sample_alerts.csv --no-cache

# Interactive mode
python main.py
```
## Scoring and Caching
- **AbuseIPDB Thresholds:** `LOW` (0–19), `MEDIUM` (20–49), `HIGH` (50–79), `CRITICAL` (80+)
- **VirusTotal Thresholds (malicious engines):** `LOW` (0), `MEDIUM` (1), `HIGH` (2–4), `CRITICAL` (5+) — can modify in `src/scorer.py`
- **Caching:** Results save to `data/cache.json` for 24 hours to help stay under rate limits. Use `--no-cache` to force fresh lookups (also updates the cache).

## Output CSV (`data/report.csv`)
Columns: `verdict, score, ioc, type, source, event, reason`
- `verdict` / `score`: Risk tier and 0–100 score
- `ioc` / `type`: Defanged indicator and type (`ip`, `domain`, `url`, `hash`)
- `source` / `reason`: API used (`AbuseIPDB` or `VirusTotal`) and score summary
- `event`: Original event label from the input CSV

## Demo
![Demo](assets/screenshot.png)