# ThreatLens

ThreatLens is a modern cybersecurity threat intelligence web application for vulnerability monitoring, exploit-aware CVE triage, and IP/domain/URL reputation analysis.

It combines a Flask backend, server-side threat intelligence API calls, NVD CVE ingestion, FIRST EPSS enrichment, CISA KEV awareness, VirusTotal and AbuseIPDB reputation checks, vanilla JavaScript, and Chart.js visualizations.

## Highlights

- Multi-page product-style interface with Home, Platform, Dashboard, Reputation, and About pages
- Live CVE feed from the NVD CVE 2.0 API
- Exploit-aware prioritization using CVSS, EPSS, severity, and CISA KEV signals
- Operational risk tiers: `URGENT`, `ELEVATED`, `WATCH`, and `LOW`
- Filterable CVE table by keyword, severity, risk tier, KEV status, and date range
- CVE statistics dashboard with Chart.js visualizations
- Recent alerts panel for the highest-priority vulnerabilities
- IP/domain/URL reputation checker using VirusTotal and AbuseIPDB
- All third-party API calls handled server-side in Python
- One-hour in-memory NVD and EPSS caching to reduce rate-limit pressure
- Dark/light mode theme toggle
- Responsive UI for desktop and mobile

## Pages

```text
/            Product landing page
/platform    Platform overview
/dashboard   Live CVE intelligence console
/reputation  IP/domain/URL reputation checker
/about       Threat intelligence explainer
```

## Tech Stack

- Python 3.10+
- Flask
- Requests
- python-dotenv
- Vanilla JavaScript
- Chart.js
- Lucide icons
- Google Fonts

## Project Structure

```text
.
├── app.py
├── requirements.txt
├── README.md
├── SECURITY.md
├── .env.example
├── .gitignore
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── platform.html
│   ├── dashboard.html
│   ├── reputation.html
│   ├── about.html
│   └── 404.html
├── static/
│   ├── css/styles.css
│   └── js/app.js
└── threatlens/
    └── services/
        ├── cache.py
        ├── nvd.py
        └── reputation.py
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

## API Key Configuration

ThreatLens can run without API keys, but reputation checks and higher NVD rate limits require configuration.

Edit `.env`:

```bash
NVD_API_KEY=your_optional_nvd_key
VIRUSTOTAL_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
FLASK_DEBUG=true
```

Where to get keys:

- NVD API key: https://nvd.nist.gov/developers/request-an-api-key
- VirusTotal API key: https://www.virustotal.com/gui/my-apikey
- AbuseIPDB API key: https://www.abuseipdb.com/account/api

Important: never commit `.env` or real API keys. This repository includes `.env.example` only.

## Running Locally

```bash
flask --app app run --debug
```

Open:

```text
http://127.0.0.1:5000
```

## Backend API

```text
GET  /api/cves?q=&severity=&risk=&kev=&start=&end=
GET  /api/stats?q=&severity=&risk=&kev=&start=&end=
GET  /api/alerts
POST /api/reputation
```

Example reputation request:

```bash
curl -X POST http://127.0.0.1:5000/api/reputation \
  -H "Content-Type: application/json" \
  -d '{"indicator":"8.8.8.8"}'
```

## Intelligence Sources

- NVD CVE API 2.0: vulnerability records, CVSS, CPE data, and KEV-related fields
- FIRST EPSS API: exploit probability and percentile scores
- VirusTotal API v3: IP, domain, and URL reputation
- AbuseIPDB API v2: IP abuse confidence, reports, country, and ISP enrichment

## Security Notes

- API keys are loaded from environment variables and used only server-side.
- `.env` is ignored by Git.
- The frontend never receives VirusTotal, AbuseIPDB, or NVD keys.
- Reputation scanning is a threat intelligence lookup, not a full vulnerability scan.
- Add authentication before exposing this app outside a trusted environment.

## Production Recommendations

- Run behind a production WSGI server such as Gunicorn or uWSGI.
- Put the app behind authentication and HTTPS.
- Move in-memory caching to Redis or another shared cache for multi-worker deployments.
- Store secrets in a proper secret manager.
- Add request rate limiting before exposing public endpoints.
- Monitor third-party API usage and quotas.

## Troubleshooting

If CVEs do not load:

- Check your internet connection.
- Wait and retry if NVD rate limits are active.
- Add an `NVD_API_KEY` for better limits.

If reputation results say a provider is not configured:

- Add the missing key to `.env`.
- Restart Flask after editing `.env`.

If AbuseIPDB says it supports IP lookups:

- That is expected for domains and URLs. AbuseIPDB checks IP addresses.

## Pre-Push Checklist

Before pushing to GitHub:

```bash
git status
python3 -m compileall app.py threatlens
```

Confirm:

- `.env` is not present in `git status`.
- Real API keys are not committed.
- `.DS_Store` files are not committed.
- `.env.example`, `.gitignore`, `README.md`, and `SECURITY.md` are included.
