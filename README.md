![WhatsMyName](whatsmyname.png)

# WhatsMyName Local

[![License: CC BY-SA 4.0](https://img.shields.io/badge/license-CC--BY--SA--4.0-lightgrey)](http://creativecommons.org/licenses/by-sa/4.0/)
[![Sites tracked](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FWebBreacher%2FWhatsMyName%2Fmain%2Fwmn-data.json&query=%24.sites.length&label=sites&color=blue)](wmn-data.json)
[![Categories](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FWebBreacher%2FWhatsMyName%2Fmain%2Fwmn-data.json&query=%24.categories.length&label=categories&color=blue)](wmn-data.json)
[![Contributors](https://img.shields.io/github/contributors/WebBreacher/WhatsMyName)](https://github.com/WebBreacher/WhatsMyName/graphs/contributors)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)
[![GitHub Stars](https://img.shields.io/github/stars/WebBreacher/WhatsMyName?style=social)](https://github.com/WebBreacher/WhatsMyName/stargazers)

A local, modern username-discovery dashboard built on the community-maintained WhatsMyName dataset. Enter a username, scan supported public websites, watch progress in real time, filter results, open discovered profiles, and export the results as JSON or CSV.

This is a personal local application built on the original WhatsMyName project. The dataset, schema, attribution, and license are preserved. The application code in this repository provides the local FastAPI backend, asynchronous scanner, and responsive web interface.

## Local enhancement credits

This fork and local application enhancement was developed and maintained by **Shariq Khan**.

The local contribution includes:

- A Python/FastAPI backend for running WhatsMyName scans locally.
- An asynchronous scanning engine with controlled concurrency, timeouts, retries, and clear result statuses.
- Dataset parsing, URL generation, detection handling, failure isolation, and API endpoints.
- The responsive security-dashboard interface and improved user experience.
- Live progress updates, search and status filters, scan history, and JSON/CSV exports.
- Automated tests using mocked HTTP requests.

The original WhatsMyName dataset and its detection rules remain credited to the WebBreacher/WhatsMyName community and are not claimed as original work in this fork.

## Features

- Uses `wmn-data.json` as the source of truth; no separate hard-coded website list.
- Supports dataset-defined GET and POST checks, profile URLs, headers, and detection rules.
- Controlled asynchronous scanning with configurable concurrency, timeouts, delays, retries, and user agent.
- Isolates failures so one unavailable website does not stop the full scan.
- Reports `FOUND`, `NOT FOUND`, `ERROR`, and `RATE LIMITED` results.
- Live progress updates with total, completed, found, not-found, error, and rate-limited counts.
- Search and status filters, with `FOUND` selected by default after a scan.
- Local scan history for the current application session.
- JSON and CSV export.
- No cloud database or external service is required for the application itself.

## Screenshots and project images

The original project images remain in the repository:

- `whatsmyname.png` — project banner used above.
- `whatsmyname-logo.png` — original project logo asset.

## Project structure

```text
WhatsMyName/
├── wmn-data.json              # Preserved WhatsMyName dataset
├── wmn-data-schema.json       # Dataset schema
├── backend/
│   ├── main.py                # FastAPI application
│   ├── config.py              # Environment-backed settings
│   ├── api/manager.py         # In-memory scan lifecycle and exports
│   └── scanner/
│       ├── engine.py          # Async HTTP scanner and detection logic
│       ├── parser.py          # Dataset loading and validation
│       └── models.py          # Scanner data models and statuses
├── frontend/
│   ├── index.html             # Dashboard markup
│   ├── app.css                # Responsive dashboard styling
│   └── app.js                 # Scan polling, filters, history, exports
├── scripts/checker/           # Existing dataset validation utility
├── tests/                     # Mocked scanner and API tests
├── requirements.txt
└── README.md
```

## Installation

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m backend.main
```

### macOS or Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m backend.main
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) in your browser.

For development with automatic reload:

```bash
python -m uvicorn backend.main:app --reload
```

## Configuration

The application has sensible defaults and can be configured with environment variables:

| Variable | Default | Description |
|---|---:|---|
| `REQUEST_TIMEOUT` | `10` | Per-request timeout in seconds |
| `MAX_CONCURRENCY` | `10` | Maximum simultaneous requests |
| `USER_AGENT` | Local application user agent | HTTP user agent |
| `MAX_RETRIES` | `1` | Retries for connection and timeout failures |
| `REQUEST_DELAY` | `0` | Delay between requests in seconds |
| `WMN_DATA_FILE` | `wmn-data.json` | Optional path to a compatible dataset |

Example in PowerShell:

```powershell
$env:MAX_CONCURRENCY = "5"
$env:REQUEST_DELAY = "1"
$env:REQUEST_TIMEOUT = "15"
python -m backend.main
```

The scanner is designed for responsible public requests. It does not bypass CAPTCHA, authentication, Cloudflare, access controls, or anti-bot protections. Rate-limited or blocked sites are reported instead of being forcefully bypassed.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Health and active configuration |
| `GET` | `/api/sites` | Active site metadata from the dataset |
| `POST` | `/api/scan` | Start a scan; body: `{"username":"example"}` |
| `GET` | `/api/scan/{scan_id}` | Poll progress and results |
| `GET` | `/api/history` | Current local-session scan history |
| `GET` | `/api/scan/{scan_id}/export.json` | Download JSON results |
| `GET` | `/api/scan/{scan_id}/export.csv` | Download CSV results |

Example:

```bash
curl -X POST http://127.0.0.1:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"username":"example"}'
```

## Testing

Tests use mocked HTTP transports and do not depend on live websites:

```bash
python -m pytest tests -q
```

Coverage includes dataset parsing, URL generation, detection rules, malformed site definitions, timeouts, connection failures, unexpected responses, rate limiting, concurrency, API lifecycle, and exports.

## Responsible use and limitations

Only scan usernames and websites where you have a legitimate reason and permission to make requests. Website behavior, profile URLs, response codes, and detection strings can change. A `FOUND` result is an indication based on the dataset rule; it is not proof of identity. A `NOT FOUND`, `ERROR`, or `RATE LIMITED` result can be inconclusive.

## Attribution and license

The underlying WhatsMyName dataset is maintained by the WebBreacher/WhatsMyName community and was created by Micah Hoffman. This repository preserves the original `LICENSE.md`, `wmn-data.json`, and `wmn-data-schema.json`.

The dataset and derived adaptations are licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](http://creativecommons.org/licenses/by-sa/4.0/). When redistributing this project, keep the attribution and license terms, and share dataset adaptations under the same license.

The local application code in this repository is provided as an enhancement around that dataset. See [LICENSE.md](LICENSE.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for the complete project terms and guidance.
