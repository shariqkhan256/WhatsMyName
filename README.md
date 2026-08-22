![WhatsMyName](whatsmyname.png)

# WhatsMyName Local

**One username. Hundreds of platforms. One local dashboard.**

[![License: CC BY-SA 4.0](https://img.shields.io/badge/license-CC--BY--SA--4.0-lightgrey)](http://creativecommons.org/licenses/by-sa/4.0/)
[![Sites tracked](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FWebBreacher%2FWhatsMyName%2Fmain%2Fwmn-data.json&query=%24.sites.length&label=sites&color=blue)](wmn-data.json)
[![Categories](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FWebBreacher%2FWhatsMyName%2Fmain%2Fwmn-data.json&query=%24.categories.length&label=categories&color=blue)](wmn-data.json)
[![Contributors](https://img.shields.io/github/contributors/WebBreacher/WhatsMyName)](https://github.com/WebBreacher/WhatsMyName/graphs/contributors)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)
[![GitHub Stars](https://img.shields.io/github/stars/WebBreacher/WhatsMyName?style=social)](https://github.com/WebBreacher/WhatsMyName/stargazers)
[![Maintainer](https://img.shields.io/badge/maintainer-Shariq%20Khan-informational)](#local-enhancement-credits)

**WhatsMyName Local** is a self-hosted, local-first OSINT dashboard for username enumeration, built around the community-maintained [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) dataset. Point it at a username, and it fans out an asynchronous, rate-limit-aware scan across every site defined in the dataset — live progress, filterable results, scan history, and one-click JSON/CSV export, all running on your own machine with no cloud dependency.

Designed, built, and maintained by **[Shariq Khan](https://github.com/shariqkhan256)**, this project takes the WhatsMyName dataset out of script-and-terminal territory and turns it into a real, self-contained application — a production-shaped backend and dashboard, not a wrapper.

> **Provenance, up front:** the *detection dataset* — site definitions, URL patterns, and detection rules — is the WebBreacher/WhatsMyName project's work. The *application* — the backend, scan engine, rate-limit handling, and dashboard you're looking at — is engineered end-to-end by [Shariq Khan](https://github.com/shariqkhan256). See [Local Enhancement Credits](#local-enhancement-credits) and [Attribution and License](#attribution-and-license) below for the full breakdown.

---

## Table of contents

- [What this is](#what-this-is)
- [Local enhancement credits](#local-enhancement-credits)
- [About the developer](#about-the-developer)
- [Features](#features)
- [Architecture](#architecture)
- [How scanning works](#how-scanning-works)
- [Rate limiting and reliability](#rate-limiting-and-reliability)
- [Project structure](#project-structure)
- [Installation](#installation)
- [Configuration](#configuration)
- [API](#api)
- [Testing](#testing)
- [Responsible use and limitations](#responsible-use-and-limitations)
- [Attribution and license](#attribution-and-license)

---

## What this is

| Layer | Origin | What it provides |
|---|---|---|
| **Dataset** (`wmn-data.json`, `wmn-data-schema.json`) | WebBreacher/WhatsMyName community | Site definitions, request rules, detection logic |
| **Scan engine** (`backend/scanner/`) | Built by Shariq Khan | Async execution, concurrency control, retries, rate-limit detection |
| **API** (`backend/api/`, `backend/main.py`) | Built by Shariq Khan | FastAPI service exposing scans, history, and exports |
| **Dashboard** (`frontend/`) | Built by Shariq Khan | Live-updating, filterable, exportable web UI |

Nothing here replaces or forks the dataset's mission — it's the same source of truth, run through a local scanning and reporting layer engineered from the ground up by Shariq Khan, instead of a script or a third-party hosted service.

## Local enhancement credits

The entire local application layer — everything outside the dataset itself — was designed, engineered, and is maintained by **Shariq Khan**:

- FastAPI backend and API surface for running scans locally
- Asynchronous scanning engine with controlled concurrency, timeouts, retries, and request delays
- Rate-limit-aware handling with a dedicated `RATE LIMITED` result state
- Dataset parsing, validation, URL generation, and detection handling
- Failure isolation so one unreachable site never stalls the scan
- The responsive, security-dashboard-style frontend
- Live scan progress, search/status filters, and local scan history
- JSON and CSV export
- Automated test suite built on mocked HTTP requests

Every piece of the system between "you type a username" and "you have exportable, filtered results in a live dashboard" — API design, async architecture, failure handling, UI — is [Shariq Khan's](https://github.com/shariqkhan256) build. The dataset and its detection rules are **not** claimed as original work here — full credit remains with the WebBreacher/WhatsMyName community and creator Micah Hoffman. This project exists to make that dataset genuinely usable as a local, inspectable tool rather than to compete with or replace it.

## About the developer

**[Shariq Khan](https://github.com/shariqkhan256)** built WhatsMyName Local as a full-stack, security-tooling-flavored application: an async Python backend, a rate-limit-aware scanning engine, and a responsive frontend, wired together into a coherent local OSINT tool rather than a collection of scripts. If you're evaluating this repository for engineering quality, the backend (`backend/scanner/engine.py`, `backend/api/manager.py`) and the mocked-transport test suite (`tests/`) are the best places to see that craftsmanship directly.

## Features

- **Dataset-driven, not hard-coded** — `wmn-data.json` is the single source of truth; no separate site list to maintain.
- **Full check support** — dataset-defined GET/POST checks, profile URL templates, custom headers, and detection rules.
- **Controlled concurrency** — configurable parallelism instead of firing every request at once.
- **Four clear result states** — `FOUND`, `NOT FOUND`, `RATE LIMITED`, `ERROR`.
- **Failure isolation** — one broken or slow site never blocks the rest of the scan.
- **Live progress** — total, completed, found, not-found, error, and rate-limited counters update as the scan runs.
- **Search and status filters** — `FOUND` is selected by default once a scan finishes.
- **Local scan history** — review prior scans from the current session.
- **JSON and CSV export** — take results out of the dashboard and into your own workflow.
- **No cloud, no external service** — the application itself runs entirely on your machine.

## Architecture

```text
┌─────────────────────────────┐
│         Browser UI           │
│  frontend/index.html/app.js  │
│  live progress · filters ·   │
│  history · export            │
└──────────────┬───────────────┘
               │ HTTP (poll)
┌──────────────▼───────────────┐
│        FastAPI backend        │
│         backend/main.py       │
│  ┌──────────────────────────┐ │
│  │   api/manager.py         │ │
│  │   scan lifecycle,        │ │
│  │   history, exports       │ │
│  └─────────────┬────────────┘ │
│  ┌─────────────▼────────────┐ │
│  │   scanner/engine.py      │ │
│  │   async HTTP scanning,   │ │
│  │   concurrency, retries,  │ │
│  │   delays, timeouts       │ │
│  ├───────────────────────────┤
│  │   scanner/parser.py      │ │
│  │   dataset load/validate  │ │
│  ├───────────────────────────┤
│  │   scanner/models.py      │ │
│  │   status + result models │ │
│  └───────────────────────────┘ │
└──────────────┬───────────────┘
               │ reads
┌──────────────▼───────────────┐
│  wmn-data.json (dataset)      │
│  wmn-data-schema.json         │
└───────────────────────────────┘
```

Every box above `wmn-data.json` — API, scanner, dashboard — is [Shariq Khan's](https://github.com/shariqkhan256) implementation. Everything below the API layer is stateless with respect to the outside world except for outbound HTTP checks — no database, no persistent external service, no background daemons beyond the running scan.

## How scanning works

1. **Submit** — `POST /api/scan` with a username starts a scan and returns a `scan_id`.
2. **Load** — `scanner/parser.py` validates the active dataset against `wmn-data-schema.json` and builds the list of sites to check.
3. **Dispatch** — `scanner/engine.py` issues checks asynchronously, bounded by `MAX_CONCURRENCY`, honoring each site's GET/POST definition, headers, and detection rule.
4. **Classify** — each response is resolved into one of four states:

   | State | Meaning |
   |---|---|
   | `FOUND` | Response matched the dataset's detection rule for an existing account |
   | `NOT FOUND` | Response matched the "account does not exist" condition |
   | `RATE LIMITED` | Site responded in a way consistent with throttling/blocking |
   | `ERROR` | Timeout, connection failure, or unexpected response after retries |

5. **Isolate** — a failure or slow response on one site is contained to that site's result; the rest of the scan proceeds independently.
6. **Report** — `GET /api/scan/{scan_id}` is polled by the dashboard for live counts and results; completed scans can be exported or reviewed via `/api/history`.

## Rate limiting and reliability

The engine is built to be a good citizen on the public internet, not to defeat protections put in place by site operators:

- **Controlled concurrency** — `MAX_CONCURRENCY` caps simultaneous in-flight requests.
- **Request delays** — `REQUEST_DELAY` adds spacing between requests where needed.
- **Bounded retries** — `MAX_RETRIES` retries transient connection/timeout failures, then reports `ERROR` rather than retrying indefinitely.
- **Timeout handling** — `REQUEST_TIMEOUT` bounds how long any single check can take.
- **Explicit rate-limit detection** — throttling responses are surfaced as a distinct `RATE LIMITED` state instead of being silently retried or misreported as `NOT FOUND`.
- **Failure isolation** — problems on one site never cascade into the rest of the scan.

This project does **not** attempt to bypass CAPTCHAs, authentication, Cloudflare, or other anti-bot protections. A blocked or throttled site is reported as such, not forced through.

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

Sensible defaults are built in; override any of them with environment variables:

| Variable | Default | Description |
|---|---:|---|
| `REQUEST_TIMEOUT` | `10` | Per-request timeout in seconds |
| `MAX_CONCURRENCY` | `10` | Maximum simultaneous requests |
| `USER_AGENT` | Local application user agent | HTTP user agent |
| `MAX_RETRIES` | `1` | Retries for connection and timeout failures |
| `REQUEST_DELAY` | `0` | Delay between requests in seconds |
| `WMN_DATA_FILE` | `wmn-data.json` | Optional path to a compatible dataset |

Example (PowerShell):

```powershell
$env:MAX_CONCURRENCY = "5"
$env:REQUEST_DELAY = "1"
$env:REQUEST_TIMEOUT = "15"
python -m backend.main
```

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

Example poll response shape:

```json
{
  "scan_id": "8f1e2c4a",
  "status": "running",
  "total": 640,
  "completed": 210,
  "found": 12,
  "not_found": 190,
  "rate_limited": 4,
  "error": 4
}
```

## Testing

Tests run against mocked HTTP transports — no live network calls, no dependency on real site availability:

```bash
python -m pytest tests -q
```

Coverage includes dataset parsing, URL generation, detection rules, malformed site definitions, timeouts, connection failures, unexpected responses, rate limiting, concurrency, API lifecycle, and exports.

## Responsible use and limitations

Only scan usernames and websites where you have a legitimate reason and permission to make requests. Website behavior, profile URLs, and detection strings can change without notice, and results are indicative rather than authoritative:

- A `FOUND` result reflects a match against the dataset's detection rule — it is **not** proof of identity.
- `NOT FOUND`, `ERROR`, and `RATE LIMITED` results can all be inconclusive rather than definitive.
- This tool does not attempt to bypass CAPTCHAs, authentication, Cloudflare, or other anti-bot protections.

## Attribution and license

The underlying WhatsMyName dataset is maintained by the WebBreacher/WhatsMyName community and was created by Micah Hoffman. This repository preserves the original `LICENSE.md`, `wmn-data.json`, and `wmn-data-schema.json`.

The dataset and derived adaptations are licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](http://creativecommons.org/licenses/by-sa/4.0/). When redistributing this project, keep the attribution and license terms, and share dataset adaptations under the same license.

**The entire local application — backend, scanner, API, and dashboard — is designed, built, and maintained by Shariq Khan.** See [LICENSE.md](LICENSE.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for complete project terms and guidance.
