![WhatsMyName](whatsmyname.png)

# WhatsMyName Local OSINT

**One identifier in. A correlated identity profile out. Everything runs on your machine.**

[![License: CC BY-SA 4.0](https://img.shields.io/badge/license-CC--BY--SA--4.0-lightgrey)](http://creativecommons.org/licenses/by-sa/4.0/)
[![Sites tracked](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FWebBreacher%2FWhatsMyName%2Fmain%2Fwmn-data.json&query=%24.sites.length&label=sites&color=blue)](wmn-data.json)
[![Categories](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FWebBreacher%2FWhatsMyName%2Fmain%2Fwmn-data.json&query=%24.categories.length&label=categories&color=blue)](wmn-data.json)
[![Contributors](https://img.shields.io/github/contributors/WebBreacher/WhatsMyName)](https://github.com/WebBreacher/WhatsMyName/graphs/contributors)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)
[![GitHub Stars](https://img.shields.io/github/stars/WebBreacher/WhatsMyName?style=social)](https://github.com/WebBreacher/WhatsMyName/stargazers)
[![Maintainer](https://img.shields.io/badge/maintainer-Shariq%20Khan-informational)](#local-enhancement-credits)

**WhatsMyName Local OSINT** is a self-hosted, passive OSINT investigation console built around the community-maintained [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) dataset. Give it a **username, email address, phone number, domain, full name or profile URL** and it:

1. **classifies the target** and derives candidate usernames (email local-parts, name permutations),
2. **sweeps 700+ sites** from the WhatsMyName dataset with an async, rate-limit-aware engine,
3. **enriches hits** through 22 public platform APIs (GitHub, GitLab, Keybase, Reddit, Hacker News, Bluesky, Mastodon, Telegram, Gravatar, dev.to, Docker Hub, npm, Codeforces, Chess.com, Lichess, Stack Overflow, Codewars, LeetCode, Steam, Medium, crates.io, PyPI) plus OpenGraph metadata from every other discovered profile,
4. runs **phone intelligence** (libphonenumber: country, carrier, line type, formats) and **passive email and domain recon** (PGP keyservers, git commit identities, breach exposure; DNS over HTTPS, SPF/DMARC/CAA analysis, RDAP/WHOIS, certificate-transparency subdomains, Wayback Machine, HTTP fingerprinting, IP/ASN),
5. runs **web reconnaissance**: search-engine dorks, an identity **crawler** that follows the person's own sites, link-in-bio pages and linked profiles, **recursive pivoting** on newly found handles, and **avatar perceptual hashing**,
6. **correlates everything** into one identity profile: names, locations, organisations, emails, phones, avatars, linked identities, an activity timeline, an exposure score, identity clusters and recommended pivots,
7. **analyses behaviour**: pattern-of-life timezone inference checked against the claimed location, cross-account stylometry, interests, Wayback profile history, EXIF/GPS, network exposure, tracking-ID correlation and an exposure self-audit with fixes,
8. presents it in a live dashboard with an **identity link graph**, **voice control**, **slash commands**, an optional **AI analyst**, **hashed evidence capture**, **monitoring alerts**, and **HTML/PDF/GraphML/STIX** exports, behind **sign-in, roles and a tamper-evident audit log**.

Designed, built, and maintained by **[Shariq Khan](https://github.com/shariqkhan256)**, this project takes the WhatsMyName dataset out of script-and-terminal territory and turns it into a real, self-contained application — a production-shaped backend and dashboard, not a wrapper.

> **Provenance, up front:** the *detection dataset* — site definitions, URL patterns, and detection rules — is the WebBreacher/WhatsMyName project's work. The *application* — the backend, scan engine, rate-limit handling, and dashboard you're looking at — is engineered end-to-end by [Shariq Khan](https://github.com/shariqkhan256). See [Local Enhancement Credits](#local-enhancement-credits) and [Attribution and License](#attribution-and-license) below for the full breakdown.

---

## Table of contents

- [What this is](#what-this-is)
- [Local enhancement credits](#local-enhancement-credits)
- [About the developer](#about-the-developer)
- [Features](#features)
- [Methodology: techniques adopted from open-source OSINT tools](#methodology-techniques-adopted-from-open-source-osint-tools)
- [v4: analysis, case management and ethics](#v4-analysis-case-management-and-ethics)
- [Investigation pipeline](#investigation-pipeline)
- [Identity correlation](#identity-correlation)
- [Voice control and commands](#voice-control-and-commands)
- [Architecture](#architecture)
- [How scanning works](#how-scanning-works)
- [Rate limiting and reliability](#rate-limiting-and-reliability)
- [Project structure](#project-structure)
- [Installation](#installation)
- [Docker](#docker)
- [Command-line usage](#command-line-usage)
- [Configuration](#configuration)
- [API](#api)
- [Testing](#testing)
- [Responsible use and limitations](#responsible-use-and-limitations)
- [Attribution and license](#attribution-and-license)

## What this is

| Layer | Origin | What it provides |
|---|---|---|
| **Dataset** (`wmn-data.json`, `wmn-data-schema.json`) | WebBreacher/WhatsMyName community | Site definitions, request rules, detection logic |
| **Scan engine** (`backend/scanner/`) | Built by Shariq Khan | Async execution, concurrency control, retries, rate-limit detection |
| **OSINT layer** (`backend/osint/`) | Built by Shariq Khan | Target analysis, platform enrichment, email/domain recon, correlation, reporting |
| **API** (`backend/main.py`, `backend/api/`) | Built by Shariq Khan | FastAPI service for investigations, scans, case files and exports |
| **Console** (`frontend/`) | Built by Shariq Khan | Live investigation dashboard, identity graph, voice control, slash commands |
| **CLI** (`backend/cli.py`) | Built by Shariq Khan | Terminal investigations that write HTML + JSON reports |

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
- The OSINT investigation layer: target analysis, 22 platform enrichers, email/domain recon, identity clustering and correlation, reporting
- Voice control, slash-command palette, identity link graph and CLI
- Phone intelligence, search-engine dorking, the identity crawler, recursive pivoting and avatar perceptual hashing
- v4: behavioural analysis (pattern of life, stylometry, topics), Wayback profile history, EXIF/GPS, network exposure, tracking-ID correlation, organisation recon, evidence capture with chain of custody, AI analyst, monitoring, SQLite case management, authentication with roles, tamper-evident audit log, retention and redaction

Every piece of the system between "you type a username" and "you have exportable, filtered results in a live dashboard" — API design, async architecture, failure handling, UI — is [Shariq Khan's](https://github.com/shariqkhan256) build. The dataset and its detection rules are **not** claimed as original work here — full credit remains with the WebBreacher/WhatsMyName community and creator Micah Hoffman. This project exists to make that dataset genuinely usable as a local, inspectable tool rather than to compete with or replace it.

## About the developer

**[Shariq Khan](https://github.com/shariqkhan256)** built WhatsMyName Local as a full-stack, security-tooling-flavored application: an async Python backend, a rate-limit-aware scanning engine, and a responsive frontend, wired together into a coherent local OSINT tool rather than a collection of scripts. If you're evaluating this repository for engineering quality, the backend (`backend/scanner/engine.py`, `backend/api/manager.py`) and the mocked-transport test suite (`tests/`) are the best places to see that craftsmanship directly.

## Features

**Targets**
- **Username**, **email**, **domain**, **full name** and **profile URL** targets, auto-detected or forced.
- Email → username candidates (`jane.doe+news@x` → `jane.doe`, `janedoe`, `jane_doe`), free-webmail detection.
- Full name → username permutations (`janedoe`, `jane.doe`, `jdoe`, `doej`, …).

**Collection (passive, public sources only)**
- **700+ site sweep** from the WhatsMyName dataset with four result states and failure isolation.
- **22 platform API enrichers**: real name, bio, location, employer, website, avatar, join date, follower counts, and platform-specific detail (GitHub languages, stars, recent repos and *commit-author emails*; Keybase *cryptographic identity proofs*; Gravatar *verified accounts*; npm maintainer emails; Codeforces rating; Reddit karma; Stack Exchange reputation across the network; Codewars and LeetCode rank; Steam; Medium posts; crates.io and PyPI packages).
- **Metadata scraping** (OpenGraph, Twitter cards, `rel="me"`) from every other discovered profile page.
- **Email intel**: MX/deliverability, disposable-provider check, Gravatar lookup by SHA-256 hash, optional Have I Been Pwned breaches.
- **Domain intel**: A/AAAA/MX/NS/TXT/CAA/SOA records, SPF/DMARC/CAA misconfiguration findings, mail provider and site-verification tokens, RDAP registrar and dates, certificate-transparency subdomains (crt.sh → Cert Spotter fallback), first Wayback capture, HTTP title, technology and missing security headers, hosting IP/ASN/geo.
- Personal websites found on profiles are **followed automatically** for domain recon.

**Analysis**
- **Identity clustering** that refuses to merge different people who share a handle (see below).
- Per-profile **confidence score with written reasons**.
- **Exposure score** (0–100) across nine exposed-data categories.
- **Activity timeline** (account creation, last activity, domain registration, first archive).
- **Pivots**: new usernames, emails and domains to investigate next, one click (or one sentence) away.
- Interests and skills inferred from languages, platforms and site categories.

**Interface**
- Live nine-phase progress, counters and a streaming investigation log.
- Tabs: Profile · Accounts · Graph · Timeline · Analysis · Intel · Web · History · Evidence · Notes · Pivots · Log.
- **Interactive force-directed identity graph** (drag, zoom, pan, hover, click to open).
- **Voice control** and **spoken briefings**, plus a **`/` command palette**.
- **Printable HTML and PDF intelligence report**, JSON case file, CSV, **GraphML** (Maltego / Gephi) and **STIX 2.1** exports.
- **Case management** in SQLite (`data/osint.db`, git-ignored): cases, several investigations per case, analyst notes.
- OPSEC toggle to stop loading remote avatar images.

**Web reconnaissance (v3)**
- **Phone targets**: validity, country/region, original carrier, line type (mobile / fixed / VoIP / toll-free…), time zones, every written format, PhoneInfoga-style dorks, manual WhatsApp/Telegram/Truecaller links.
- **Search dorking** with automatic engine fallback and one-click manual links for every query.
- **LinkedIn without login**: name, headline, company, location, education and connection count parsed from public search snippets.
- **Identity crawler**: scoped, robots.txt-respecting BFS over the person's own sites, link-in-bio pages and linked profiles.
- **Recursive pivoting**: handles from Keybase proofs, GitHub social accounts, profile links and commit identities are enriched automatically.
- **Avatar perceptual hashing**: re-used profile photos link accounts across platforms.
- **Email pivots**: PGP keyserver identities, GitHub commit authors, free breach exposure (XposedOrNot) or HIBP.

## v4: analysis, case management and ethics

**More collection**
- **Public activity timelines** from GitHub events, Hacker News, Reddit, Bluesky, Mastodon, Codeforces, dev.to, Stack Overflow and Medium: up to several hundred timestamped events per target.
- **Wayback Machine profile history**: CDX captures of each discovered profile, sampled snapshots, and the display names, bios, emails and phone numbers the person has since removed.
- **Network exposure**: open ports, CPEs and known CVEs from **Shodan InternetDB** (Shodan's existing data; this tool never scans), plus reverse-IP co-hosted domains, skipped on CDN or shared hosting where they would mean nothing.
- **Tracking-ID correlation**: Google Analytics (UA / GA4), Tag Manager, AdSense, Meta Pixel, Hotjar, Clarity and Yandex IDs read from every crawled page. The same ID on two sites is a classic common-ownership indicator.
- **Organisation recon** for domain targets: GitHub organisation and public members, staff from public search snippets, email-format inference (`first.last`, `flast`, …) with *unverified* candidate addresses, PGP keys on the domain, and a GitHub code search for leaked references to the domain (file locations only, never contents).
- **Image intelligence**: EXIF camera, software, capture time and **GPS coordinates** from photos published on the person's own pages, plus one-click reverse-image search (Google Lens, Yandex, Bing, TinEye) for every avatar.

**Behavioural analysis** (`osint/analysis.py`, scoped to the primary identity cluster)
- **Pattern of life**: an hour-of-day histogram, the quietest six-hour window, and from it an inferred UTC offset (±2 h; it assumes the activity minimum near 05:00 local reported for developer communities). The result is compared with the claimed location or the phone number's time zone and flagged *consistent*, *inconsistent* or *inconclusive*.
- **Stylometry**: character 3/4-gram and function-word similarity between accounts with at least 400 characters of authored text. It is supporting evidence only.
- **Interests and topics** from bios, posts, repository descriptions, tags, subreddits and languages.
- **Exposure self-audit**: every finding (exposed phone, breached email, commit email, EXIF GPS, archived old bios, avatar reuse, missing DMARC, exposed CVEs, …) with a severity and a **concrete fix**. Run it against yourself.
- **AI analyst** (optional, `osint/ai.py`): sends the case summary to the Claude API (`claude-opus-5-5`, structured JSON output) for a narrative, key findings with evidence and confidence, entities, inconsistencies, gaps and next passive steps. Emails and phone numbers are **masked before sending by default**, and the evidence is fenced as untrusted data so text scraped from a profile cannot act as instructions. If a request is declined, it falls back to another model on the server side (`fallbacks: "default"`). It runs only when an analyst clicks it.

**Professional workflow**
- **Evidence capture** (`osint/evidence.py`): the raw HTTP response and a full-page headless Chrome/Edge/Chromium screenshot of the strongest sources. Every file is hashed with SHA-256, and the manifest digest is written to the audit log. **Verify integrity** re-hashes everything and proves nothing changed since capture.
- **Monitoring** (`backend/monitor.py`): re-runs an investigation every 6 h, daily or weekly, and raises alerts for new or vanished accounts, changed bios, names or locations, new emails or phone numbers, new breaches and exposure-score moves.
- **Cases and notes**: every investigation belongs to a case with a stated purpose and engagement ID, and analysts keep timestamped notes on the case.

**Ethics and accountability**
- **Sign-in with roles**: the first run creates an administrator. Roles are *admin* (users, audit log, retention), *analyst* (investigate) and *viewer* (read-only, and always sees contact data masked). Passwords use PBKDF2-SHA256 with 310,000 iterations. The session cookie is HttpOnly and SameSite=Strict. A CSRF header is required on every state-changing request, and five failed logins lock the account for five minutes.
- **Tamper-evident audit log**: every sign-in, investigation (with its stated purpose and options), export, evidence access, AI run, note and admin action is chained with SHA-256 over the previous entry. Editing or deleting a past row breaks the chain, and the admin panel shows where.
- **A stated purpose is mandatory**: a new investigation needs the authorisation box *and* a written justification, both recorded.
- **Data retention**: investigations, notes and evidence older than `OSINT_RETENTION_DAYS` (default 30) are purged automatically.
- **Redaction mode** (`◐ REDACT`, `?redact=1`): masks emails and phone numbers in the console, reports and every export, for presentations and screenshots.

## Methodology: techniques adopted from open-source OSINT tools

Each collection technique is modelled on a well-known open-source tool, re-implemented natively (no external binaries) so every result feeds one correlation engine.

| Technique | Inspired by | Implementation |
|---|---|---|
| Username enumeration across 700+ sites | **WhatsMyName**, **Sherlock** | `scanner/engine.py`: dataset-driven, async, rate-limit aware |
| Platform API enrichment | **Maigret** (profile parsing) | `osint/enrichers.py`: 22 public APIs → normalised `Profile` |
| Recursive search on discovered handles | **Maigret** (recursive mode) | `investigation._recursive`: handles published on proofs / profile links / commit identities are enriched automatically |
| Phone-number analysis + format dorks | **PhoneInfoga** | `osint/phone.py`: libphonenumber validity, region, carrier, line type, time zones, 9 written formats, dork set, optional NumVerify |
| Search-engine dorking | **theHarvester**, **Recon-ng** | `osint/search.py`: per-target dork sets, DuckDuckGo → Bing → Mojeek fallback, or official Google CSE / Brave APIs |
| LinkedIn people data without login | **CrossLinked**, **theHarvester** | name / headline / company / location parsed from public LinkedIn *search-result titles and snippets* |
| Spidering for contacts | **SpiderFoot** (sfp_spider, sfp_email, sfp_phone) | `osint/crawler.py`: scoped BFS, robots.txt, schema.org `Person`, `mailto:`/`tel:`, obfuscated emails, link-in-bio JSON, rel=me |
| Email → identity pivots | **GHunt**-style pivoting, **h8mail** | PGP keyserver UIDs, GitHub commit-author search, Gravatar, XposedOrNot / HIBP breaches |
| Domain recon | **theHarvester**, **Amass** (passive), **dnsrecon** | DNS-over-HTTPS, SPF/DMARC/CAA findings, RDAP, crt.sh / Cert Spotter, Wayback, HTTP fingerprint, IP/ASN |
| Image correlation | perceptual hashing (dHash) | `osint/imagematch.py`: same avatar on two platforms → identity edge |
| Link analysis | **Maltego**-style graphs | union-find identity clusters + interactive force-directed graph; GraphML export for Maltego/Gephi |
| Profile history | **Wayback Machine** CDX research | `osint/history.py`: sampled archived snapshots diffed against the live profile |
| Infrastructure exposure | **Shodan** (InternetDB), **SpiderFoot** sfp_hackertarget | `osint/netintel.py`: ports/CVEs from existing Shodan data, reverse IP with shared-hosting suppression |
| Tracking-code correlation | **SpiderFoot** sfp_webanalytics, Bellingcat analytics-ID method | `osint/netintel.py`: 8 tracker ID formats, shared-ID detection across hosts |
| Email-format inference | **CrossLinked**, **hunter.io** methodology | `osint/org.py`: 10 formats scored against known address/name pairs |
| Photo metadata | **ExifTool**, Bellingcat geolocation | `osint/exif.py`: camera, capture time, GPS → OpenStreetMap |
| Timezone from activity | academic pattern-of-life analysis (e.g. timezone inference from posting times) | `osint/analysis.py`: circular quiet-window estimate checked against claimed location |
| Authorship attribution | stylometry (character n-grams + function words) | `osint/analysis.py`: cosine similarity, minimum-text thresholds |
| Threat-intel sharing | **STIX 2.1** / OASIS CTI | `osint/exports.py`: identity, user-account, email-addr, url, domain, ipv4 SCOs + relationships |

**Deliberately not implemented:** login-based scraping (LinkedIn contact info, private Instagram data, Facebook friends), session-cookie or fake-account crawling, CAPTCHA/anti-bot bypass, face recognition, SMTP mailbox verification, active port scanning, and *holehe*-style "is this email registered?" probing of third-party sign-up or password-reset endpoints. These require authentication, violate platform terms, or interact with the target's accounts. A passive tool that respects those lines is both legally safer and a better demonstration of professional OSINT practice.

### How the crawler builds a profile across platforms

```text
seed: website on GitHub ──► janedoe.dev            (owner page: schema.org Person → name, job, employer, city, sameAs)
                            ├─ /contact            (owner page: jane [at] janedoe [dot] dev, tel:+92…)
                            ├─ linktr.ee/janedoe   (link-in-bio: full link list from __NEXT_DATA__)
                            │    └─ t.me/janedoe_sec   (platform page: display name, bio, members)
                            ├─ instagram.com/jane.doe  (platform page: public name, follower counts from page metadata)
                            └─ linkedin.com/in/…   ✗ login wall / robots.txt → recorded, not fetched;
                                                     name, headline and company come from the public search snippet instead
```

Every crawled page carries its **reason** (why it was visited), **depth**, **kind** (owner / link-in-bio / platform / domain) and any skip note (robots.txt, login wall, HTTP error), so every result is traceable to its source.

## Investigation pipeline

```text
 query ──► 1 TARGET ANALYSIS ──► 2 USERNAME SWEEP (700+ sites) ─────┐
                 │               2' PLATFORM APIs (22, concurrent) ──┤
                 │                                                   ▼
                 │               3 PROFILE ENRICHMENT (page metadata for other hits)
                 ▼                                                   │
      email / phone / domain ──► 4 EMAIL · PHONE · DOMAIN INTEL ◄── personal websites found on profiles
                                                                     │
      domain ──► org recon · Shodan InternetDB · reverse IP          │
                                                                     │
                                 5 WEB: dorks ─► recursive pivots ─► identity crawler ─► tracking IDs ─► avatar hashing
                                                                     │
                                 6 DEEP: activity timelines ∥ Wayback history ∥ EXIF/GPS
                                                                     │
                                 7 CORRELATION ──► identity profile · clusters · timeline
                                                   exposure score · pivots · summary
                                                                     │
                                 8 ANALYSIS ──► pattern of life · stylometry · topics · self-audit
                                                                     │
                                 9 EVIDENCE (optional) ──► responses + screenshots, SHA-256 manifest
                                                                     │
                       dashboard · voice · HTML/PDF report · JSON/CSV/GraphML/STIX · AI analyst · monitoring
```

Every source fails independently: a blocked API, a slow crt.sh or a rate-limited site is logged and the investigation carries on.

## Identity correlation

The hardest problem in username OSINT is that **the same handle on two sites is often two different people**. Instead of blindly merging everything, `backend/osint/correlate.py`:

1. Builds a graph of enriched profiles with edges only for **strong evidence**: similar real names (token overlap), a shared email address, or an explicit cross-link (profile A links to profile B, e.g. a Keybase proof or a GitHub `twitter_username`).
2. Finds connected components (union-find) → **identity clusters**.
3. Picks the **primary cluster**: one containing an analyst-supplied anchor (the full name or email searched for), otherwise the largest well-supported group.
4. If the evidence splits into several unrelated single identities, it reports a **handle collision** and asserts no identity at all.
5. Scores each profile (API-confirmed +45, primary cluster +20, cross-linked +20, shared email +15, matching location +10, conflicting identity −25, …) and stores the **reasons** next to the number.

Example: `octocat` returns profiles in San Francisco, Berlin and New Jersey with unrelated names. The console reports *"the handle appears to belong to 5 different people … no single identity is asserted"* rather than inventing one.

## Voice control and commands

Click **VOICE**, press **Alt+V**, or type **`/voice`**. Recognition uses the browser's Web Speech API (Chrome or Edge); spoken briefings work in every modern browser. Dictated identifiers are normalised (*"jane dot doe at gmail dot com"* → `jane.doe@gmail.com`).

| Say | Does |
|---|---|
| "investigate octocat" / "scan …" / "look up …" | start an investigation |
| "investigate email jane dot doe at gmail dot com" | force a type: `email`, `domain`, `username`, `name` |
| "investigate name Jane Doe" | full-name search with permutations |
| "investigate phone plus nine two three zero zero …" | phone-number intelligence |
| "I confirm authorization" | ticks the authorisation box |
| "show graph / timeline / accounts / pivots / infrastructure / log" | switch tabs |
| "show analysis / history / evidence / notes" | the v4 tabs |
| "brief me" / "read summary" | read the intelligence summary aloud |
| "who is it" / "where are they" / "status" | quick spoken answers |
| "follow pivot two" | investigate a suggested pivot |
| "open report" / "export json" / "filter errors" | reports, exports, filters |
| "stop" / "stop talking" / "stop listening" | cancel, mute, turn voice off |

When voice mode is on, the console announces the summary automatically when an investigation finishes. The 🎤 button inside the search bar does one-shot dictation.

**Slash commands** (type `/` anywhere): `/voice`, `/user <name>`, `/email <addr>`, `/domain <domain>`, `/name <full name>`, `/brief`, `/report`, `/json`, `/csv`, `/pdf`, `/stix`, `/graphml`, `/ai`, `/monitor`, `/redact`, `/audit`, `/pivot <n>`, `/cancel`, `/help`. Tab completes.

## Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│ Browser console  frontend/index.html · app.js · graph.js ·   │
│                  console.js (auth, cases, v4 tabs, admin) ·  │
│                  voice.js (Web Speech API) · app.css         │
└───────────────┬──────────────────────────────────────────────┘
                │ HTTP polling (1 s)
┌───────────────▼──────────────────────────────────────────────┐
│ FastAPI  backend/main.py  auth · CSRF · CSP · roles · audit   │
│  ├─ store.py           SQLite: users, cases, notes, audit…   │
│  ├─ auth.py            PBKDF2, sessions, throttle            │
│  ├─ monitor.py         scheduled re-runs + diff alerts       │
│  ├─ osint/investigation.py  9 phases, live log, persistence  │
│  │   ├─ targets.py     classify input, derive usernames      │
│  │   ├─ enrichers.py   22 platform APIs + page metadata      │
│  │   ├─ infra.py       DNS/RDAP/CT/Wayback/HTTP/IP, email    │
│  │   ├─ correlate.py   clusters, confidence, timeline, pivots│
│  │   ├─ extract.py     emails/URLs/handles/phones, HTML meta │
│  │   ├─ report.py      printable HTML report                 │
│  │   ├─ activity.py · analysis.py · history.py · netintel.py │
│  │   ├─ org.py · exif.py · evidence.py · exports.py · ai.py  │
│  │   └─ redact.py      email/phone masking                   │
│  ├─ api/manager.py     legacy single-username scans          │
│  └─ scanner/           async WhatsMyName engine (unchanged)  │
└───────────────┬──────────────────────────────────────────────┘
                │ reads                       │ writes
        wmn-data.json             data/osint.db · data/evidence/<id>/
```

No API keys are required; every key-based integration is optional. Chrome, Edge or Chromium is used, if installed, for evidence screenshots and PDF reports.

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
├── wmn-data.json / wmn-data-schema.json   # Preserved WhatsMyName dataset
├── backend/
│   ├── main.py                # FastAPI application + investigation API
│   ├── cli.py                 # Terminal investigations → HTML/JSON reports
│   ├── config.py              # Environment-backed settings
│   ├── store.py               # SQLite store + hash-chained audit log
│   ├── auth.py                # Passwords, sessions, roles, login throttle
│   ├── monitor.py             # Scheduled monitoring + change alerts
│   ├── api/manager.py         # Single-username scan lifecycle (v1 API)
│   ├── scanner/               # Async WhatsMyName engine, parser, models
│   └── osint/
│       ├── targets.py         # Target classification + username derivation
│       ├── extract.py         # Indicator extraction, HTML metadata parser
│       ├── enrichers.py       # Platform API enrichers + page metadata
│       ├── infra.py           # Email and domain intelligence (DNS, RDAP, CT, PGP, commits, breaches)
│       ├── phone.py           # Phone-number intelligence (libphonenumber)
│       ├── search.py          # Search-engine dorking + result mining
│       ├── crawler.py         # Scoped identity crawler
│       ├── imagematch.py      # Avatar perceptual hashing
│       ├── correlate.py       # Identity clustering, scoring, timeline, pivots
│       ├── investigation.py   # Orchestrator + investigation manager
│       ├── report.py          # HTML intelligence report
│       ├── activity.py        # Public activity timelines
│       ├── analysis.py        # Pattern of life, stylometry, topics, self-audit
│       ├── history.py         # Wayback Machine profile history
│       ├── netintel.py        # Tracking IDs, Shodan InternetDB, reverse IP
│       ├── org.py             # Organisation recon, email-format inference
│       ├── exif.py            # EXIF/GPS, reverse-image links
│       ├── evidence.py        # Hashed evidence capture, screenshots, PDF
│       ├── exports.py         # GraphML and STIX 2.1
│       ├── ai.py              # Claude API analyst
│       ├── redact.py          # Email/phone masking
│       └── models.py          # Normalised Profile model
├── frontend/
│   ├── index.html             # Console markup
│   ├── app.js                 # Investigation UI, tabs, palette, history
│   ├── graph.js               # Force-directed identity graph (no deps)
│   ├── console.js             # Sign-in, cases, notes, analysis/history/evidence tabs, monitors, admin
│   ├── voice.js               # Speech recognition, command grammar, TTS
│   └── app.css                # Console styling
├── tests/                     # Mocked-network tests (scanner, API, OSINT, v4)
├── Dockerfile / docker-compose.yml
└── data/                      # osint.db + evidence/ (git-ignored, created at runtime)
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

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) in **Chrome or Edge** (needed for voice recognition). On the first visit you create the administrator account. Then state the purpose, tick the authorisation box and enter a target.

To enable the optional AI analyst, sign in to the Claude API once on the machine that runs the server, then restart it:

```bash
ant auth login        # browser sign-in to a Claude Console account (separate from claude.ai); or set ANTHROPIC_API_KEY
```

For development with automatic reload:

```bash
python -m uvicorn backend.main:app --reload
```

## Docker

```bash
docker compose up --build        # http://127.0.0.1:8765
```

The image includes Chromium for screenshots and PDF reports, and runs as an unprivileged user. Case data lives on the `osint-data` volume. The port is published on localhost only: put a TLS reverse proxy in front before exposing it to a network, which also makes the session cookie `Secure`. Pass optional keys through the environment (`ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `BRAVE_API_KEY`, …; see `docker-compose.yml`).

## Command-line usage

```bash
python -m backend.cli octocat                      # full investigation
python -m backend.cli jane@acme.io --out reports   # email target
python -m backend.cli "Jane Doe" --type name --usernames 2
python -m backend.cli example.com --no-sweep --yes # domain recon only, skip the prompt
python -m backend.cli "0300 1234567" --region PK    # phone number
python -m backend.cli octocat --pages 100 --depth 3  # deeper crawl
python -m backend.cli janedoe.dev --evidence --yes   # with hashed evidence + screenshots
python -m backend.cli octocat --no-activity --no-history --no-exif   # faster, fewer sources
```

The CLI streams the investigation log, prints the summary, and writes `reports/osint-<target>.html` and `.json`.

## Configuration

| Variable | Default | Description |
|---|---:|---|
| `REQUEST_TIMEOUT` | `10` | Per-request timeout in seconds |
| `MAX_CONCURRENCY` | `10` | Maximum simultaneous requests |
| `USER_AGENT` | Local application user agent | HTTP user agent for the sweep |
| `MAX_RETRIES` | `1` | Retries for connection and timeout failures |
| `REQUEST_DELAY` | `0` | Delay between requests in seconds |
| `WMN_DATA_FILE` | `wmn-data.json` | Optional path to a compatible dataset |
| `GITHUB_TOKEN` | — | Optional. Raises the GitHub API limit from 60 to 5,000 requests/hour |
| `HIBP_API_KEY` | — | Optional. Have I Been Pwned breach lookups (otherwise the free XposedOrNot API is used) |
| `DEFAULT_REGION` | `US` | Country assumed for phone numbers written without `+code` (e.g. `PK`) |
| `BRAVE_API_KEY` | — | Optional. Brave Search API for reliable dorking (free tier available) |
| `GOOGLE_CSE_KEY` / `GOOGLE_CSE_ID` | — | Optional. Google Programmable Search JSON API |
| `NUMVERIFY_API_KEY` | — | Optional. NumVerify phone validation (current carrier / line type) |
| `OSINT_DB` | `data/osint.db` | SQLite database (users, cases, investigations, notes, monitors, audit). `off` = in-memory |
| `OSINT_EVIDENCE_DIR` | `data/evidence` | Where evidence files and manifests are written |
| `OSINT_RETENTION_DAYS` | `30` | Purge investigations, notes and evidence older than this; `0` keeps everything |
| `OSINT_SESSION_HOURS` | `12` | Sign-in session lifetime |
| `OSINT_STORE` | `data/investigations` | v3 JSON case files imported once into the database on first start; `off` skips the import |
| `CHROME_PATH` | auto-detected | Chrome/Edge/Chromium binary for screenshots and PDF |
| `ANTHROPIC_API_KEY` | — | Optional. Claude API key for the AI analyst; alternatively sign in with `ant auth login` |
| `ANTHROPIC_MODEL` | `claude-opus-5-5` | Model used by the AI analyst |

```powershell
$env:GITHUB_TOKEN = "ghp_..."      # optional
$env:MAX_CONCURRENCY = "20"
python -m backend.main
```

> **Why add a search API key?** Keyless search engines throttle automated queries quickly (DuckDuckGo, Bing and Mojeek all do). The console detects this, falls back engine by engine, and never bypasses it. Remaining dorks stay listed with one-click manual links. A free Brave Search key makes dorking reliable.

## API

Every endpoint except `/api/health` and `/api/auth/status` needs a signed-in session. Every `POST`/`PATCH`/`DELETE` also needs the header `X-Requested-With: osint-console` (CSRF protection). Role needed: **V** viewer, **A** analyst, **M** admin.

**Authentication and administration**

| Method | Endpoint | Role | Purpose |
|---|---|---|---|
| `GET` | `/api/auth/status` | — | Signed-in user, whether first-run setup is needed |
| `POST` | `/api/auth/setup` | — | Create the first administrator (only while no user exists) |
| `POST` | `/api/auth/login` / `logout` / `password` | — / V / V | Sessions and password change |
| `GET` `POST` `PATCH` `DELETE` | `/api/users[/{id}]` | M | Manage analysts and roles |
| `GET` | `/api/audit?action=&actor=` | M | Audit entries + hash-chain verification |
| `GET` / `POST` | `/api/admin/settings` / `/api/admin/retention/run` | M | Settings, purge now |

**Cases, investigations and exports**

| Method | Endpoint | Role | Purpose |
|---|---|---|---|
| `GET` `POST` `PATCH` `DELETE` | `/api/cases[/{id}]` | V / A / A / M | Cases with purpose, engagement ID, open/closed |
| `GET` `POST` | `/api/cases/{id}/notes` · `DELETE /api/notes/{id}` | V / A | Analyst notes |
| `POST` | `/api/investigations` | A | Start: `{"query", "authorized": true, "justification" or "case_id", "case_name", "engagement_id", "options"}` |
| `GET` | `/api/investigations[?case_id=]` · `/api/investigations/{id}[?redact=1]` | V | History, live state |
| `POST` / `DELETE` | `/api/investigations/{id}/cancel` · `/api/investigations/{id}` | A | Stop, delete (owner or admin) |
| `GET` | `/api/investigations/{id}/report.html` · `report.pdf` | V | Reports (`?redact=1` masks contacts) |
| `GET` | `/api/investigations/{id}/export.json` · `.csv` · `.graphml` · `.stix.json` | V | Exports (audited) |
| `POST` | `/api/investigations/{id}/ai` `{"redact": true}` | A | Run the AI analyst |
| `POST` / `GET` | `/api/investigations/{id}/evidence` · `/evidence/verify` · `/evidence/{file}` | A / V / V | Capture, verify, download evidence |
| `GET` `POST` `PATCH` `DELETE` | `/api/monitors[/{id}]` · `POST /api/monitors/{id}/run` | V / A | Scheduled monitoring |
| `GET` / `POST` | `/api/alerts` · `/api/alerts/seen` | V | Monitoring alerts |
| `GET` | `/api/capabilities` | V | Site count, enrichers, optional integrations, browser, AI |

Options: `target_type` (`auto`/`username`/`email`/`phone`/`domain`/`name`/`url`), `sweep`, `max_usernames` (1–5), `html_enrich`, `max_html`, `domain_recon`, `follow_domains`, `web_search`, `max_queries`, `crawl`, `crawl_pages`, `crawl_depth`, `respect_robots`, `recursive`, `max_recursive`, `avatar_match`, `default_region`, `activity`, `history`, `max_history`, `exif`, `org_recon`, `evidence`, `max_evidence`. Requests without `"authorized": true` get `403`; requests without a stated purpose get `422`.

**Single-username scans (v1)**: `GET /api/health`, `GET /api/sites`, `POST /api/scan`, `GET /api/scan/{id}`, `GET /api/history`, `GET /api/scan/{id}/export.json|csv`. They now also need a signed-in session.

## Testing

All tests use mocked HTTP transports: no live network calls.

```bash
python -m pytest tests -q
```

Coverage includes dataset parsing, detection rules, timeouts, concurrency, target classification, indicator extraction, HTML metadata parsing, the GitHub enricher (including commit-email extraction and noreply filtering), DNS misconfiguration findings, handle-collision detection, identity clustering and pivots, the full investigation pipeline, HTML-report escaping of hostile content, authorisation enforcement, persistence and the investigation API lifecycle, plus (`tests/test_osint_web.py`) phone parsing and formats, host-anchored social URL classification, LinkedIn snippet parsing, search-engine parsing and throttle fallback, Bing redirect unwrapping, the crawler's schema.org / obfuscated-email / `tel:` / link-in-bio extraction and scope rules, robots.txt enforcement, perceptual-hash avatar matching, phone/avatar/PGP-anchored clustering and recursive pivoting; and (`tests/test_v4.py`) audit-chain tamper detection, retention, password hashing, roles and login throttling, CSRF enforcement, viewer-only redaction, timezone recovery from synthetic activity at four offsets, claimed-location consistency, stylometry ranking, topic extraction, self-audit fixes, Wayback diffing, tracking-ID correlation, InternetDB parsing and CDN suppression, email-format inference, EXIF GPS from a generated JPEG, well-formed GraphML/STIX, monitor change alerts, the AI wrapper (redaction, fallbacks, refusal handling, with the SDK mocked) and evidence tamper detection. **60 tests, all offline.**

## Responsible use and limitations

This is a tool for **authorised security assessments, self-audits and education**. Profiling real people carries legal and ethical weight (GDPR/data-protection law, anti-stalking law, computer-misuse law and platform terms of service all apply).

- **Only investigate** yourself, a consenting subject, or a target inside an approved engagement scope. The console and the API refuse to start without an explicit authorisation flag.
- **Passive only**: public, unauthenticated sources. No logins, no credential use, no CAPTCHA or Cloudflare bypass, no port scanning (open ports come from Shodan's existing InternetDB data), no brute forcing. Blocked or throttled sources are reported, not forced.
- **Accountability is built in**: sign-in, roles, a stated purpose per investigation, a tamper-evident audit log, automatic retention and redaction. Keep them on, and review the audit log.
- **Behavioural inferences are estimates.** A timezone is ±2 h and assumes a typical sleep schedule; stylometry needs a lot of text and is never proof of authorship; email-format candidates are unverified guesses.
- **The AI analyst sends case data to Anthropic.** Contacts are masked by default; leave that on unless you need them, and check every AI claim against the evidence tabs.
- **A username match is not proof of identity.** Clusters, confidence scores and their reasons are heuristics: verify manually before relying on anything.
- **Case files contain personal data.** The database and evidence are stored locally in `data/` (git-ignored) and purged after `OSINT_RETENTION_DAYS`. Delete them when the exercise ends, and never commit or publish them.
- **OPSEC**: enrichment and avatar loading contact third-party hosts from your IP address. Disable avatars in *Options* if that matters.
- Results are indicative: sites change, APIs rate-limit (set `GITHUB_TOKEN`), and `NOT FOUND`/`ERROR`/`RATE LIMITED` can all be inconclusive.

## Attribution and license

The underlying WhatsMyName dataset is maintained by the WebBreacher/WhatsMyName community and was created by Micah Hoffman. This repository preserves the original `LICENSE.md`, `wmn-data.json`, and `wmn-data-schema.json`.

The dataset and derived adaptations are licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](http://creativecommons.org/licenses/by-sa/4.0/). When redistributing this project, keep the attribution and license terms, and share dataset adaptations under the same license.

**The entire local application — backend, scanner, API, and dashboard — is designed, built, and maintained by Shariq Khan.** See [LICENSE.md](LICENSE.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for complete project terms and guidance.
