"""Command-line investigations.

    python -m backend.cli octocat
    python -m backend.cli jane@acme.io --out reports
    python -m backend.cli "Jane Doe" --type name --usernames 2
    python -m backend.cli example.com --no-sweep
    python -m backend.cli "+92 300 1234567" --region PK
"""
from __future__ import annotations

import argparse
import getpass
import time
import asyncio
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.config import Settings
from backend.osint.investigation import Investigation, Investigator, Options
from backend.osint.report import render_report
from backend.scanner.parser import load_sites

COLORS = {"found": "\033[92m", "success": "\033[96m", "warn": "\033[93m", "error": "\033[91m", "info": "\033[90m"}


def main() -> int:
    ap = argparse.ArgumentParser(description="WhatsMyName Local OSINT — build a profile from one identifier.")
    ap.add_argument("query", help="username, email, domain, full name or profile URL")
    ap.add_argument("--type", default="auto", choices=["auto", "username", "email", "phone", "domain", "name", "url"])
    ap.add_argument("--region", default=None, help="default country for phone numbers without +code, e.g. PK, US, GB")
    ap.add_argument("--no-search", action="store_true", help="skip search-engine dorking")
    ap.add_argument("--no-crawl", action="store_true", help="skip the identity crawler")
    ap.add_argument("--pages", type=int, default=50, help="crawler page budget")
    ap.add_argument("--depth", type=int, default=2, help="crawler depth")
    ap.add_argument("--no-recursive", action="store_true", help="do not enrich newly discovered handles")
    ap.add_argument("--no-sweep", action="store_true", help="skip the 700-site username sweep")
    ap.add_argument("--usernames", type=int, default=1, help="candidate usernames to sweep (1-5)")
    ap.add_argument("--no-html", action="store_true", help="do not scrape metadata from discovered profile pages")
    ap.add_argument("--no-domain", action="store_true", help="skip passive domain recon")
    ap.add_argument("--no-activity", action="store_true", help="skip public activity collection (pattern of life, stylometry, topics)")
    ap.add_argument("--no-history", action="store_true", help="skip Wayback Machine profile history")
    ap.add_argument("--no-exif", action="store_true", help="skip EXIF/GPS extraction from published photos")
    ap.add_argument("--no-org", action="store_true", help="skip organisation recon for domain targets")
    ap.add_argument("--evidence", action="store_true", help="capture hashed HTTP responses + screenshots (chain of custody)")
    ap.add_argument("--out", default="reports", help="directory for the HTML report and JSON case file")
    ap.add_argument("--yes", action="store_true", help="confirm you are authorised to investigate this target")
    args = ap.parse_args()

    if not args.yes:
        answer = input("Are you authorised to investigate this target (own identity, consenting subject or approved engagement)? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("Aborted.")
            return 1

    settings = Settings.from_env()
    options = {"target_type": args.type, "sweep": not args.no_sweep, "max_usernames": args.usernames, "html_enrich": not args.no_html,
               "domain_recon": not args.no_domain, "web_search": not args.no_search, "crawl": not args.no_crawl, "crawl_pages": args.pages,
               "crawl_depth": args.depth, "recursive": not args.no_recursive, "default_region": args.region,
               "activity": not args.no_activity, "history": not args.no_history, "exif": not args.no_exif, "org_recon": not args.no_org,
               "evidence": args.evidence}
    inv = Investigation(f"cli-{time.strftime('%Y%m%d-%H%M%S')}", args.query, Options.from_dict(options))
    inv.created_by = getpass.getuser()
    sites = load_sites(settings.data_file)

    async def run() -> None:
        task = asyncio.create_task(Investigator(settings, sites).run(inv))
        shown = 0
        while not task.done():
            await asyncio.sleep(0.4)
            shown = _flush(inv, shown)
            if inv.phase == "accounts" and inv.sweep_total:
                print(f"\r  sweep {len(inv.results)}/{inv.sweep_total}", end="", flush=True)
        await task
        _flush(inv, shown)

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130

    data = inv.payload()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    slug = "".join(c if c.isalnum() or c in "-_." else "_" for c in args.query)[:60]
    (out / f"osint-{slug}.html").write_text(render_report(data), encoding="utf-8")
    (out / f"osint-{slug}.json").write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    print("\n" + "─" * 72)
    print((data.get("profile") or {}).get("summary", "No profile produced."))
    print("─" * 72)
    print(f"Report: {(out / f'osint-{slug}.html').resolve()}")
    if data.get("evidence"):
        print(f"Evidence: {(settings.evidence_dir / inv.id).resolve()}  (manifest SHA-256 {data['evidence']['manifest_sha256']})")
    return 0 if data["status"] == "completed" else 2


def _flush(inv: Investigation, shown: int) -> int:
    for entry in inv.log[shown:]:
        color = COLORS.get(entry["level"], "")
        print(f"\r{color}[{entry['t'][11:19]}] {entry['msg']}\033[0m" + " " * 10)
    return len(inv.log)


if __name__ == "__main__":
    raise SystemExit(main())
