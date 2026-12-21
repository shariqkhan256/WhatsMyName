"""Self-contained, printable HTML intelligence report for one investigation."""
from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any


def _e(value: Any) -> str:
    return escape(str(value if value is not None else ""))


def _link(url: str | None, text: str | None = None) -> str:
    if not url or not str(url).startswith(("http://", "https://")):
        return _e(text or url or "")
    return f'<a href="{_e(url)}" rel="noopener noreferrer">{_e(text or url)}</a>'


def _rows(items: list[dict[str, Any]], key: str = "value") -> str:
    if not items:
        return '<p class="muted">None observed.</p>'
    return "<ul>" + "".join(f"<li><b>{_e(i[key])}</b> <span class='muted'>— {_e(', '.join(i.get('sources', [])))}</span></li>" for i in items) + "</ul>"


def render_report(inv: dict[str, Any]) -> str:
    target = inv.get("target") or {}
    prof = inv.get("profile") or {}
    ident = prof.get("identity") or {}
    exp = prof.get("exposure") or {}
    sweep = inv.get("sweep") or {}
    found = [r for r in inv.get("results") or [] if r["status"] == "FOUND"]
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    s: list[str] = []

    s.append(f"""<header><div class="tag">OSINT INTELLIGENCE REPORT · CONFIDENTIAL · FOR AUTHORISED USE</div>
<h1>{_e(inv.get('query'))}</h1>
<p class="muted">Target type: <b>{_e(target.get('type', '?')).upper()}</b> · Investigation {_e(inv.get('id'))} · Case {_e(inv.get('case_id') or '—')} · Analyst {_e(inv.get('created_by') or '—')} · Started {_e((inv.get('started_at') or '')[:19].replace('T', ' '))} UTC · Generated {generated}</p>
{f'<p class="muted">Purpose / authorisation: {_e(inv.get("justification"))}</p>' if inv.get('justification') else ''}{'<p class="warn">REDACTED COPY — email addresses and phone numbers are masked.</p>' if inv.get('redacted') else ''}</header>""")

    level = exp.get("level", "LOW")
    s.append(f"""<section><h2>1. Executive summary</h2>
<div class="exposure {level.lower()}"><b>{_e(exp.get('score', 0))}</b><span>/100 EXPOSURE · {_e(level)}</span></div>
<p>{_e(prof.get('summary', 'No correlation data available.'))}</p>
<div class="stats"><div><b>{sweep.get('total', 0)}</b>sites checked</div><div><b>{sweep.get('found', 0)}</b>accounts found</div>
<div><b>{len(inv.get('profiles') or [])}</b>profiles enriched</div><div><b>{len(ident.get('linked_accounts') or [])}</b>linked identities</div>
<div><b>{len(prof.get('pivots') or [])}</b>pivots</div></div>
<h3>Exposed data categories</h3><ul class="chips">{''.join(f'<li class="{"on" if v else "off"}">{"✔" if v else "–"} {_e(k)}</li>' for k, v in (exp.get('items') or {}).items())}</ul></section>""")

    avatars = "".join(f'<figure><img src="{_e(a["url"])}" alt="" referrerpolicy="no-referrer"><figcaption>{_e(a["source"])}</figcaption></figure>' for a in (ident.get("avatars") or [])[:10])
    warning = '<p class="warn">⚠ Handle collision: the evidence points to several unrelated people. No single identity is asserted.</p>' if ident.get("ambiguous") else ""
    s.append(f"""<section><h2>2. Identity profile</h2>{warning}
<table class="kv"><tr><th>Primary name</th><td>{_e(ident.get('primary_name') or '—')}</td></tr>
<tr><th>Primary location</th><td>{_e(ident.get('primary_location') or '—')}</td></tr>
<tr><th>Supporting profiles</th><td>{_e(', '.join(ident.get('primary_cluster') or []) or '—')}</td></tr>
<tr><th>Interests / skills</th><td>{_e(', '.join(ident.get('interests') or []) or '—')}</td></tr></table>
<div class="grid2"><div><h3>Names</h3>{_rows(ident.get('names') or [])}<h3>Locations</h3>{_rows(ident.get('locations') or [])}<h3>Organisations / roles</h3>{_rows(ident.get('organisations') or [])}</div>
<div><h3>Email addresses</h3>{_rows(ident.get('emails') or [])}<h3>Phone numbers</h3>{_rows(ident.get('phones') or [])}<h3>Websites</h3>{_rows(ident.get('websites') or [])}</div></div>
{f'<h3>Profile images</h3><div class="avatars">{avatars}</div>' if avatars else ''}</section>""")

    clusters = ident.get("clusters") or []
    if clusters:
        s.append("<section><h2>3. Identity clusters</h2><p class='muted'>Profiles are grouped only when tied by matching real names, shared emails or explicit cross-links. A shared username alone is not treated as proof of the same owner.</p><table><tr><th>#</th><th>Platforms</th><th>Names</th><th>Locations</th><th></th></tr>"
                 + "".join(f"<tr><td>{i + 1}</td><td>{_e(', '.join(c['platforms']))}</td><td>{_e(', '.join(c['names']) or '—')}</td><td>{_e(', '.join(c['locations']) or '—')}</td><td>{'<b>PRIMARY</b>' if c.get('primary') else ''}</td></tr>" for i, c in enumerate(clusters))
                 + "</table></section>")

    rows = ""
    for p in inv.get("profiles") or []:
        reasons = "; ".join(p.get("stats", {}).get("confidence_reasons") or [])
        details = " · ".join(_e(x) for x in (p.get("location"), p.get("company"), f"joined {p['created_at'][:10]}" if p.get("created_at") else None, f"{p['followers']} followers" if p.get("followers") is not None else None) if x)
        rows += (f"<tr><td><b>{_e(p['platform'])}</b><br><span class='muted'>{_e(p['source'])}</span></td><td>{_link(p.get('url'), p.get('username'))}<br>{_e(p.get('display_name') or '')}</td>"
                 f"<td>{_e((p.get('bio') or '')[:220])}<br><span class='muted'>{details}</span></td><td><b>{p['confidence']}</b><br><span class='muted small'>{_e(reasons)}</span></td></tr>")
    s.append(f"<section><h2>4. Enriched profiles</h2>{'<table><tr><th>Platform</th><th>Account</th><th>Details</th><th>Confidence</th></tr>' + rows + '</table>' if rows else '<p class=muted>No profiles enriched.</p>'}</section>")

    linked = ident.get("linked_accounts") or []
    if linked:
        s.append("<section><h2>5. Linked identities</h2><table><tr><th>Service</th><th>Handle</th><th>Linked from</th><th>Verification</th></tr>"
                 + "".join(f"<tr><td>{_e(a.get('service'))}</td><td>{_link(a.get('url'), a.get('handle'))}</td><td>{_e(', '.join(a.get('sources', [])))}</td><td>{_e(a.get('verified') or 'self-declared')}</td></tr>" for a in linked)
                 + "</table></section>")

    if prof.get("timeline"):
        s.append("<section><h2>6. Activity timeline</h2><table><tr><th>Date</th><th>Event</th><th>Source</th></tr>"
                 + "".join(f"<tr><td>{_e(t['date'][:10])}</td><td>{_e(t['event'])}</td><td>{_e(t['source'])}</td></tr>" for t in prof["timeline"]) + "</table></section>")

    if inv.get("phone"):
        ph = inv["phone"]
        nv = ph.get("numverify") or {}
        s.append(f"""<section><h2>7a. Phone intelligence</h2><table class="kv">
<tr><th>Number</th><td>{_e(ph.get('international') or ph.get('input'))} {'<b>valid</b>' if ph.get('valid') else '<b class="bad">invalid</b>'}</td></tr>
<tr><th>Country / region</th><td>{_e(ph.get('country') or '—')} ({_e(ph.get('region'))}) · {_e(ph.get('location') or '')}</td></tr>
<tr><th>Line type</th><td>{_e(ph.get('line_type'))}</td></tr><tr><th>Original carrier</th><td>{_e(ph.get('carrier') or '—')}</td></tr>
<tr><th>Time zones</th><td>{_e(', '.join(ph.get('timezones') or []))}</td></tr>
<tr><th>Formats searched</th><td class="mono">{_e(' | '.join(ph.get('formats') or []))}</td></tr>
{f"<tr><th>NumVerify</th><td>{_e(nv)}</td></tr>" if nv else ''}
<tr><th>Manual checks</th><td>{' · '.join(_link(m['url'], m['name']) for m in ph.get('manual_checks') or [])}</td></tr></table>
{''.join(f'<p class="muted">{_e(n)}</p>' for n in ph.get('notes') or [])}</section>""")

    if inv.get("email"):
        em = inv["email"]
        breaches = em.get("breaches")
        btxt = "not checked" if breaches is None else (", ".join(f"{b['name']}" + (f" ({b['date']})" if b.get('date') else '') for b in breaches) or "none found")
        pgp = "".join(f"<li><b>{_e(k['key_id'])}</b> {_e((k.get('created') or '')[:10])} — {_e('; '.join(k['uids']))}</li>" for k in em.get("pgp_keys") or [])
        commits = "".join(f"<li><b>{_e(c.get('login') or '—')}</b> as “{_e(c.get('name'))}” — {c['commits']} commits ({_e((c.get('first') or '')[:10])} → {_e((c.get('last') or '')[:10])}) {_e(', '.join(c.get('repos') or []))}</li>" for c in em.get("github_commits") or [])
        s.append(f"""<section><h2>7b. Email intelligence</h2><table class="kv"><tr><th>Address</th><td>{_e(em['email'])}</td></tr>
<tr><th>Provider</th><td>{'Free webmail' if em['freemail'] else 'Custom domain'}{' · DISPOSABLE' if em['disposable'] else ''}{' · plus-alias' if em['plus_alias'] else ''}</td></tr>
<tr><th>Mail exchangers</th><td>{_e(', '.join(em.get('mx') or []) or 'none')}</td></tr>
<tr><th>Gravatar</th><td>{_link((em.get('gravatar') or {}).get('url'), 'profile found') if em.get('gravatar') else 'none'}</td></tr>
<tr><th>Breaches ({_e(em.get('breach_source') or '—')})</th><td>{_e(btxt)}</td></tr>
<tr><th>PGP keys</th><td>{f'<ul>{pgp}</ul>' if pgp else 'none'}</td></tr>
<tr><th>Git commit identities</th><td>{f'<ul>{commits}</ul>' if commits else 'none'}</td></tr></table></section>""")

    web = inv.get("web") or {}
    search = web.get("search") or {}
    pages = web.get("pages") or []
    if search or pages:
        rows = "".join(f"<tr><td>{_e(q['purpose'])}</td><td class='mono'>{_e(q['query'])}</td><td>{_e(q['status'])} · {q['results']}</td><td>{_link(q['links']['Google'], 'Google')} · {_link(q['links']['Bing'], 'Bing')}</td></tr>" for q in search.get("queries") or [])
        hits = "".join(f"<tr><td>{_e(h.get('platform') or '—')}</td><td>{_link(h['url'], h['title'][:90])}<br><span class='muted small'>{_e(h['snippet'][:200])}</span></td><td>{'✔' if h.get('relevant') else ''}</td></tr>" for h in (search.get("hits") or [])[:60])
        crawled = "".join(f"<tr><td>{_link(p.get('final_url') or p['url'], (p.get('final_url') or p['url'])[:70])}<br><span class='muted small'>{_e(p['reason'])} · depth {p['depth']} · {_e(p['kind'])}</span></td>"
                          f"<td>{_e(p.get('note') or p.get('status'))}</td><td>{_e(', '.join(filter(None, [p['person'].get('name') if p.get('person') else None, *p.get('emails', []), *p.get('phones', [])])))}"
                          f"{'<br><span class=muted small>' + _e(', '.join(x['platform'] + ': ' + x['handle'] for x in p.get('social', [])[:8])) + '</span>' if p.get('social') else ''}</td></tr>" for p in pages)
        s.append(f"""<section><h2>7c. Web reconnaissance</h2>
<p class="muted">Search provider: {_e(search.get('provider') or '—')}{' — throttled; remaining dorks listed for manual use' if search.get('blocked') else ''}. Recursive pivots: {len(web.get('pivoted') or [])}.</p>
{f'<h3>Dork queries</h3><table><tr><th>Purpose</th><th>Query</th><th>Status</th><th>Run manually</th></tr>{rows}</table>' if rows else ''}
{f'<h3>Search results</h3><table><tr><th>Platform</th><th>Result</th><th>Relevant</th></tr>{hits}</table>' if hits else ''}
{f'<h3>Crawled pages ({len(pages)})</h3><table><tr><th>Page</th><th>Status</th><th>Evidence</th></tr>{crawled}</table>' if crawled else ''}</section>""")

    for d in inv.get("domains") or []:
        dns = d.get("dns") or {}
        reg = d.get("registration") or {}
        web = d.get("web") or {}
        host = d.get("hosting") or {}
        recs = "".join(f"<tr><th>{_e(k)}</th><td>{_e(' | '.join(v))}</td></tr>" for k, v in (dns.get("records") or {}).items() if v)
        s.append(f"""<section><h2>8. Domain intelligence — {_e(d['domain'])}</h2>
<table class="kv"><tr><th>Registrar</th><td>{_e(reg.get('registrar') or '—')}</td></tr><tr><th>Registered</th><td>{_e((reg.get('created') or '—')[:10])}</td></tr>
<tr><th>Expires</th><td>{_e((reg.get('expires') or '—')[:10])}</td></tr><tr><th>Hosting</th><td>{_e(' · '.join(str(v) for v in (host.get('ip'), host.get('org'), host.get('city'), host.get('country')) if v) or '—')}</td></tr>
<tr><th>Web</th><td>{_e(web.get('status') or '')} {_e(web.get('title') or '')} {_e(', '.join(web.get('technologies') or []))}</td></tr>
<tr><th>Missing security headers</th><td>{_e(', '.join(web.get('missing_security_headers') or []) or 'none')}</td></tr>
<tr><th>Mail providers</th><td>{_e(', '.join(dns.get('mail_providers') or []) or '—')}</td></tr>
<tr><th>Wayback</th><td>{_link((d.get('wayback') or {}).get('url'), 'first capture ' + str((d.get('wayback') or {}).get('first_capture'))) if d.get('wayback') else '—'}</td></tr>{recs}</table>
{('<h3>Findings</h3><ul>' + ''.join(f'<li>{_e(f)}</li>' for f in dns.get('findings', [])) + '</ul>') if dns.get('findings') else ''}
{f'<h3>Subdomains ({len(d["subdomains"])}, via {_e(d.get("subdomain_source"))})</h3><p class="mono">' + _e(', '.join(d['subdomains'][:150])) + '</p>' if d.get('subdomains') else ''}</section>""")

    s.extend(_v4_sections(inv))

    if prof.get("pivots"):
        s.append("<section><h2>9. Recommended pivots</h2><table><tr><th>Type</th><th>Value</th><th>Why</th></tr>"
                 + "".join(f"<tr><td>{_e(p['type'])}</td><td><b>{_e(p['value'])}</b></td><td>{_e(p['reason'])}</td></tr>" for p in prof["pivots"]) + "</table></section>")

    if found:
        s.append(f"<section><h2>10. Username sweep — {len(found)} accounts</h2><table><tr><th>Site</th><th>Category</th><th>Profile</th></tr>"
                 + "".join(f"<tr><td>{_e(r['site'])}</td><td>{_e(r.get('category'))}</td><td>{_link(r.get('profile_url'))}</td></tr>" for r in found) + "</table></section>")

    s.append("""<section><h2>Methodology & limitations</h2><p>All data was gathered from publicly accessible sources without authentication: the WhatsMyName
detection dataset, public platform APIs, OpenGraph / schema.org metadata of public pages, a robots.txt-respecting identity crawler, search-engine dorks,
libphonenumber phone analysis, public PGP keyservers, public git commit metadata, breach-exposure databases, DNS-over-HTTPS, RDAP, certificate-transparency logs, the Internet Archive,
Shodan InternetDB (already-collected scan data, no active scanning), public activity feeds (for timing and writing-style analysis) and EXIF metadata of photos the subject published.
Pattern-of-life timezone inference, stylometry and topic extraction are statistical indicators, not proof.
Pages behind a login wall (e.g. LinkedIn profiles, private Instagram accounts) were not accessed; only their public search-result snippets were used.
A username match is <b>not</b> proof of identity; confidence scores are heuristic and their reasons are listed per profile. Findings must be verified manually
before being relied upon. This report was produced for an authorised security assessment / educational exercise.</p></section>""")

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OSINT report · {_e(inv.get('query'))}</title><style>{CSS}</style></head><body><main>{''.join(s)}
<footer>Generated by WhatsMyName Local OSINT · dataset © WebBreacher/WhatsMyName (CC BY-SA 4.0)</footer></main></body></html>"""


def _v4_sections(inv: dict[str, Any]) -> list[str]:
    out: list[str] = []
    an = inv.get("analysis") or {}
    pol = an.get("pattern_of_life")
    if pol:
        bars = ""
        if pol.get("hours_local") or pol.get("hours_utc"):
            hours = pol.get("hours_local") or pol["hours_utc"]
            top = max(hours) or 1
            bars = "<div class='bars'>" + "".join(f"<i style='height:{max(2, round(h / top * 60))}px' title='{i:02d}:00 · {h}'></i>" for i, h in enumerate(hours)) + "</div>"
            bars += f"<p class='muted small'>{'Local' if pol.get('hours_local') else 'UTC'} hour of day, 00 → 23 ({pol['events']} events)</p>"
        out.append(f"""<section><h2>A. Pattern of life</h2><p><b>{_e(pol.get('verdict'))}</b></p>{bars}
<table class="kv"><tr><th>Inferred UTC offset</th><td>{_e(pol.get('inferred_label') or '—')} ({_e(pol.get('confidence') or 'n/a')} confidence)</td></tr>
<tr><th>Claimed timezone</th><td>{_e((pol.get('claimed') or {}).get('zone') or '—')} {_e((pol.get('claimed') or {}).get('source') or '')}</td></tr>
<tr><th>Peak local activity</th><td>{_e(pol.get('peak_local') or '—')}</td></tr><tr><th>Habits</th><td>{_e('; '.join(pol.get('habits') or []))}</td></tr>
<tr><th>Sources</th><td>{_e(', '.join(f'{k} ({v})' for k, v in (pol.get('sources') or {}).items()))}</td></tr></table></section>""")
    sty = an.get("stylometry") or {}
    if sty.get("pairs"):
        out.append("<section><h2>B. Stylometry</h2><p class='muted'>" + _e(sty.get("note")) + "</p><table><tr><th>Account A</th><th>Account B</th><th>Score</th><th>Level</th></tr>"
                   + "".join(f"<tr><td>{_e(p['a'])}</td><td>{_e(p['b'])}</td><td>{p['score']}</td><td>{_e(p['level'])}</td></tr>" for p in sty["pairs"][:12]) + "</table></section>")
    top = an.get("topics") or {}
    if top.get("interests") or top.get("keywords"):
        out.append("<section><h2>C. Interests & topics</h2><ul>" + "".join(f"<li><b>{_e(i['interest'])}</b> <span class='muted'>({', '.join(map(_e, i['evidence']))})</span></li>" for i in top.get("interests") or [])
                   + "</ul><p class='mono'>" + _e(", ".join(k["term"] for k in top.get("keywords") or [])) + "</p></section>")
    hist = [h for h in inv.get("history") or [] if h.get("captures")]
    if hist:
        rows = "".join(f"<tr><td>{_e(h['platform'])}</td><td>{h['captures']}</td><td>{_e(h.get('first'))} → {_e(h.get('last'))}</td><td>"
                       + "".join(f"<div><b>{_e(c['field'])}</b> ({_e(c['date'])}): {_e(c['old'])} {_link(c['archive_url'], '↗')}</div>" for c in h["changes"]) + "</td></tr>" for h in hist)
        out.append(f"<section><h2>D. Profile history (Wayback Machine)</h2><table><tr><th>Profile</th><th>Captures</th><th>Span</th><th>Archived changes</th></tr>{rows}</table></section>")
    imgs = inv.get("images") or []
    rev = (inv.get("profile") or {}).get("reverse_image") or []
    if imgs or rev:
        body = "".join(f"<tr><td>{_link(i['url'], i['url'][-60:])}</td><td>{_e(' '.join(filter(None, [i.get('make'), i.get('model')])) or '—')}</td><td>{_e(i.get('taken') or '—')}</td>"
                       f"<td>{_link(i['gps']['map'], f"{i['gps']['lat']}, {i['gps']['lon']}") if i.get('gps') else '—'}</td></tr>" for i in imgs)
        out.append("<section><h2>E. Image intelligence</h2>" + (f"<table><tr><th>Photo</th><th>Camera</th><th>Taken</th><th>GPS</th></tr>{body}</table>" if imgs else "")
                   + ("<h3>Reverse image search</h3><ul>" + "".join(f"<li>{_e(r.get('source'))}: " + " · ".join(_link(l['url'], l['name']) for l in r['links']) + "</li>" for r in rev) + "</ul>" if rev else "") + "</section>")
    for d in inv.get("domains") or []:
        exp, rip = d.get("exposure") or {}, d.get("reverse_ip") or {}
        if exp or rip:
            out.append(f"""<section><h2>F. Network exposure — {_e(d['domain'])}</h2><table class="kv">
<tr><th>Open ports (Shodan InternetDB)</th><td>{_e(', '.join(map(str, exp.get('ports') or [])) or exp.get('note') or '—')}</td></tr>
<tr><th>Known CVEs</th><td class="{'bad' if exp.get('vulns') else ''}">{_e(', '.join(exp.get('vulns') or []) or 'none listed')}</td></tr>
<tr><th>CPEs / tags</th><td>{_e(', '.join((exp.get('cpes') or []) + (exp.get('tags') or [])) or '—')}</td></tr>
<tr><th>Co-hosted domains</th><td>{_e(rip.get('skipped') or ', '.join(rip.get('domains') or [])[:2000] or '—')}</td></tr></table></section>""")
    tr = (inv.get("web") or {}).get("tracking") or {}
    if tr.get("ids"):
        out.append("<section><h2>G. Tracking-ID correlation</h2><table><tr><th>ID</th><th>Type</th><th>Seen on</th></tr>"
                   + "".join(f"<tr><td class='mono'>{_link(t['search'], t['id'])}</td><td>{_e(t['kind'])}</td><td>{_e(', '.join(t['hosts']))}</td></tr>" for t in tr["ids"]) + "</table></section>")
    org = inv.get("org")
    if org:
        fmt = org.get("email_format") or {}
        gh = org.get("github") or {}
        out.append(f"""<section><h2>H. Organisation recon — {_e(org.get('company'))}</h2><table class="kv">
<tr><th>GitHub organisation</th><td>{_link(gh.get('url'), gh.get('name') or gh.get('login')) if gh else '—'}{f" · {len(gh.get('public_members') or [])} public members" if gh else ''}</td></tr>
<tr><th>Email format</th><td>{_e(fmt.get('format') or 'unknown')} ({_e(fmt.get('confidence'))}, {fmt.get('evidence', 0)} addresses)</td></tr>
<tr><th>Addresses seen</th><td>{_e(', '.join(org.get('emails') or []) or '—')}</td></tr></table>
{('<h3>Staff from public search snippets</h3><ul>' + ''.join(f"<li>{_link(e['url'], e['name'])} — {_e(e.get('headline') or '')}</li>" for e in org.get('employees') or []) + '</ul>') if org.get('employees') else ''}
{('<h3>Code-leak pointers</h3><ul>' + ''.join(f"<li>{_link(h['url'], (h.get('repo') or '') + '/' + (h.get('path') or ''))} <span class='muted'>({_e(h['term'])})</span></li>" for h in (org.get('code_leaks') or {}).get('hits') or []) + '</ul>') if (org.get('code_leaks') or {}).get('hits') else ''}</section>""")
    audit = an.get("self_audit") or {}
    if audit.get("items"):
        out.append("<section><h2>I. Exposure self-audit & remediation</h2><table><tr><th>Severity</th><th>Finding</th><th>Recommendation</th></tr>"
                   + "".join(f"<tr><td class='sev {i['severity']}'>{_e(i['severity'].upper())}</td><td><b>{_e(i['title'])}</b><br><span class='muted small'>{_e(i['detail'])}</span></td><td>{_e(i['fix'])}</td></tr>" for i in audit["items"]) + "</table></section>")
    aiw = inv.get("ai") or {}
    if aiw.get("result"):
        r = aiw["result"]
        out.append(f"""<section><h2>J. AI analyst assessment <span class="muted small">({_e(aiw.get('model'))}, {'redacted input' if aiw.get('redacted_input') else 'full input'}, requested by {_e(aiw.get('generated_by'))})</span></h2>
{''.join(f'<p>{_e(para)}</p>' for para in str(r.get('narrative', '')).split(chr(10)) if para.strip())}
<table><tr><th>Finding</th><th>Evidence</th><th>Confidence</th></tr>{''.join(f"<tr><td>{_e(k['finding'])}</td><td>{_e(k['evidence'])}</td><td>{_e(k['confidence'])}</td></tr>" for k in r.get('key_findings') or [])}</table>
{('<h3>Inconsistencies</h3><ul>' + ''.join(f'<li>{_e(x)}</li>' for x in r.get('inconsistencies') or []) + '</ul>') if r.get('inconsistencies') else ''}
{('<h3>Intelligence gaps</h3><ul>' + ''.join(f'<li>{_e(x)}</li>' for x in r.get('gaps') or []) + '</ul>') if r.get('gaps') else ''}
<p class="muted small">AI-generated assessment; verify every claim against the evidence sections of this report.</p></section>""")
    ev = inv.get("evidence") or {}
    if ev.get("items"):
        out.append(f"<section><h2>K. Evidence manifest (chain of custody)</h2><p class='mono'>Manifest SHA-256 {_e(ev.get('manifest_sha256'))} · collected {_e(ev.get('created_at'))} by {_e(ev.get('analyst'))} · {_e(ev.get('collector'))}</p>"
                   "<table><tr><th>#</th><th>URL</th><th>Captured (UTC)</th><th>Artefacts (SHA-256)</th></tr>"
                   + "".join(f"<tr><td>{e['n']}</td><td>{_link(e['url'])}<br><span class='muted small'>{_e(e.get('label'))} · HTTP {_e(e.get('http_status'))}</span></td><td>{_e(e['captured_at'][:19])}</td><td class='mono'>"
                             + "<br>".join(f"{_e(a['type'])}: {_e(a['sha256'])}" for a in e["artefacts"]) + "</td></tr>" for e in ev["items"]) + "</table></section>")
    return out


CSS = """
.bars{display:flex;align-items:flex-end;gap:3px;height:64px;margin:10px 0 4px}.bars i{flex:1;background:#0f766e;border-radius:2px 2px 0 0;display:block}
.sev{font-weight:700;font-size:11px}.sev.high{color:#dc2626}.sev.medium{color:#d97706}.sev.low{color:#2563eb}.sev.info{color:#6b7280}
:root{--ink:#111827;--muted:#6b7280;--line:#e5e7eb;--accent:#0f766e}
*{box-sizing:border-box}body{margin:0;background:#f3f4f6;color:var(--ink);font:13.5px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:980px;margin:24px auto;background:#fff;padding:40px 48px;box-shadow:0 1px 3px #0001}
header{border-bottom:3px solid var(--ink);padding-bottom:14px;margin-bottom:8px}.tag{font-size:10px;letter-spacing:.18em;color:#b91c1c;font-weight:700}
h1{font-size:30px;margin:6px 0}h2{font-size:17px;margin:30px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}h3{font-size:13px;margin:16px 0 6px;color:#374151}
.muted{color:var(--muted)}.small{font-size:11px}.mono{font-family:ui-monospace,Consolas,monospace;font-size:11.5px;word-break:break-all}
table{width:100%;border-collapse:collapse;margin:6px 0}th,td{text-align:left;vertical-align:top;padding:7px 8px;border-bottom:1px solid var(--line)}
th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#4b5563;background:#f9fafb}.kv th{width:210px}
a{color:var(--accent);word-break:break-all}ul{margin:4px 0;padding-left:18px}
.exposure{float:right;text-align:right;margin:0 0 10px 20px;padding:10px 16px;border-radius:8px;border:2px solid}.exposure b{font-size:34px;display:block;line-height:1}
.exposure span{font-size:10px;letter-spacing:.12em}.high{border-color:#dc2626;color:#dc2626}.medium{border-color:#d97706;color:#d97706}.low{border-color:#059669;color:#059669}
.stats{display:flex;gap:10px;margin:14px 0;clear:both}.stats div{flex:1;border:1px solid var(--line);border-radius:6px;padding:8px 10px;color:var(--muted);font-size:11px}.stats b{display:block;font-size:20px;color:var(--ink)}
.chips{list-style:none;padding:0;display:flex;flex-wrap:wrap;gap:6px}.chips li{padding:3px 9px;border-radius:99px;font-size:11.5px;border:1px solid var(--line)}.chips .on{background:#fef2f2;border-color:#fecaca;color:#991b1b}.chips .off{color:#9ca3af}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:24px}.avatars{display:flex;flex-wrap:wrap;gap:12px}.avatars figure{margin:0;text-align:center;font-size:10px;color:var(--muted)}
.avatars img{width:72px;height:72px;object-fit:cover;border-radius:8px;border:1px solid var(--line);display:block}
.bad{color:#dc2626}.warn{background:#fffbeb;border:1px solid #fcd34d;padding:8px 12px;border-radius:6px}footer{margin-top:34px;color:var(--muted);font-size:11px;text-align:center}
@media print{body{background:#fff}main{box-shadow:none;margin:0;padding:0}section{break-inside:avoid-page}a{color:inherit}}
"""
