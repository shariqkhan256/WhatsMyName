/* WhatsMyName OSINT console — investigation UI. */
const $ = (id) => document.getElementById(id);
const esc = (s = '') => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[c]));
const safeUrl = (u) => (/^https?:\/\//i.test(String(u || '')) ? String(u) : null);
const link = (u, text, cls = '') => (safeUrl(u) ? `<a class="${cls}" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(text ?? u)}</a>` : esc(text ?? u ?? ''));
const fmtDate = (d) => (d ? String(d).slice(0, 10) : '—');
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

const S = { data: null, id: null, timer: null, filter: 'FOUND', cat: null, tab: 'profile', type: 'auto', caps: null, graphKey: '', lastLog: 0, user: null, redact: false, cases: [] };
const qs = (extra = {}) => { const p = new URLSearchParams(extra); if (S.redact) p.set('redact', '1'); const t = p.toString(); return t ? `?${t}` : ''; };

/* ───────────────────────── API ───────────────────────── */
async function api(path, opts = {}) {
  const res = await fetch(path, { credentials: 'same-origin', ...opts, headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'osint-console', ...(opts.headers || {}) } });
  const body = res.headers.get('content-type')?.includes('json') ? await res.json() : await res.text();
  if (res.status === 401 && !path.startsWith('/api/auth/')) { if (window.Console) Console.showAuth(); throw new Error('Signed out — please sign in again.'); }
  if (!res.ok) throw new Error((typeof body?.detail === 'string' ? body.detail : body?.detail?.[0]?.msg) || `Request failed (${res.status})`);
  return body;
}

async function loadCaps() {
  try {
    S.caps = await api('/api/capabilities');
    $('caps').innerHTML = `<i></i> ${S.caps.sites} SITES · ${S.caps.enrichers.length} APIS · ${esc(S.caps.search_provider.toUpperCase())}${S.caps.github_token ? ' · GH TOKEN' : ''}${S.caps.hibp ? ' · HIBP' : ''}${S.caps.ai_configured ? ' · AI' : ''}`;
    const sel = $('o-region'), def = (S.caps.default_region !== 'US' ? S.caps.default_region : (navigator.language.split('-')[1] || 'US')).toUpperCase();
    sel.innerHTML = REGIONS.map(([c, n]) => `<option value="${c}" ${c === def ? 'selected' : ''}>${c} · ${n}</option>`).join('');
  } catch { $('caps').innerHTML = '<i class="off"></i> BACKEND OFFLINE'; }
}

const REGIONS = [['PK', 'Pakistan'], ['IN', 'India'], ['US', 'United States'], ['GB', 'United Kingdom'], ['AE', 'UAE'], ['SA', 'Saudi Arabia'], ['CA', 'Canada'],
  ['AU', 'Australia'], ['DE', 'Germany'], ['FR', 'France'], ['TR', 'Türkiye'], ['BD', 'Bangladesh'], ['NG', 'Nigeria'], ['BR', 'Brazil'], ['QA', 'Qatar'], ['MY', 'Malaysia']];

/* ───────────────────────── target type preview ───────────────────────── */
const TLDS = /\.(com|net|org|io|dev|app|co|ai|me|info|biz|edu|gov|xyz|tech|site|online|blog|cloud|uk|us|de|fr|nl|ru|in|pk|jp|br|au|ca|es|it|eu|pro|page|link|live|security)$/i;
function detectType(q) {
  q = q.trim();
  if (!q) return '';
  const digits = q.replace(/\D/g, '');
  if (/^\+?[\d\s().-]{7,22}$/.test(q) && digits.length >= 7 && digits.length <= 15 && (q.startsWith('+') || digits.length >= 9 || /[\s-]/.test(q))) return 'phone';
  if (/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(q)) return 'email';
  if (/^https?:\/\//i.test(q)) return 'url';
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(q) && TLDS.test(q)) return 'domain';
  if (/\s/.test(q) && /^[\p{L}' -]+$/u.test(q)) return 'name';
  return 'username';
}
function updateDetected() {
  const q = $('query').value;
  const t = S.type === 'auto' ? detectType(q) : S.type;
  $('detected').textContent = q && !q.startsWith('/') ? `→ ${t.toUpperCase()}${S.type === 'auto' ? ' (auto)' : ''}` : '';
}

/* ───────────────────────── investigation lifecycle ───────────────────────── */
async function investigate(query, type = S.type) {
  query = query.trim();
  if (!query) return;
  if (!$('authorized').checked) {
    say('Please confirm you are authorised to investigate this target first.', true);
    $('authorized').closest('.auth').classList.add('shake'); setTimeout(() => $('authorized').closest('.auth').classList.remove('shake'), 600);
    return;
  }
  const caseId = $('case-select').value, justification = $('justification').value.trim();
  if (!caseId && justification.length < 8) {
    say('State the purpose or authorisation for this investigation (engagement, course exercise, consent).', true);
    $('justification').focus(); $('justification').classList.add('shake'); setTimeout(() => $('justification').classList.remove('shake'), 600);
    return;
  }
  const options = { activity: $('o-activity').checked, history: $('o-history').checked, exif: $('o-exif').checked, org_recon: $('o-org').checked, evidence: $('o-evidence').checked,
    target_type: type, sweep: $('o-sweep').checked, html_enrich: $('o-html').checked, domain_recon: $('o-domain').checked, max_usernames: +$('o-max').value,
    web_search: $('o-search').checked, crawl: $('o-crawl').checked, crawl_pages: +$('o-pages').value, crawl_depth: +$('o-depth').value,
    respect_robots: $('o-robots').checked, recursive: $('o-recursive').checked, avatar_match: $('o-avatar').checked, default_region: $('o-region').value };
  try {
    const inv = await api('/api/investigations', { method: 'POST', body: JSON.stringify({ query, authorized: true, options, case_id: caseId || null,
      case_name: $('case-name').value.trim() || null, justification: justification || null, engagement_id: $('engagement').value.trim() || null }) });
    if (!caseId) { await Console.loadCases(); $('case-select').value = inv.case_id; Console.caseChanged(); }
    $('query').value = query; updateDetected();
    say(`Investigation started on ${query}.`, false, Voice.active);
    openCase(inv.id); loadHistory();
  } catch (e) { say(e.message, true); }
}

function openCase(id) {
  S.id = id; S.data = null; S.graphKey = ''; S.lastLog = 0; S.cat = null;
  $('workspace').hidden = false;
  if (S.timer) clearInterval(S.timer);
  poll(); S.timer = setInterval(poll, 1000);
  $('workspace').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function poll() {
  if (!S.id) return;
  let d;
  try { d = await api(`/api/investigations/${S.id}${qs()}`); } catch (e) { clearInterval(S.timer); S.timer = null; say(e.message, true); return; }
  const wasRunning = S.data?.status === 'running';
  S.data = d; render();
  if (d.status !== 'running') {
    clearInterval(S.timer); S.timer = null; loadHistory();
    if (wasRunning && d.status === 'completed' && Voice.active) Voice.speak(`Investigation complete. ${d.profile?.summary || ''}`);
  }
}

/* ───────────────────────── render ───────────────────────── */
function render() {
  const d = S.data; if (!d) return;
  const sw = d.sweep, prof = d.profile, ident = prof?.identity;
  $('case-meta').textContent = `CASE ${d.id.toUpperCase()} · ${(d.target?.type || '').toUpperCase()} · ${d.status.toUpperCase()}`;
  $('case-title').textContent = d.status === 'running' ? `Investigating “${d.query}”` : `${ident?.primary_name && !ident.ambiguous ? ident.primary_name + ' — ' : ''}${d.query}`;
  $('phases').innerHTML = d.phases.map((p, i) => `<li class="ph-${p.status}"><b>${i + 1}</b><span>${esc(p.label)}</span><small>${p.status.toUpperCase()}</small></li>`).join('');
  $('progress-fill').style.width = `${d.progress}%`;
  const running = d.phases.find((p) => p.status === 'running');
  $('progress-label').textContent = d.status === 'running'
    ? `${d.progress}% · ${running?.label || '…'}${running?.key === 'accounts' ? ` · ${sw.completed} / ${sw.total} sites` : ''}`
    : `${d.status.toUpperCase()} · ${plural(sw.found, 'account')} · ${plural(d.profiles.length, 'profile')}`;
  $('duration').textContent = d.duration_ms ? `${(d.duration_ms / 1000).toFixed(1)}s` : 'LIVE';
  $('m-sites').textContent = sw.completed; $('m-found').textContent = sw.found; $('m-profiles').textContent = d.profiles.length;
  $('m-links').textContent = ident ? ident.linked_accounts.length : '—'; $('m-exposure').textContent = prof ? prof.exposure.score : '—';
  $('t-accounts').textContent = sw.found || ''; $('t-web').textContent = (d.web?.pages?.length || 0) + (d.web?.search?.hits?.length || 0) || ''; $('t-timeline').textContent = prof?.timeline.length || ''; $('t-pivots').textContent = prof?.pivots.length || '';
  $('cancel-btn').hidden = d.status !== 'running';
  ['report', 'export', 'ai', 'monitor'].forEach((k) => { if ($(`${k}-btn`)) $(`${k}-btn`).disabled = d.status === 'running' || (k !== 'report' && k !== 'export' && S.user?.role === 'viewer'); });
  $('t-analysis').textContent = d.analysis?.self_audit?.items?.length || ''; $('t-history').textContent = (d.history || []).reduce((n, h) => n + (h.changes?.length || 0), 0) || '';
  $('t-evidence').textContent = d.evidence?.items?.length || ''; $('case-meta').textContent += d.redacted ? ' · REDACTED' : '';
  renderTab();
}

function renderTab() {
  const d = S.data; if (!d) return;
  (RENDERERS[S.tab] || renderProfile)(d);
}

const RENDERERS = {};
function avatar(url, label, cls = '') {
  const initials = esc(String(label || '?').replace(/[^\p{L}\p{N} ]/gu, '').split(/\s+/).map((w) => w[0]).join('').slice(0, 2).toUpperCase() || '?');
  return safeUrl(url) && $('o-images').checked
    ? `<img class="av ${cls}" src="${esc(url)}" alt="" referrerpolicy="no-referrer" loading="lazy" data-fallback="${initials}">`
    : `<span class="av ${cls} ph">${initials}</span>`;
}

function gauge(score, level) {
  const c = 2 * Math.PI * 42, off = c * (1 - score / 100);
  return `<div class="gauge ${level.toLowerCase()}"><svg viewBox="0 0 100 100"><circle cx="50" cy="50" r="42" class="track"/><circle cx="50" cy="50" r="42" class="bar" stroke-dasharray="${c}" stroke-dashoffset="${off}"/></svg><div><b>${score}</b><small>${level}</small></div></div>`;
}

function factList(title, items, render = (i) => esc(i.value)) {
  return `<div class="fact"><h4>${title}<i>${items.length || ''}</i></h4>${items.length ? `<ul>${items.slice(0, 8).map((i) => `<li><span>${render(i)}</span><em>${esc(i.sources.join(' · '))}</em></li>`).join('')}</ul>` : '<p class="muted">None observed</p>'}</div>`;
}

function profileCard(p) {
  const reasons = (p.stats?.confidence_reasons || []).join('\n');
  const scored = !!p.stats?.confidence_reasons;
  const tone = !scored ? 'na' : p.confidence >= 65 ? 'hi' : p.confidence >= 40 ? 'mid' : 'lo';
  const stats = [p.location && `📍 ${esc(p.location)}`, p.company && `🏢 ${esc(p.company)}`, p.created_at && `joined ${fmtDate(p.created_at)}`,
    p.followers != null && `${p.followers.toLocaleString()} followers`, p.stats?.public_repos != null && `${p.stats.public_repos} repos`,
    p.stats?.karma != null && `${p.stats.karma} karma`, p.stats?.total_karma != null && `${p.stats.total_karma} karma`,
    p.stats?.rating != null && `rating ${p.stats.rating}`, p.stats?.packages_maintained != null && `${p.stats.packages_maintained} packages`].filter(Boolean);
  const langs = (p.stats?.top_languages || []).map((l) => `<span class="tag">${esc(l)}</span>`).join('');
  return `<article class="pcard ${p.source}">
    <header>${avatar(p.avatar, p.display_name || p.username)}<div><b>${esc(p.platform)}</b><small>${link(p.url, '@' + p.username)}</small></div>
      <span class="conf ${tone}" title="${esc(scored ? reasons : 'scored during correlation')}">${scored ? p.confidence : '··'}</span></header>
    ${p.display_name ? `<h5>${esc(p.display_name)}</h5>` : ''}
    ${p.bio ? `<p>${esc(p.bio.slice(0, 220))}</p>` : ''}
    ${stats.length ? `<div class="pstats">${stats.join('<i>·</i>')}</div>` : ''}
    ${langs ? `<div class="tags">${langs}</div>` : ''}
    ${p.emails?.length ? `<div class="pmail">✉ ${p.emails.map(esc).join(', ')}</div>` : ''}
    ${p.phones?.length ? `<div class="pmail">☎ ${p.phones.map(esc).join(', ')}</div>` : ''}
    ${p.stats?.job_title ? `<div class="pstats">💼 ${esc(p.stats.job_title)}</div>` : ''}${p.stats?.education ? `<div class="pstats">🎓 ${esc(p.stats.education)}</div>` : ''}
    ${p.via ? `<div class="via">↳ ${esc(p.via)}</div>` : p.stats?.found_via ? `<div class="via">↳ ${esc(p.stats.found_via)}</div>` : ''}
    <footer><span class="src s-${p.source}">${{ api: 'PLATFORM API', html: 'PAGE METADATA', web: 'CRAWLER', search: 'SEARCH RESULT' }[p.source] || p.source}</span><span class="why">${esc((p.stats?.confidence_reasons || []).slice(-1)[0] || '')}</span></footer>
  </article>`;
}

function renderProfile(d) {
  const prof = d.profile, ident = prof?.identity;
  const cards = d.profiles.map(profileCard).join('');
  if (!prof) {
    $('tab-profile').innerHTML = `<div class="pending"><div class="spinner"></div><p>${d.status === 'running' ? 'Correlation runs after enrichment. Profiles appear below as they are discovered.' : 'No profile was produced.'}</p></div><div class="pgrid">${cards}</div>`;
    return;
  }
  const main = ident.avatars[0];
  const mosaic = ident.avatars.slice(1, 7).map((a) => `<span title="${esc(a.source)}">${avatar(a.url, a.source, 'sm')}</span>`).join('');
  const exposed = Object.entries(prof.exposure.items).map(([k, v]) => `<li class="${v ? 'on' : ''}">${v ? '●' : '○'} ${esc(k)}</li>`).join('');
  const clusters = ident.clusters.map((c, i) => `<div class="cluster ${c.primary ? 'primary' : ''}"><b>${c.primary ? 'PRIMARY IDENTITY' : `GROUP ${i + 1}`}</b><span>${esc(c.names.join(' / ') || 'no name')}</span><small>${esc(c.locations.join(' · ') || '')}</small><em>${esc(c.platforms.join(', '))}</em></div>`).join('');
  const linked = ident.linked_accounts.map((a) => `<span class="chip ${a.verified ? 'verified' : ''}" title="linked from ${esc(a.sources.join(', '))}${a.verified ? ' · ' + esc(a.verified) : ''}">${a.verified ? '✔ ' : ''}<b>${esc(a.service)}</b> ${link(a.url, a.handle)}</span>`).join('');

  $('tab-profile').innerHTML = `
  <div class="profile-grid">
    <aside class="idcard">
      <div class="idhead">${avatar(main?.url, ident.primary_name || d.query, 'lg')}<div class="mosaic">${mosaic}</div></div>
      <h3>${esc(ident.ambiguous ? 'Unattributed handle' : ident.primary_name || d.query)}</h3>
      <p class="idsub">${esc(ident.primary_location || 'Location unknown')}${ident.organisations[0] ? ' · ' + esc(ident.organisations[0].value) : ''}</p>
      ${ident.ambiguous ? '<p class="warn">⚠ Handle collision: the evidence points to several unrelated people. No single identity is asserted.</p>' : ''}
      ${gauge(prof.exposure.score, prof.exposure.level)}
      <ul class="exposed">${exposed}</ul>
      ${ident.interests.length ? `<div class="tags">${ident.interests.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div>` : ''}
      ${prof.reverse_image?.length ? `<div class="revimg"><small>REVERSE IMAGE SEARCH</small>${prof.reverse_image.slice(0, 3).map((r) => `<div>${avatar(r.url, r.source, 'sm')}<span>${r.links.map((l) => link(l.url, l.name)).join(' · ')}</span></div>`).join('')}</div>` : ''}
    </aside>
    <div class="idmain">
      <div class="brief"><div class="brief-head"><p class="eyebrow">INTELLIGENCE BRIEFING</p><button class="ghost" data-action="brief">🔊 READ ALOUD</button></div><p>${esc(prof.summary)}</p></div>
      <div class="facts">
        ${factList('Names', ident.names)}${factList('Locations', ident.locations)}${factList('Organisations / roles', ident.organisations)}
        ${factList('Email addresses', ident.emails, (i) => `<code>${esc(i.value)}</code>`)}${factList('Phone numbers', ident.phones)}${factList('Websites', ident.websites, (i) => link(i.value))}
      </div>
      ${clusters ? `<h4 class="sub">Identity clusters <small>profiles are grouped only by matching names, shared emails or explicit cross-links</small></h4><div class="clusters">${clusters}</div>` : ''}
      ${linked ? `<h4 class="sub">Linked identities <small>✔ = cryptographically or platform verified</small></h4><div class="chips">${linked}</div>` : ''}
    </div>
  </div>
  <h4 class="sub">Enriched profiles <small>hover the score for the reasoning</small></h4><div class="pgrid">${cards || '<p class="muted">No profiles.</p>'}</div>`;
}

function renderAccounts(d) {
  const cats = {};
  d.results.filter((r) => r.status === 'FOUND').forEach((r) => { cats[r.category || 'misc'] = (cats[r.category || 'misc'] || 0) + 1; });
  $('cat-chips').innerHTML = Object.entries(cats).sort((a, b) => b[1] - a[1]).map(([c, n]) => `<button class="${S.cat === c ? 'active' : ''}" data-cat="${esc(c)}">${esc(c)} <i>${n}</i></button>`).join('');
  const term = $('filter-search').value.toLowerCase();
  const rows = d.results.filter((r) => (S.filter === 'ALL' || r.status === S.filter) && (!S.cat || (r.category || 'misc') === S.cat) && (!term || `${r.site} ${r.profile_url || ''}`.toLowerCase().includes(term)));
  const enriched = new Set(d.profiles.map((p) => p.platform.toLowerCase()));
  $('results').innerHTML = rows.length
    ? rows.slice(0, 600).map((r) => `<div class="result"><div class="result-main"><strong>${esc(r.site)}${enriched.has(r.site.toLowerCase()) ? ' <span class="tag">enriched</span>' : ''}</strong><small>${esc(r.profile_url || r.error || 'No profile URL')}</small></div><span class="cat">${esc(r.category)}</span><span class="status status-${r.status.replace(/[^A-Z]+/g, '-')}">${esc(r.status)}</span>${safeUrl(r.profile_url) ? `<a href="${esc(r.profile_url)}" target="_blank" rel="noopener noreferrer" title="Open profile">↗</a>` : '<span></span>'}</div>`).join('')
    : `<div class="empty"><span>⌁</span><p>${d.sweep.total ? 'No results match this view.' : 'The username sweep was not run for this target.'}</p></div>`;
}

const CAT_COLORS = ['#4de3d1', '#75e6a5', '#ffc76b', '#ff7186', '#9d8cff', '#5aa9ff', '#f78fe0', '#c3e86b'];
function renderGraph(d) {
  const key = `${d.id}|${d.status}|${d.profiles.length}|${d.sweep.found}|${$('o-images').checked}`;
  if (key === S.graphKey) return;
  S.graphKey = key;
  const nodes = [], links = [], seen = new Set();
  const add = (n) => { if (!seen.has(n.id)) { seen.add(n.id); nodes.push(n); } return n.id; };
  const ident = d.profile?.identity;
  const root = add({ id: 'root', label: ident?.primary_name && !ident.ambiguous ? ident.primary_name : d.query, kind: 'target', r: 26, color: '#4de3d1', fixed: true, image: ident?.avatars?.[0]?.url, detail: `${d.target?.type || ''} target` });
  const clusterColor = (c) => (c == null ? '#5d6b82' : CAT_COLORS[c % CAT_COLORS.length]);
  for (const p of d.profiles) {
    const id = add({ id: `p:${p.platform}:${p.username}`, label: p.platform, kind: 'profile', r: 10 + Math.round(p.confidence / 12), color: clusterColor(p.stats?.cluster), image: p.avatar, url: p.url, detail: `${p.display_name || '@' + p.username} · confidence ${p.confidence}${p.location ? ' · ' + p.location : ''}` });
    links.push({ source: root, target: id, kind: p.confidence >= 65 ? 'strong' : 'weak', len: 150 - p.confidence });
    for (const ph of p.phones || []) links.push({ source: id, target: add({ id: `t:${ph}`, label: ph, kind: 'entity', r: 7, color: '#5aa9ff', detail: 'phone' }), kind: 'entity', len: 70 });
    for (const e of p.emails || []) links.push({ source: id, target: add({ id: `e:${e}`, label: e, kind: 'entity', r: 7, color: '#ff7186', detail: 'email' }), kind: 'entity', len: 70 });
    if (p.location) links.push({ source: id, target: add({ id: `l:${p.location.toLowerCase().split(',')[0]}`, label: p.location, kind: 'entity', r: 7, color: '#ffc76b', detail: 'location' }), kind: 'entity', len: 70 });
    for (const a of p.linked_accounts || []) links.push({ source: id, target: add({ id: `a:${a.service}:${a.handle}`.toLowerCase(), label: `${a.service}: ${a.handle}`, kind: 'linked', r: 7, color: '#9d8cff', url: a.url, detail: a.verified ? `verified via ${a.verified}` : 'self-declared link' }), kind: 'linked', len: 80 });
  }
  const covered = new Set(d.profiles.map((p) => p.platform.toLowerCase()));
  const found = d.results.filter((r) => r.status === 'FOUND' && !covered.has(r.site.toLowerCase()));
  const cats = [...new Set(found.map((r) => r.category || 'misc'))];
  for (const r of found) {
    const c = r.category || 'misc';
    const hub = add({ id: `c:${c}`, label: c, kind: 'category', r: 12, color: '#24324a', detail: `${found.filter((x) => (x.category || 'misc') === c).length} accounts` });
    if (!links.some((l) => l.target === hub)) links.push({ source: root, target: hub, kind: 'hub', len: 130 });
    links.push({ source: hub, target: add({ id: `s:${r.site}:${r.username}`, label: r.site, kind: 'site', r: 5, color: CAT_COLORS[cats.indexOf(c) % CAT_COLORS.length], url: r.profile_url, detail: r.profile_url }), kind: 'site', len: 55 });
  }
  $('graph-legend').innerHTML = '<span><i style="background:#4de3d1"></i>target</span><span><i style="background:#75e6a5"></i>enriched profile (colour = identity cluster)</span><span><i style="background:#ff7186"></i>email</span><span><i style="background:#ffc76b"></i>location</span><span><i style="background:#5aa9ff"></i>phone</span><span><i style="background:#9d8cff"></i>linked identity</span><span><i style="background:#24324a"></i>category → sweep hits</span><span class="muted">drag · scroll to zoom · click to open</span>';
  Graph.render($('graph'), { nodes, links }, { tip: $('graph-tip'), loadImages: $('o-images').checked, onNodeClick: (n) => { if (safeUrl(n.url)) window.open(n.url, '_blank', 'noopener'); } });
}

function renderTimeline(d) {
  const tl = d.profile?.timeline || [];
  $('tab-timeline').innerHTML = tl.length
    ? `<ol class="timeline">${tl.map((t) => `<li><time>${fmtDate(t.date)}</time><div><b>${esc(t.event)}</b><small>${esc(t.source)}</small></div></li>`).join('')}</ol>`
    : `<div class="empty"><span>⌛</span><p>${d.status === 'running' ? 'Timeline is built during correlation.' : 'No dated events were found.'}</p></div>`;
}

function kv(rows) { return `<table class="kv">${rows.filter(([, v]) => v !== undefined).map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v || '<span class="muted">—</span>'}</td></tr>`).join('')}</table>`; }

function renderInfra(d) {
  let html = '';
  if (d.phone) {
    const ph = d.phone;
    html += `<div class="icard"><h3>☎ Phone · <code>${esc(ph.international || ph.input)}</code> ${ph.valid ? '<span class="chip ok-chip">VALID</span>' : '<span class="chip bad">INVALID</span>'}</h3>
      ${ph.error ? `<p class="bad">${esc(ph.error)}</p>` : `<div class="icols"><div>${kv([['Country', esc(`${ph.country || '—'} (${ph.region || '?'})`)], ['Area / location', esc(ph.location)], ['Line type', esc(ph.line_type)],
        ['Original carrier', esc(ph.carrier)], ['Time zones', esc((ph.timezones || []).join(', '))], ['E.164', `<code>${esc(ph.e164)}</code>`],
        ...(ph.numverify ? [['NumVerify', esc(JSON.stringify(ph.numverify))]] : [])])}</div>
      <div>${kv([['Formats searched', (ph.formats || []).map((f) => `<code>${esc(f)}</code>`).join(' ')], ['Manual checks', (ph.manual_checks || []).map((m) => link(m.url, m.name)).join('<br>')]])}
      ${(ph.notes || []).map((n) => `<p class="muted small">ⓘ ${esc(n)}</p>`).join('')}</div></div>`}</div>`;
  }
  if (d.email) {
    const e = d.email;
    const br = e.breaches == null ? '<span class="muted">not checked</span>' : e.breaches.length ? e.breaches.map((b) => `<span class="chip bad">${esc(b.name)} <small>${esc(b.date || '')}</small></span>`).join(' ') : '<span class="ok">no known breaches</span>';
    html += `<div class="icard"><h3>✉ Email · <code>${esc(e.email)}</code></h3>${kv([
      ['Provider', `${e.freemail ? 'Free webmail' : 'Custom domain'}${e.disposable ? ' <span class="chip bad">DISPOSABLE</span>' : ''}${e.plus_alias ? ' <span class="chip">plus-alias</span>' : ''}`],
      ['Domain accepts mail', e.deliverable_domain == null ? '' : e.deliverable_domain ? '<span class="ok">yes</span>' : '<span class="bad">no MX records</span>'],
      ['MX', esc((e.mx || []).join(', '))], ['Gravatar', e.gravatar ? link(e.gravatar.url, 'profile linked to this email') : 'none'], [`Breaches${e.breach_source ? ' (' + e.breach_source + ')' : ''}`, br],
      ['PGP keys', (e.pgp_keys || []).map((k) => `<div><code>${esc(k.key_id)}</code> ${fmtDate(k.created)} — ${esc(k.uids.join('; '))}</div>`).join('') || 'none on public keyservers'],
      ['Git commit identities', (e.github_commits || []).map((c) => `<div>${link(c.login ? 'https://github.com/' + c.login : null, c.login || '—')} as “${esc(c.name)}” · ${c.commits} commits · ${fmtDate(c.first)} → ${fmtDate(c.last)} <span class="muted">${esc((c.repos || []).join(', '))}</span></div>`).join('') || 'none']])}</div>`;
  }
  for (const dm of d.domains) {
    const dns = dm.dns || {}, reg = dm.registration || {}, web = dm.web || {}, host = dm.hosting || {};
    const recs = Object.entries(dns.records || {}).filter(([, v]) => v.length).map(([k, v]) => [k, `<code>${v.map(esc).join('<br>')}</code>`]);
    html += `<div class="icard"><h3>◍ Domain · ${link('https://' + dm.domain, dm.domain)}</h3>
      ${(dns.findings || []).length ? `<div class="findings">${dns.findings.map((f) => `<p>⚠ ${esc(f)}</p>`).join('')}</div>` : ''}
      <div class="icols"><div>${kv([['Registrar', esc(reg.registrar)], ['Registered', fmtDate(reg.created)], ['Expires', fmtDate(reg.expires)], ['Nameservers', esc((reg.nameservers || []).join(', '))],
        ['Hosting', esc([host.ip, host.org, host.city, host.country].filter(Boolean).join(' · '))], ['Mail providers', esc((dns.mail_providers || []).join(', '))],
        ['Site verifications', esc((dns.site_verifications || []).join(', '))], ['Wayback', dm.wayback ? link(dm.wayback.url, 'first capture ' + dm.wayback.first_capture) : '']])}</div>
      <div>${kv([['HTTP', web.status ? `${web.status} · ${link(web.url)}` : ''], ['Title', esc(web.title)], ['Technologies', (web.technologies || []).map((t) => `<span class="tag">${esc(t)}</span>`).join(' ')],
        ['Missing security headers', (web.missing_security_headers || []).map((h) => `<span class="chip bad">${esc(h)}</span>`).join(' ')], ...recs])}</div></div>
      ${dm.exposure || dm.reverse_ip ? `<div class="icols"><div>${kv([['Open ports (Shodan InternetDB)', esc((dm.exposure?.ports || []).join(', ') || dm.exposure?.note || '—')],
        ['Known CVEs', (dm.exposure?.vulns || []).map((v) => `<span class="chip bad">${esc(v)}</span>`).join(' ') || '<span class="ok">none listed</span>'], ['CPEs', esc((dm.exposure?.cpes || []).join(', '))]])}</div>
        <div>${kv([['Co-hosted domains', dm.reverse_ip?.skipped ? `<span class="muted">${esc(dm.reverse_ip.skipped)}</span>` : (dm.reverse_ip?.domains || []).slice(0, 40).map((x) => `<code>${esc(x)}</code>`).join(' ') + (dm.reverse_ip?.total > 40 ? ` +${dm.reverse_ip.total - 40}` : '')],
        ['Tracking IDs', (dm.web?.tracking || []).map((t) => `<span class="chip">${esc(t.kind)} <code>${esc(t.id)}</code></span>`).join(' ')]])}</div></div>` : ''}
      ${dm.subdomains?.length ? `<details class="subs"><summary>${dm.subdomains.length} subdomains from certificate transparency (${esc(dm.subdomain_source)})</summary><div>${dm.subdomains.map((s) => `<code>${esc(s)}</code>`).join(' ')}</div></details>` : ''}</div>`;
  }
  if (d.org) {
    const o = d.org, f = o.email_format || {}, gh = o.github;
    html += `<div class="icard"><h3>🏢 Organisation recon · ${esc(o.company)}</h3><div class="icols"><div>${kv([['GitHub org', gh ? `${link(gh.url, gh.name || gh.login)} · ${gh.public_repos} repos · ${(gh.public_members || []).length} public members` : 'none'],
      ['Email format', f.format ? `<code>${esc(f.format)}</code> (${esc(f.confidence)}, ${f.evidence} addresses)` : 'unknown'], ['Addresses @domain', (o.emails || []).map((e) => `<code>${esc(e)}</code>`).join(' ')],
      ['Members', (gh?.public_members || []).slice(0, 30).map((m) => link('https://github.com/' + m, m)).join(', ')]])}</div>
      <div>${kv([['Staff (public search)', (o.employees || []).slice(0, 20).map((e) => `<div>${link(e.url, e.name)} <span class="muted">${esc(e.headline || '')}</span></div>`).join('') || '<span class="muted">none (search throttled or no results)</span>'],
      ['Candidate addresses', (o.candidates || []).slice(0, 15).map((c) => `<div><code>${esc(c.email)}</code> <span class="muted">${esc(c.status)}</span></div>`).join('')],
      ['Code-leak search', o.code_leaks?.searched ? ((o.code_leaks.hits || []).map((h) => `<div>${link(h.url, `${h.repo}/${h.path}`)} <span class="muted">${esc(h.term)}</span></div>`).join('') || 'no hits') : `${esc(o.code_leaks?.reason || '')}<br>${(o.code_leaks?.links || []).slice(0, 4).map((l) => link(l.url, l.term)).join(' · ')}`]])}</div></div></div>`;
  }
  $('tab-infra').innerHTML = html || `<div class="empty"><span>◍</span><p>${d.status === 'running' ? 'Infrastructure recon runs after enrichment.' : 'No email or domain was in scope. Investigate an email or domain, or follow a domain pivot.'}</p></div>`;
}

function renderWeb(d) {
  const w = d.web || {}, sr = w.search, pages = w.pages || [];
  let html = '';
  if (sr) {
    html += `<div class="icard"><h3>⌕ Search-engine dorking · ${sr.provider === 'none' ? 'all keyless engines throttled' : esc(sr.provider)}</h3>
      ${sr.throttled?.length ? `<p class="findings">⚠ Throttled: ${esc(sr.throttled.join(', '))}. Run the dorks below by hand, or set <code>BRAVE_API_KEY</code> / <code>GOOGLE_CSE_KEY</code> + <code>GOOGLE_CSE_ID</code> for reliable automated search.</p>` : ''}
      <table class="dorks"><tr><th>Purpose</th><th>Query</th><th>Status</th><th></th></tr>${sr.queries.map((q) => `<tr><td>${esc(q.purpose)}</td><td><code>${esc(q.query)}</code></td><td class="st-${esc(q.status.split(':')[0])}">${esc(q.status)}${q.results ? ' · ' + q.results : ''}</td><td>${link(q.links.Google, 'Google')} ${link(q.links.Bing, 'Bing')}</td></tr>`).join('')}</table>
      ${sr.hits.length ? `<h4 class="sub">Results <small>✔ = matched to the target by handle or name</small></h4><div class="hits">${sr.hits.slice(0, 80).map((h) => `<div class="hit ${h.relevant ? 'rel' : ''}"><span class="hplat">${esc(h.platform || 'web')}</span><div>${link(h.url, h.title)}<small>${esc(h.snippet)}</small>${Object.keys(h.parsed || {}).length ? `<em>${esc(Object.entries(h.parsed).map(([k, v]) => k + ': ' + v).join(' · '))}</em>` : ''}</div>${h.relevant ? '<b class="ok">✔</b>' : ''}</div>`).join('')}</div>` : ''}</div>`;
  }
  if (w.pivoted?.length) html += `<div class="icard"><h3>⤳ Recursive pivots</h3>${w.pivoted.map((p) => `<div class="pv">${p.found ? '<b class="ok">✔</b>' : '<b class="muted">·</b>'} <b>${esc(p.platform)}</b> <code>${esc(p.handle)}</code> <span class="muted">${esc(p.reason)}</span></div>`).join('')}</div>`;
  if (pages.length) {
    html += `<div class="icard"><h3>🕸 Identity crawler · ${pages.length} pages</h3><div class="pages">${pages.map((pg) => {
      const ev = [pg.person?.name && `👤 ${esc(pg.person.name)}`, pg.person?.job_title && `💼 ${esc(pg.person.job_title)}`, pg.person?.works_for && `🏢 ${esc(pg.person.works_for)}`, pg.person?.location && `📍 ${esc(pg.person.location)}`,
        pg.platform?.name && `👤 ${esc(pg.platform.name)}`, pg.platform?.followers && `${esc(pg.platform.followers)} followers`,
        ...pg.emails.map((e) => `✉ <code>${esc(e)}</code>`), ...pg.phones.map((p) => `☎ <code>${esc(p)}</code>`)].filter(Boolean);
      return `<div class="page ${pg.note ? 'skip' : ''}"><div class="pmeta"><span class="kind k-${esc(pg.kind)}">${esc(pg.kind)}</span><span class="depth">d${pg.depth}</span></div>
        <div class="pbody">${link(pg.final_url || pg.url, (pg.title || pg.final_url || pg.url).slice(0, 110))}<small>${esc(pg.reason)}${pg.note ? ' · <b>' + esc(pg.note) + '</b>' : ''}</small>
        ${ev.length ? `<div class="ev">${ev.join('<i>·</i>')}</div>` : ''}${pg.social?.length ? `<div class="chips">${pg.social.slice(0, 10).map((x) => `<span class="chip"><b>${esc(x.platform)}</b> ${link(x.url, x.handle)}</span>`).join('')}</div>` : ''}</div></div>`;
    }).join('')}</div></div>`;
  }
  $('tab-web').innerHTML = html || `<div class="empty"><span>🕸</span><p>${d.status === 'running' ? 'Web search and crawling run after email · phone · domain intel.' : 'Web reconnaissance was disabled for this investigation.'}</p></div>`;
}

function renderPivots(d) {
  const pv = d.profile?.pivots || [];
  $('tab-pivots').innerHTML = pv.length
    ? `<p class="muted">New identifiers surfaced during this investigation. Each can seed a follow-up investigation.</p><div class="pivots">${pv.map((p, i) => `<div class="pivot"><span class="pnum">${i + 1}</span><span class="ptype ${p.type}">${esc(p.type)}</span><b>${esc(p.value)}</b><small>${esc(p.reason)}</small><button data-pivot="${i}">INVESTIGATE →</button></div>`).join('')}</div>`
    : `<div class="empty"><span>⤳</span><p>${d.status === 'running' ? 'Pivots are computed during correlation.' : 'No pivots found.'}</p></div>`;
}

function renderLog(d) {
  const box = $('log');
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  box.innerHTML = d.log.map((l) => `<div class="ll ${l.level}"><time>${l.t.slice(11, 19)}</time><span>${esc(l.msg)}</span></div>`).join('');
  if (atBottom || S.lastLog === 0) box.scrollTop = box.scrollHeight;
  S.lastLog = d.log.length;
}

/* ───────────────────────── history ───────────────────────── */
async function loadHistory() {
  let rows = [];
  try { rows = await api(`/api/investigations${$('case-filter')?.value ? '?case_id=' + encodeURIComponent($('case-filter').value) : ''}`); } catch { return; }
  const caseName = (id) => S.cases.find((c) => c.id === id)?.name || '—';
  $('history-list').innerHTML = rows.length ? rows.slice(0, 30).map((r) => `<div class="history-row ${r.id === S.id ? 'current' : ''}">
      <span class="htype">${esc((r.type || '?').toUpperCase())}</span>
      <span class="hq"><strong>${esc(r.query)}</strong><small class="muted">${esc(r.started_at.slice(0, 16).replace('T', ' '))} · case ${esc(caseName(r.case_id))} · ${esc(r.created_by || '—')}${r.monitor_id ? ' · monitor' : ''} · ${r.found ?? 0} accounts · ${r.profiles ?? 0} profiles${r.exposure != null ? ' · exposure ' + r.exposure : ''} · ${esc(r.status)}</small></span>
      <button data-open="${r.id}">OPEN</button><button class="danger" data-del="${r.id}" title="Delete case file">✕</button></div>`).join('')
    : '<p class="muted">No investigations yet.</p>';
}

/* ───────────────────────── exports ───────────────────────── */
function exportAs(kind) {
  if (!S.id) return;
  if (kind === 'report') window.open(`/api/investigations/${S.id}/report.html${qs()}`, '_blank', 'noopener');
  else if (kind === 'pdf') location.href = `/api/investigations/${S.id}/report.pdf${qs()}`;
  else location.href = `/api/investigations/${S.id}/export.${kind === 'stix' ? 'stix.json' : kind}${qs()}`;
}

/* ───────────────────────── messages & voice ───────────────────────── */
function say(text, isError = false, speak = Voice.active) {
  $('message').textContent = text; $('message').className = `message ${isError ? 'err' : 'ok'}`;
  if (speak) Voice.speak(text);
}
function brief() {
  const d = S.data;
  if (!d) return Voice.speak('There is no investigation open.');
  if (d.status === 'running') return Voice.speak(status());
  Voice.speak(d.profile?.summary || 'The investigation produced no profile.');
}
function status() {
  const d = S.data; if (!d) return 'No investigation is open.';
  const ph = d.phases.find((p) => p.status === 'running');
  return d.status === 'running' ? `${d.progress} percent done. Currently on ${ph?.label}. ${plural(d.sweep.found, 'account')} found and ${plural(d.profiles.length, 'profile')} enriched so far.`
    : `The investigation of ${d.query} is ${d.status}. ${plural(d.sweep.found, 'account')}, ${plural(d.profiles.length, 'enriched profile')}.`;
}
function setTab(tab) {
  S.tab = tab;
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.id === `tab-${tab}`));
  if (tab === 'graph') S.graphKey = '';
  renderTab();
}
function setFilter(f) {
  S.filter = f;
  document.querySelectorAll('#filters button').forEach((b) => b.classList.toggle('active', b.dataset.filter === f));
  if (S.data) renderAccounts(S.data);
}
function followPivot(i) {
  const p = S.data?.profile?.pivots?.[i];
  if (!p) return say(`There is no pivot number ${i + 1}.`, true);
  setType(p.type); investigate(p.value, p.type);
}
function setType(t) {
  S.type = ['auto', 'username', 'email', 'phone', 'domain', 'name'].includes(t) ? t : 'auto';
  document.querySelectorAll('#types button').forEach((b) => b.classList.toggle('active', b.dataset.type === S.type));
  updateDetected();
}

function helpText() { return Voice.HELP.map(([c, d]) => `“${c}” — ${d}`).join('\n'); }
function showHelp() {
  $('palette').hidden = false;
  $('palette').innerHTML = `<div class="pal-title">VOICE COMMANDS ${Voice.supported ? '' : '<em>(speech recognition needs Chrome or Edge)</em>'}</div>` + Voice.HELP.map(([c, d]) => `<div class="pal-item static"><code>${esc(c)}</code><small>${esc(d)}</small></div>`).join('')
    + '<div class="pal-title">SLASH COMMANDS</div>' + SLASH.map((s) => `<div class="pal-item static"><code>${esc(s.cmd)}</code><small>${esc(s.desc)}</small></div>`).join('');
}

function handleVoice(cmd, heard) {
  $('voice-text').textContent = `“${heard}”`;
  if (!cmd) { $('voice-state').textContent = 'NOT RECOGNISED — SAY “HELP”'; return; }
  $('voice-state').textContent = `→ ${cmd.action.toUpperCase()}`;
  switch (cmd.action) {
    case 'investigate': setType(cmd.type); investigate(cmd.target, cmd.type); break;
    case 'authorize': $('authorized').checked = true; Voice.speak('Authorisation confirmed.'); break;
    case 'tab': setTab(cmd.tab); Voice.speak(`Showing ${cmd.tab === 'infra' ? 'infrastructure' : cmd.tab}.`); break;
    case 'brief': brief(); break;
    case 'status': Voice.speak(status()); break;
    case 'cancel': if (S.data?.status === 'running') { api(`/api/investigations/${S.id}/cancel`, { method: 'POST' }); Voice.speak('Stopping the investigation.'); } else Voice.speak('Nothing is running.'); break;
    case 'hush': Voice.hush(); break;
    case 'voice-off': Voice.speak('Voice control off.'); Voice.stop(); break;
    case 'report': exportAs('report'); Voice.speak('Opening the report.'); break;
    case 'export': exportAs(cmd.format); break;
    case 'filter': setTab('accounts'); setFilter(cmd.filter); break;
    case 'pivot': followPivot(cmd.index); break;
    case 'help': showHelp(); Voice.speak('You can say: investigate, followed by a username, email, domain, or name. Show graph, timeline or pivots. Brief me. Status. Follow pivot one. Open report. Or stop.'); break;
    case 'whois': { const i = S.data?.profile?.identity; Voice.speak(!i ? 'I do not know yet.' : i.ambiguous ? 'That handle is shared by several unrelated people, so I cannot name one person.' : i.primary_name ? `The primary identity is ${i.primary_name}.` : 'No real name was found.'); break; }
    case 'where': { const i = S.data?.profile?.identity; Voice.speak(i?.primary_location ? `The reported location is ${i.primary_location}.` : 'No location was found.'); break; }
  }
}

Voice.onCommand = handleVoice;
Voice.onTranscript = (t, final) => { $('voice-text').textContent = final ? `“${t}”` : `${t}…`; };
Voice.onState = (state, detail) => {
  const on = state === 'listening' || state === 'dictating';
  $('voice-btn').classList.toggle('on', Voice.active); $('voice-btn').setAttribute('aria-pressed', String(Voice.active));
  $('mic-inline').classList.toggle('on', state === 'dictating');
  $('voice-hud').hidden = !Voice.active && state !== 'unsupported' && state !== 'denied';
  $('voice-state').textContent = { listening: 'LISTENING', dictating: 'DICTATING', off: 'OFF', unsupported: 'UNSUPPORTED', denied: 'MICROPHONE BLOCKED', error: `ERROR: ${detail}` }[state] || state.toUpperCase();
  if (state === 'unsupported') $('voice-text').textContent = 'Speech recognition needs Chrome or Edge. Spoken briefings still work here.';
  if (state === 'denied') $('voice-text').textContent = 'Allow microphone access for this page in the browser’s site settings.';
  if (state === 'listening' && on && !S._greeted) { S._greeted = true; Voice.speak('Voice control on. Say help for commands.'); }
};

/* ───────────────────────── slash-command palette ───────────────────────── */
const SLASH = [
  { cmd: '/voice', desc: 'toggle hands-free voice control', run: () => Voice.toggle() },
  { cmd: '/user <name>', desc: 'investigate as a username', run: (a) => { setType('username'); investigate(a, 'username'); } },
  { cmd: '/email <address>', desc: 'investigate an email address', run: (a) => { setType('email'); investigate(a, 'email'); } },
  { cmd: '/phone <number>', desc: 'phone-number intel + dorks (PhoneInfoga-style)', run: (a) => { setType('phone'); investigate(a, 'phone'); } },
  { cmd: '/domain <domain>', desc: 'passive domain recon + owner footprint', run: (a) => { setType('domain'); investigate(a, 'domain'); } },
  { cmd: '/name <full name>', desc: 'full-name search with username permutations', run: (a) => { setType('name'); investigate(a, 'name'); } },
  { cmd: '/brief', desc: 'read the briefing aloud', run: () => brief() },
  { cmd: '/report', desc: 'open the printable intelligence report', run: () => exportAs('report') },
  { cmd: '/json', desc: 'export the case as JSON', run: () => exportAs('json') },
  { cmd: '/csv', desc: 'export profiles + sweep as CSV', run: () => exportAs('csv') },
  { cmd: '/pdf', desc: 'download the report as PDF', run: () => exportAs('pdf') },
  { cmd: '/stix', desc: 'export a STIX 2.1 bundle', run: () => exportAs('stix') },
  { cmd: '/graphml', desc: 'export the link graph for Maltego / Gephi', run: () => exportAs('graphml') },
  { cmd: '/ai', desc: 'run the AI analyst on this case', run: () => Console.runAI() },
  { cmd: '/monitor', desc: 'monitor this target on a schedule', run: () => Console.monitorCurrent() },
  { cmd: '/redact', desc: 'toggle redaction of emails and phone numbers', run: () => Console.toggleRedact() },
  { cmd: '/audit', desc: 'self-audit: what this footprint exposes', run: () => setTab('analysis') },
  { cmd: '/pivot <n>', desc: 'investigate pivot number n', run: (a) => followPivot((parseInt(a, 10) || 1) - 1) },
  { cmd: '/cancel', desc: 'stop the running investigation', run: () => S.id && api(`/api/investigations/${S.id}/cancel`, { method: 'POST' }) },
  { cmd: '/help', desc: 'show voice + slash commands', run: () => showHelp() },
];
function renderPalette() {
  const q = $('query').value;
  if (!q.startsWith('/')) { if (!$('palette').innerHTML.includes('VOICE COMMANDS')) $('palette').hidden = true; return; }
  const word = q.split(' ')[0].toLowerCase();
  const hits = SLASH.filter((s) => s.cmd.startsWith(word) || word === '/');
  $('palette').hidden = !hits.length;
  $('palette').innerHTML = hits.map((s, i) => `<div class="pal-item ${i === 0 ? 'sel' : ''}" data-cmd="${esc(s.cmd.split(' ')[0])}"><code>${esc(s.cmd)}</code><small>${esc(s.desc)}</small></div>`).join('');
}
function runSlash(text) {
  const [word, ...rest] = text.trim().split(/\s+/);
  const cmd = SLASH.find((s) => s.cmd.split(' ')[0] === word.toLowerCase()) || SLASH.find((s) => s.cmd.startsWith(word.toLowerCase()));
  if (!cmd) return say(`Unknown command ${word}. Type /help.`, true);
  const arg = rest.join(' ');
  if (cmd.cmd.includes('<') && !arg && !cmd.cmd.startsWith('/pivot')) { $('query').value = cmd.cmd.split(' ')[0] + ' '; $('query').focus(); return; }
  $('query').value = ''; $('palette').hidden = true; updateDetected();
  cmd.run(arg);
}

/* ───────────────────────── wiring ───────────────────────── */
$('scan-form').addEventListener('submit', (e) => { e.preventDefault(); const q = $('query').value.trim(); if (!q) return; q.startsWith('/') ? runSlash(q) : investigate(q); });
$('query').addEventListener('input', () => { renderPalette(); updateDetected(); });
$('query').addEventListener('keydown', (e) => {
  if (e.key === 'Escape') { $('palette').hidden = true; }
  if (e.key === 'Tab' && $('query').value.startsWith('/') && !$('palette').hidden) { e.preventDefault(); const first = $('palette').querySelector('.pal-item[data-cmd]'); if (first) { $('query').value = first.dataset.cmd + ' '; renderPalette(); } }
});
$('palette').addEventListener('mousedown', (e) => { const it = e.target.closest('[data-cmd]'); if (it) { e.preventDefault(); $('query').value = it.dataset.cmd + ' '; $('query').focus(); renderPalette(); } });
document.addEventListener('click', (e) => { if (!e.target.closest('.command')) $('palette').hidden = true; });
$('types').addEventListener('click', (e) => { if (e.target.dataset.type) setType(e.target.dataset.type); });
$('tabs').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) setTab(b.dataset.tab); });
$('filters').addEventListener('click', (e) => { if (e.target.dataset.filter) setFilter(e.target.dataset.filter); });
$('cat-chips').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) { S.cat = S.cat === b.dataset.cat ? null : b.dataset.cat; renderAccounts(S.data); } });
$('filter-search').addEventListener('input', () => S.data && renderAccounts(S.data));
$('tab-pivots').addEventListener('click', (e) => { if (e.target.dataset.pivot) followPivot(+e.target.dataset.pivot); });
$('history-list').addEventListener('click', async (e) => {
  if (e.target.dataset.open) { openCase(e.target.dataset.open); loadHistory(); }
  if (e.target.dataset.del) {
    await api(`/api/investigations/${e.target.dataset.del}`, { method: 'DELETE' }).catch(() => {});
    if (S.id === e.target.dataset.del) { S.id = null; S.data = null; $('workspace').hidden = true; }
    loadHistory();
  }
});
$('report-btn').addEventListener('click', () => exportAs('report'));
$('export-menu').addEventListener('click', (e) => { const k = e.target.dataset.export; if (k) { exportAs(k); $('export-menu').removeAttribute('open'); } });
document.addEventListener('click', (e) => { if (e.target.closest('[data-action="brief"]')) brief(); });
document.addEventListener('error', (e) => { const t = e.target; if (t?.tagName === 'IMG' && t.dataset.fallback !== undefined) { const s = document.createElement('span'); s.className = t.className + ' ph'; s.textContent = t.dataset.fallback; t.replaceWith(s); } }, true);
$('brief-btn').addEventListener('click', brief);
$('cancel-btn').addEventListener('click', () => S.id && api(`/api/investigations/${S.id}/cancel`, { method: 'POST' }));
$('voice-btn').addEventListener('click', () => Voice.toggle());
$('voice-close').addEventListener('click', () => { Voice.stop(); Voice.hush(); $('voice-hud').hidden = true; });
$('mic-inline').addEventListener('click', () => Voice.dictate((t, final) => {
  const parsed = Voice.parse(t);
  $('query').value = parsed?.action === 'investigate' ? parsed.target : Voice.normaliseTarget(t, S.type === 'name' || detectType(t) === 'name' ? 'name' : S.type);
  updateDetected();
  if (final && parsed?.action === 'investigate') { setType(parsed.type); investigate(parsed.target, parsed.type); }
}));
$('o-images').addEventListener('change', () => { S.graphKey = ''; renderTab(); });
document.addEventListener('keydown', (e) => {
  if (e.altKey && e.key.toLowerCase() === 'v') { e.preventDefault(); Voice.toggle(); }
  if (e.key === '/' && document.activeElement !== $('query') && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); $('query').focus(); $('query').value = '/'; renderPalette(); }
});

Object.assign(RENDERERS, { profile: renderProfile, accounts: renderAccounts, graph: renderGraph, timeline: renderTimeline, infra: renderInfra, web: renderWeb, pivots: renderPivots, log: renderLog });
// Bootstrap happens in console.js once the analyst is signed in.
