/* v4 console: authentication, cases & notes, analysis / history / evidence tabs, AI analyst, monitors, admin. */
const Console = (() => {
  let setupMode = false, alertTimer = null, notesCache = {}, auditCache = null;
  const sev = { high: 'bad', medium: 'amber', low: 'cyanish', info: 'muted' };
  const when = (iso) => (iso ? String(iso).slice(0, 16).replace('T', ' ') : '—');

  /* ───────────── auth ───────────── */
  async function init() {
    let st;
    try { st = await api('/api/auth/status'); } catch { $('auth-screen').hidden = false; $('auth-msg').textContent = 'Backend offline.'; return; }
    if (st.user) return signedIn(st.user);
    showAuth(st.setup_required);
  }

  function showAuth(setup = false) {
    setupMode = setup;
    $('shell').hidden = true; $('auth-screen').hidden = false;
    $('auth-title').textContent = setup ? 'Create the administrator account' : 'Sign in';
    $('auth-hint').textContent = setup ? 'First run: this account administers analysts, the audit log and retention. Use a strong password (10+ characters).'
      : 'Every action in this console is recorded in a tamper-evident audit log.';
    $('auth-pass2-wrap').hidden = !setup;
    $('auth-pass').autocomplete = setup ? 'new-password' : 'current-password';
    $('auth-go').textContent = setup ? 'CREATE ADMIN ↗' : 'SIGN IN ↗';
    if (S.timer) { clearInterval(S.timer); S.timer = null; }
    setTimeout(() => $('auth-user').focus(), 50);
  }

  $('auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = $('auth-user').value.trim(), password = $('auth-pass').value;
    if (setupMode && password !== $('auth-pass2').value) { $('auth-msg').textContent = 'Passwords do not match.'; return; }
    try {
      const r = await api(setupMode ? '/api/auth/setup' : '/api/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) });
      $('auth-pass').value = ''; $('auth-pass2').value = ''; $('auth-msg').textContent = '';
      signedIn(r.user);
    } catch (err) { $('auth-msg').textContent = err.message; }
  });

  function signedIn(user) {
    S.user = user;
    $('auth-screen').hidden = true; $('shell').hidden = false;
    $('user-badge').innerHTML = `<b>${esc(user.username)}</b><small>${esc(user.role.toUpperCase())}</small>`;
    $('admin-btn').hidden = user.role !== 'admin';
    const viewer = user.role === 'viewer';
    ['go', 'query', 'justification', 'case-select', 'case-name', 'engagement'].forEach((id) => { $(id).disabled = viewer; });
    if (viewer) { S.redact = true; say('Viewer role: read-only access with masked contact data.', false, false); }
    syncRedact();
    loadCaps(); loadCases().then(loadHistory); refreshAlerts();
    if (alertTimer) clearInterval(alertTimer);
    alertTimer = setInterval(refreshAlerts, 60000);
    const deep = new URLSearchParams(location.search).get('case');
    if (deep) openCase(deep);
  }

  $('logout-btn').addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST' }).catch(() => {});
    S.user = null; S.id = null; S.data = null; $('workspace').hidden = true;
    showAuth(false);
  });

  /* ───────────── redaction ───────────── */
  function syncRedact() {
    $('redact-btn').classList.toggle('on', S.redact); $('redact-btn').setAttribute('aria-pressed', String(S.redact));
    $('redact-btn').disabled = S.user?.role === 'viewer';
  }
  function toggleRedact() {
    if (S.user?.role === 'viewer') return;
    S.redact = !S.redact; syncRedact(); S.graphKey = '';
    say(S.redact ? 'Redaction on: emails and phone numbers are masked in the console, reports and exports.' : 'Redaction off.', false, false);
    if (S.id) poll();
  }
  $('redact-btn').addEventListener('click', toggleRedact);

  /* ───────────── cases ───────────── */
  async function loadCases() {
    try { S.cases = await api('/api/cases'); } catch { return; }
    const sel = $('case-select'), cur = sel.value, filt = $('case-filter'), fcur = filt.value;
    sel.innerHTML = '<option value="">＋ New case</option>' + S.cases.filter((c) => c.status === 'open').map((c) => `<option value="${esc(c.id)}">${esc(c.name)}${c.engagement_id ? ' · ' + esc(c.engagement_id) : ''} (${c.investigations})</option>`).join('');
    filt.innerHTML = '<option value="">All cases</option>' + S.cases.map((c) => `<option value="${esc(c.id)}">${esc(c.name)} · ${c.investigations} inv · ${c.status}</option>`).join('');
    sel.value = S.cases.some((c) => c.id === cur) ? cur : ''; filt.value = S.cases.some((c) => c.id === fcur) ? fcur : '';
    caseChanged();
  }
  function caseChanged() {
    const c = S.cases.find((x) => x.id === $('case-select').value);
    $('case-name').hidden = $('engagement').hidden = !!c;
    $('justification').placeholder = c ? `Optional — case purpose: ${c.justification}` : 'Purpose / authorisation — required, recorded in the audit log';
    const f = S.cases.find((x) => x.id === $('case-filter').value);
    $('case-close').hidden = !f || S.user?.role === 'viewer';
    if (f) $('case-close').textContent = f.status === 'open' ? 'CLOSE CASE' : 'REOPEN CASE';
  }
  $('case-select').addEventListener('change', caseChanged);
  $('case-filter').addEventListener('change', () => { caseChanged(); loadHistory(); });
  $('case-close').addEventListener('click', async () => {
    const f = S.cases.find((x) => x.id === $('case-filter').value); if (!f) return;
    await api(`/api/cases/${f.id}`, { method: 'PATCH', body: JSON.stringify({ status: f.status === 'open' ? 'closed' : 'open' }) }).catch((e) => say(e.message, true));
    loadCases();
  });

  /* ───────────── analysis tab ───────────── */
  function histogram(values, highlight = [], label = '') {
    const max = Math.max(1, ...values), w = 22, h = 110;
    const bars = values.map((v, i) => {
      const bh = Math.max(v ? 3 : 1, Math.round((v / max) * h));
      return `<g><rect x="${i * w + 2}" y="${h - bh + 4}" width="${w - 4}" height="${bh}" rx="2" class="${highlight.includes(i) ? 'quiet' : 'bar'}"><title>${String(i).padStart(2, '0')}:00 — ${v} events</title></rect>`
        + (i % 3 === 0 ? `<text x="${i * w + w / 2}" y="${h + 20}" text-anchor="middle">${String(i).padStart(2, '0')}</text>` : '') + '</g>';
    }).join('');
    return `<svg class="hist" viewBox="0 0 ${values.length * w} ${h + 26}" role="img" aria-label="${esc(label)}">${bars}</svg>`;
  }

  function renderAI(d) {
    const caps = S.caps || {}, a = d.ai;
    if (a?.result) {
      const r = a.result, ent = r.entities || {};
      const entities = Object.entries(ent).filter(([, v]) => v?.length).map(([k, v]) => `<div><b>${esc(k)}</b> ${v.map((x) => `<span class="tag">${esc(x)}</span>`).join('')}</div>`).join('');
      return `<div class="icard ai"><h3>✦ AI analyst <small class="muted">${esc(a.model)} · ${a.redacted_input ? 'redacted input' : 'full input'} · ${esc(a.generated_by || '')} · ${when(a.generated_at)}</small>
        ${S.user?.role !== 'viewer' ? '<button class="ghost small-btn" data-ai="rerun">↻ RE-RUN</button>' : ''}</h3>
        ${String(r.narrative || '').split('\n').filter((p) => p.trim()).map((p) => `<p>${esc(p)}</p>`).join('')}
        ${r.key_findings?.length ? `<table class="dorks"><tr><th>Finding</th><th>Evidence</th><th>Conf.</th></tr>${r.key_findings.map((k) => `<tr><td>${esc(k.finding)}</td><td class="muted">${esc(k.evidence)}</td><td class="c-${esc(k.confidence)}">${esc(k.confidence)}</td></tr>`).join('')}</table>` : ''}
        <div class="icols"><div>${entities ? `<h4 class="sub">Entities</h4><div class="ents">${entities}</div>` : ''}${r.inconsistencies?.length ? `<h4 class="sub">Inconsistencies</h4><ul>${r.inconsistencies.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}</div>
        <div>${r.gaps?.length ? `<h4 class="sub">Intelligence gaps</h4><ul>${r.gaps.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}${r.next_steps?.length ? `<h4 class="sub">Next passive steps</h4><ul>${r.next_steps.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}</div></div>
        <p class="muted small">AI-generated. Verify each claim against the evidence tabs.</p></div>`;
    }
    if (d.status === 'running') return '';
    const note = !caps.ai ? 'Install the Anthropic SDK (<code>pip install anthropic</code>) to enable.' : !caps.ai_configured ? 'Run <code>ant auth login</code> (or set <code>ANTHROPIC_API_KEY</code>) and restart the server.' : `Model ${esc(caps.ai_model)}.`;
    return `<div class="icard ai"><h3>✦ AI analyst</h3><p class="muted">Writes an intelligence narrative, extracts entities, flags inconsistencies and gaps. The case summary is sent to the Claude API, so this only runs when you click. ${note}</p>
      ${S.user?.role !== 'viewer' ? `<label class="small"><input type="checkbox" id="ai-redact" checked /> mask emails &amp; phone numbers before sending</label> <button class="ghost" data-ai="run" ${caps.ai ? '' : 'disabled'}>✦ RUN AI ANALYST</button>` : ''}</div>`;
  }

  async function runAI(redact) {
    if (!S.id || S.data?.status === 'running') return say('Open a finished investigation first.', true);
    redact = redact ?? ($('ai-redact') ? $('ai-redact').checked : true);
    say('AI analyst working… this can take a minute.', false, Voice.active);
    $('ai-btn').disabled = true;
    try { await api(`/api/investigations/${S.id}/ai`, { method: 'POST', body: JSON.stringify({ redact }) }); setTab('analysis'); await poll(); say('AI assessment ready.', false, Voice.active); }
    catch (e) { say(e.message, true); }
    finally { $('ai-btn').disabled = false; }
  }

  function renderAnalysis(d) {
    const an = d.analysis;
    let html = renderAI(d);
    if (!an) {
      $('tab-analysis').innerHTML = html + `<div class="empty"><span>∿</span><p>${d.status === 'running' ? 'Behavioural analysis runs after correlation.' : 'No analysis for this investigation (older case file).'}</p></div>`;
      return;
    }
    const pol = an.pattern_of_life;
    if (pol) {
      const local = pol.hours_local, values = local || pol.hours_utc;
      const quiet = [];
      if (pol.quiet_window_utc && local) for (let i = 0; i < 6; i++) quiet.push(((pol.quiet_window_utc[0] + i + pol.inferred_offset) % 24 + 24) % 24);
      const tone = { consistent: 'ok', inconsistent: 'bad', inconclusive: 'amber' }[pol.consistency] || 'muted';
      html += `<div class="icard"><h3>∿ Pattern of life <small class="muted">${pol.events} timestamped events · scope: ${esc(an.scope_note)}</small></h3>
        <p class="verdict ${tone}">${esc(pol.verdict)}</p>
        ${values?.some((v) => v) ? `${histogram(values, quiet, 'activity by hour')}<p class="muted small">${local ? `Local hour of day (${esc(pol.inferred_label)})` : 'UTC hour of day'} · highlighted = inferred sleep window</p>` : ''}
        ${pol.enough ? `<div class="icols"><div>${kv([['Inferred offset', `<b>${esc(pol.inferred_label)}</b> · ${esc(pol.confidence)} confidence (contrast ${pol.contrast})`], ['Claimed', pol.claimed ? `${esc(pol.claimed.zone)} (${esc(pol.claimed.label)}) — ${esc(pol.claimed.source)}` : 'no stated location'],
          ['Peak local activity', esc(pol.peak_local)], ['Habits', esc((pol.habits || []).join('; '))]])}</div>
          <div>${kv([['Weekday share', `${Math.round(pol.weekday_share * 100)}%`], ['Working-hours share', `${Math.round(pol.work_hours_share * 100)}%`], ['Active span', `${fmtDate(pol.first)} → ${fmtDate(pol.last)}`],
          ['Sources', esc(Object.entries(pol.sources || {}).map(([k, v]) => `${k} ${v}`).join(' · '))]])}</div></div>` : ''}</div>`;
    }
    const sty = an.stylometry;
    if (sty) {
      html += `<div class="icard"><h3>✎ Stylometry <small class="muted">${Object.keys(sty.accounts || {}).length} accounts with ≥ ${sty.min_chars} characters of authored text</small></h3>
        ${sty.pairs?.length ? `<table class="dorks"><tr><th>Account A</th><th>Account B</th><th>Score</th><th>Char n-gram</th><th>Function words</th><th>Level</th></tr>${sty.pairs.slice(0, 12).map((p) => `<tr><td>${esc(p.a)}</td><td>${esc(p.b)}</td><td><b>${p.score}</b></td><td>${p.char_ngram}</td><td>${p.function_words}</td><td class="lv-${p.level}">${esc(p.level)}</td></tr>`).join('')}</table>` : '<p class="muted">Not enough authored text on two or more accounts to compare.</p>'}
        ${Object.keys(sty.accounts || {}).length ? `<details class="subs"><summary>Style profiles</summary><table class="dorks"><tr><th>Account</th><th>Words</th><th>Avg word</th><th>Avg sentence</th><th>lowercase starts</th><th>! per sentence</th><th>emoji %</th></tr>${Object.entries(sty.accounts).map(([a, p]) => `<tr><td>${esc(a)}</td><td>${p.words}</td><td>${p.avg_word}</td><td>${p.avg_sentence}</td><td>${p.lowercase_starts}</td><td>${p.exclaim_rate}</td><td>${p.emoji_rate}</td></tr>`).join('')}</table></details>` : ''}
        <p class="muted small">${esc(sty.note)}</p></div>`;
    }
    const tp = an.topics;
    if (tp && (tp.interests?.length || tp.keywords?.length)) {
      const top = Math.max(1, ...(tp.interests || []).map((i) => i.score));
      html += `<div class="icard"><h3>◈ Interests &amp; topics <small class="muted">${tp.documents} texts · ${tp.words} words</small></h3><div class="icols"><div>
        ${(tp.interests || []).map((i) => `<div class="meter"><span>${esc(i.interest)}</span><i style="width:${Math.round((i.score / top) * 100)}%"></i><small>${esc(i.evidence.join(', '))}</small></div>`).join('') || '<p class="muted">No clear interests.</p>'}</div>
        <div><div class="tags">${(tp.keywords || []).map((k) => `<span class="tag" title="${k.count}×">${esc(k.term)}</span>`).join('')}</div>
        ${an.subreddits?.length ? `<h4 class="sub">Subreddits</h4><div class="tags">${an.subreddits.map((s) => `<span class="tag">r/${esc(s.name)} · ${s.count}</span>`).join('')}</div>` : ''}</div></div></div>`;
    }
    const au = an.self_audit;
    if (au) {
      html += `<div class="icard"><h3>⛨ Exposure self-audit <small class="muted">${Object.entries(au.counts || {}).map(([k, v]) => `${v} ${k}`).join(' · ') || 'no findings'}</small></h3>
        <div class="audit-items">${au.items.map((i) => `<div class="ai-item"><span class="sev ${sev[i.severity]}">${esc(i.severity.toUpperCase())}</span><div><b>${esc(i.title)}</b><small>${esc(i.detail)}</small><p>→ ${esc(i.fix)}</p></div></div>`).join('') || '<p class="muted">Nothing notable is exposed.</p>'}</div></div>`;
    }
    $('tab-analysis').innerHTML = html;
  }
  $('tab-analysis').addEventListener('click', (e) => { const b = e.target.closest('[data-ai]'); if (b) runAI(b.dataset.ai === 'rerun' ? true : undefined); });
  $('ai-btn').addEventListener('click', () => { setTab('analysis'); if (S.data?.ai) return; runAI(); });

  /* ───────────── history tab ───────────── */
  function renderHistory(d) {
    const hist = d.history || [];
    if (!hist.length) {
      $('tab-history').innerHTML = `<div class="empty"><span>⟲</span><p>${d.status === 'running' ? 'Wayback Machine history is collected after the web phase.' : 'No archived profile history (disabled, or no captures).'}</p></div>`;
      return;
    }
    $('tab-history').innerHTML = `<p class="muted">Archived versions of discovered profiles from the Internet Archive. Changes are what an old snapshot showed that the live profile no longer does.</p>` + hist.map((h) => `
      <div class="icard"><h3>⟲ ${esc(h.platform)} · ${link(h.url, '@' + h.username)} <small class="muted">${h.captures} distinct captures${h.first ? ` · ${esc(h.first)} → ${esc(h.last)}` : ''}</small></h3>
      ${h.changes?.length ? `<div class="changes">${h.changes.map((c) => `<div class="chg"><span class="kind">${esc(c.field)}</span><time>${esc(c.date)}</time><span>${esc(c.old)}</span>${link(c.archive_url, '↗')}</div>`).join('')}</div>` : '<p class="muted small">No differences from the current profile in the sampled snapshots.</p>'}
      ${h.snapshots?.length ? `<details class="subs"><summary>${h.snapshots.length} sampled snapshots</summary>${h.snapshots.map((s) => `<div class="snap"><time>${esc(s.date)}</time>${link(s.archive_url, s.title || '(no title)')}<small>${esc(s.description || '')}</small></div>`).join('')}</details>` : ''}</div>`).join('');
  }

  /* ───────────── evidence tab (+ image intelligence) ───────────── */
  function renderEvidence(d) {
    const ev = d.evidence, imgs = d.images || [], rev = d.profile?.reverse_image || [];
    let html = '';
    if (ev?.items?.length) {
      html += `<div class="icard"><h3>⚖ Evidence manifest <small class="muted">${ev.items.length} URLs · collected ${when(ev.created_at)} UTC by ${esc(ev.analyst)}${ev.browser ? ' · screenshots via ' + esc(ev.browser) : ' · no browser (HTTP bodies only)'}</small></h3>
        <p class="mono small">manifest SHA-256 ${esc(ev.manifest_sha256)}</p><p><button class="ghost" data-ev="verify">✓ VERIFY INTEGRITY</button> <span id="ev-verify"></span></p>
        <div class="evgrid">${ev.items.map((e) => {
          const shot = e.artefacts.find((a) => a.type === 'screenshot'), body = e.artefacts.find((a) => a.type === 'http-body');
          return `<div class="evitem">${shot ? `<a href="/api/investigations/${esc(d.id)}/evidence/${esc(shot.file)}" target="_blank" rel="noopener"><img src="/api/investigations/${esc(d.id)}/evidence/${esc(shot.file)}" alt="screenshot ${e.n}" loading="lazy"></a>` : '<div class="noshot">no screenshot</div>'}
            <div><b>#${e.n}</b> ${link(e.url, e.url.replace(/^https?:\/\//, '').slice(0, 60))}<small>${esc(e.label || '')} · HTTP ${esc(e.http_status ?? e.error ?? '?')} · ${when(e.captured_at)}</small>
            ${e.artefacts.map((a) => `<code class="hash" title="${esc(a.type)}">${esc(a.type)} ${esc(a.sha256.slice(0, 24))}…</code>`).join('')}
            ${body && S.user?.role !== 'viewer' ? `<a class="small" href="/api/investigations/${esc(d.id)}/evidence/${esc(body.file)}">↓ raw response</a>` : ''}</div></div>`;
        }).join('')}</div></div>`;
    } else if (d.status !== 'running') {
      html += `<div class="icard"><h3>⚖ Evidence capture</h3><p class="muted">Saves the raw HTTP response of the strongest profiles and pages${S.caps?.browser ? ' plus a full-page headless screenshot' : ' (install Chrome/Edge/Chromium for screenshots)'}, hashes every file with SHA-256 and records the manifest digest in the audit log (chain of custody).</p>
        ${S.user?.role !== 'viewer' ? '<button class="ghost" data-ev="capture">⚖ CAPTURE EVIDENCE NOW</button>' : ''}</div>`;
    }
    if (imgs.length || rev.length) {
      html += `<div class="icard"><h3>🖼 Image intelligence</h3>
        ${imgs.length ? `<table class="dorks"><tr><th>Photo</th><th>Camera / software</th><th>Taken</th><th>GPS</th></tr>${imgs.map((i) => `<tr><td>${link(i.url, i.url.split('/').pop().slice(0, 40))}<small class="muted"> on ${esc(i.page)}</small></td><td>${esc([i.make, i.model, i.software].filter(Boolean).join(' · ') || '—')}</td><td>${esc(i.taken || '—')}</td><td>${i.gps ? `<span class="bad">${link(i.gps.map, `${i.gps.lat}, ${i.gps.lon}`)}</span>` : '—'}</td></tr>`).join('')}</table>` : '<p class="muted">No published photos carried EXIF metadata.</p>'}
        ${rev.length ? `<h4 class="sub">Reverse image search</h4>${rev.map((r) => `<div class="rev">${avatar(r.url, r.source, 'sm')}<span>${esc(r.source)}</span>${r.links.map((l) => link(l.url, l.name)).join(' · ')}</div>`).join('')}` : ''}</div>`;
    }
    $('tab-evidence').innerHTML = html || `<div class="empty"><span>⚖</span><p>Evidence and image intelligence appear after the investigation.</p></div>`;
  }
  $('tab-evidence').addEventListener('click', async (e) => {
    const b = e.target.closest('[data-ev]'); if (!b || !S.id) return;
    if (b.dataset.ev === 'capture') {
      b.disabled = true; b.textContent = 'CAPTURING…';
      try { await api(`/api/investigations/${S.id}/evidence`, { method: 'POST' }); await poll(); say('Evidence captured and hashed.'); } catch (err) { say(err.message, true); b.disabled = false; b.textContent = '⚖ CAPTURE EVIDENCE NOW'; }
    } else {
      const v = await api(`/api/investigations/${S.id}/evidence/verify`).catch((err) => ({ valid: false, problems: [err.message] }));
      $('ev-verify').innerHTML = v.valid ? `<span class="ok">✔ intact — every file matches its hash${v.audit_logged_sha256 ? ' and the manifest matches the audit log' : ''}</span>` : `<span class="bad">✗ ${esc((v.problems || [v.reason]).join('; '))}</span>`;
    }
  });

  /* ───────────── notes tab ───────────── */
  async function fetchNotes(caseId, force = false) {
    const c = notesCache[caseId];
    if (!force && c && Date.now() - c.at < 15000) return c.notes;
    const notes = await api(`/api/cases/${caseId}/notes`).catch(() => []);
    notesCache[caseId] = { at: Date.now(), notes };
    return notes;
  }
  async function renderNotes(d) {
    if (!d.case_id) { $('tab-notes').innerHTML = '<div class="empty"><span>✎</span><p>This case file predates case management.</p></div>'; return; }
    const notes = await fetchNotes(d.case_id);
    $('t-notes').textContent = notes.length || '';
    if (S.tab !== 'notes') return;
    const c = S.cases.find((x) => x.id === d.case_id);
    const typing = document.activeElement?.id === 'note-text' ? $('note-text').value : null;
    $('tab-notes').innerHTML = `<p class="muted">Case <b>${esc(c?.name || d.case_id)}</b>${c?.engagement_id ? ' · ' + esc(c.engagement_id) : ''} — purpose: ${esc(c?.justification || d.justification || '—')}</p>
      <div class="notes">${notes.map((n) => `<div class="note"><header><b>${esc(n.author)}</b><time>${when(n.created_at)}</time>${n.inv_id ? `<span class="tag">${esc(n.inv_id === d.id ? 'this investigation' : n.inv_id)}</span>` : ''}
        ${n.author === S.user?.username || S.user?.role === 'admin' ? `<button class="ghost small-btn danger" data-note-del="${n.id}">✕</button>` : ''}</header><p>${esc(n.text)}</p></div>`).join('') || '<p class="muted">No analyst notes yet.</p>'}</div>
      ${S.user?.role !== 'viewer' ? `<form id="note-form" class="note-form"><textarea id="note-text" rows="3" maxlength="5000" placeholder="Analyst note — hypotheses, verification steps, decisions…"></textarea><button>ADD NOTE</button></form>` : ''}`;
    if (typing !== null) { $('note-text').value = typing; $('note-text').focus(); }
  }
  $('tab-notes').addEventListener('submit', async (e) => {
    e.preventDefault();
    const text = $('note-text').value.trim(); if (!text || !S.data?.case_id) return;
    await api(`/api/cases/${S.data.case_id}/notes`, { method: 'POST', body: JSON.stringify({ text, inv_id: S.id }) }).catch((err) => say(err.message, true));
    await fetchNotes(S.data.case_id, true); $('note-text').value = ''; renderNotes(S.data);
  });
  $('tab-notes').addEventListener('click', async (e) => {
    const id = e.target.dataset.noteDel; if (!id) return;
    await api(`/api/notes/${id}`, { method: 'DELETE' }).catch((err) => say(err.message, true));
    await fetchNotes(S.data.case_id, true); renderNotes(S.data);
  });

  /* ───────────── web tab: tracking IDs ───────────── */
  function renderWebPlus(d) {
    renderWeb(d);
    const tr = d.web?.tracking;
    if (tr?.ids?.length) {
      $('tab-web').insertAdjacentHTML('afterbegin', `<div class="icard"><h3>⌗ Tracking-ID correlation <small class="muted">${tr.hosts_scanned.length} hosts scanned</small></h3>
        ${tr.shared.length ? `<p class="findings">⚠ ${tr.shared.length} ID(s) appear on more than one site — a classic common-ownership indicator.</p>` : ''}
        <table class="dorks"><tr><th>ID</th><th>Type</th><th>Seen on</th></tr>${tr.ids.map((t) => `<tr><td>${link(t.search, t.id)}</td><td>${esc(t.kind)}</td><td>${t.hosts.map(esc).join(', ')}</td></tr>`).join('')}</table></div>`);
    }
  }

  /* ───────────── monitors & alerts ───────────── */
  async function refreshAlerts() {
    if (!S.user) return;
    const mons = await api('/api/monitors').catch(() => null);
    if (!mons) return;
    const unseen = mons.reduce((n, m) => n + (m.unseen || 0), 0);
    $('alert-count').textContent = unseen || '';
    if (!$('monitors-panel').hidden) renderMonitors(mons);
  }
  async function renderMonitors(mons) {
    mons = mons || await api('/api/monitors').catch(() => []);
    const alerts = await api('/api/alerts').catch(() => []);
    const ro = S.user?.role === 'viewer';
    const q = S.data?.query || '';
    $('monitors-list').innerHTML = (ro ? '' : `<form id="monitor-form" class="inline-form"><input id="mon-query" placeholder="target to monitor" value="${esc(q)}" required />
        <select id="mon-interval"><option value="6">every 6 h</option><option value="24" selected>daily</option><option value="168">weekly</option></select>
        <label class="small"><input type="checkbox" id="mon-sweep" /> include 700-site sweep</label><button>＋ ADD MONITOR</button></form>`)
      + (mons.length ? `<table class="dorks"><tr><th>Target</th><th>Every</th><th>Last run</th><th>Next run</th><th>By</th><th>Alerts</th><th></th></tr>${mons.map((m) => `<tr class="${m.enabled ? '' : 'off'}">
        <td><b>${esc(m.query)}</b></td><td>${m.interval_hours} h</td><td>${when(m.last_run)}${m.last_inv_id ? ` <a href="#" data-open-inv="${esc(m.last_inv_id)}">open</a>` : ''}</td><td>${m.enabled ? when(m.next_run) : 'paused'}</td><td>${esc(m.created_by)}</td><td>${m.unseen ? `<b class="bad">${m.unseen} new</b>` : '—'}</td>
        <td>${ro ? '' : `<button class="ghost small-btn" data-mon-run="${m.id}">▶ RUN</button><button class="ghost small-btn" data-mon-toggle="${m.id}" data-enabled="${m.enabled}">${m.enabled ? '⏸' : '▶'}</button><button class="ghost small-btn danger" data-mon-del="${m.id}">✕</button>`}</td></tr>`).join('')}</table>` : '<p class="muted">No monitors. A monitor re-runs an investigation on a schedule and alerts on new accounts, changed bios, new emails or phone numbers, new breaches and exposure changes.</p>');
    $('alerts-list').innerHTML = alerts.length ? alerts.slice(0, 60).map((a) => `<div class="alert ${a.seen ? '' : 'new'}"><time>${when(a.ts)}</time><span class="kind">${esc(a.kind)}</span><span>${esc(a.message)} <small class="muted">— ${esc(a.query)}</small></span>${a.inv_id ? `<a href="#" data-open-inv="${esc(a.inv_id)}">open</a>` : ''}</div>`).join('') : '<p class="muted">No alerts yet.</p>';
  }
  function openPanel(id) {
    ['monitors-panel', 'admin-panel'].forEach((p) => { $(p).hidden = p !== id ? true : !$(p).hidden; });
    if (!$(id).hidden) { (id === 'monitors-panel' ? renderMonitors() : renderAdmin()); $(id).scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  }
  function monitorCurrent() { openPanel('monitors-panel'); setTimeout(() => $('mon-query')?.focus(), 100); }
  $('monitors-btn').addEventListener('click', () => openPanel('monitors-panel'));
  $('monitor-btn').addEventListener('click', monitorCurrent);
  document.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', () => { $(b.dataset.close).hidden = true; }));
  $('alerts-seen').addEventListener('click', async () => { await api('/api/alerts/seen', { method: 'POST' }).catch(() => {}); refreshAlerts(); renderMonitors(); });
  $('monitors-panel').addEventListener('submit', async (e) => {
    e.preventDefault();
    const opts = { target_type: S.type, sweep: $('mon-sweep').checked, default_region: $('o-region').value, crawl_pages: 30, evidence: false };
    try {
      await api('/api/monitors', { method: 'POST', body: JSON.stringify({ query: $('mon-query').value.trim(), interval_hours: +$('mon-interval').value, options: opts,
        case_id: S.data?.case_id || $('case-select').value || null, run_now: true }) });
      say('Monitor created — the baseline run starts within a minute.'); renderMonitors(); setTimeout(loadHistory, 3000);
    } catch (err) { say(err.message, true); }
  });
  $('monitors-panel').addEventListener('click', async (e) => {
    const t = e.target;
    if (t.dataset.openInv) { e.preventDefault(); openCase(t.dataset.openInv); return; }
    try {
      if (t.dataset.monRun) { await api(`/api/monitors/${t.dataset.monRun}/run`, { method: 'POST' }); say('Monitor run started.'); setTimeout(loadHistory, 2000); }
      if (t.dataset.monToggle) await api(`/api/monitors/${t.dataset.monToggle}`, { method: 'PATCH', body: JSON.stringify({ enabled: t.dataset.enabled !== '1' }) });
      if (t.dataset.monDel) await api(`/api/monitors/${t.dataset.monDel}`, { method: 'DELETE' });
    } catch (err) { say(err.message, true); }
    if (t.dataset.monToggle || t.dataset.monDel || t.dataset.monRun) renderMonitors();
  });

  /* ───────────── admin ───────────── */
  async function renderAdmin() {
    const [users, audit, conf] = await Promise.all([api('/api/users'), api(`/api/audit?limit=400${$('audit-filter').value ? '&action=' + encodeURIComponent($('audit-filter').value.trim()) : ''}`), api('/api/admin/settings')]).catch((e) => { say(e.message, true); return [[], { entries: [], chain: {} }, {}]; });
    auditCache = audit;
    $('users-list').innerHTML = `<table class="dorks"><tr><th>User</th><th>Role</th><th>Last login</th><th></th></tr>${users.map((u) => `<tr class="${u.disabled ? 'off' : ''}"><td><b>${esc(u.username)}</b></td>
      <td><select data-role-for="${u.id}" ${u.id === S.user.id ? 'disabled' : ''}>${['admin', 'analyst', 'viewer'].map((r) => `<option ${r === u.role ? 'selected' : ''}>${r}</option>`).join('')}</select></td><td>${when(u.last_login)}</td>
      <td>${u.id === S.user.id ? '<span class="muted">you</span>' : `<button class="ghost small-btn" data-user-toggle="${u.id}" data-disabled="${u.disabled}">${u.disabled ? 'ENABLE' : 'DISABLE'}</button><button class="ghost small-btn danger" data-user-del="${u.id}">✕</button>`}</td></tr>`).join('')}</table>`;
    const ch = audit.chain || {};
    $('chain-status').innerHTML = ch.valid ? `<span class="ok">✔ hash chain intact · ${ch.entries} entries · head ${esc((ch.head || '').slice(0, 12))}…</span>` : `<span class="bad">✗ chain broken at entry ${esc(ch.broken_at)}</span>`;
    $('audit-list').innerHTML = audit.entries.map((a) => `<div class="arow"><time>${when(a.ts)}</time><b>${esc(a.actor)}</b><span class="kind">${esc(a.action)}</span><code>${esc(a.target || '')}</code>
      <small class="muted" title="${esc(JSON.stringify(a.detail))}">${esc(Object.entries(a.detail || {}).filter(([k]) => k !== 'options').map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' ').slice(0, 160))}</small></div>`).join('') || '<p class="muted">Empty.</p>';
    $('retention-info').textContent = conf.retention_days ? `Investigations, notes and evidence older than ${conf.retention_days} days are deleted automatically (hourly). Set OSINT_RETENTION_DAYS to change; 0 keeps everything.` : 'Retention disabled (OSINT_RETENTION_DAYS=0): case data is kept until deleted.';
  }
  $('admin-btn').addEventListener('click', () => openPanel('admin-panel'));
  let auditT;
  $('audit-filter').addEventListener('input', () => { clearTimeout(auditT); auditT = setTimeout(renderAdmin, 300); });
  $('admin-panel').addEventListener('change', async (e) => {
    const id = e.target.dataset.roleFor; if (!id) return;
    await api(`/api/users/${id}`, { method: 'PATCH', body: JSON.stringify({ role: e.target.value }) }).catch((err) => say(err.message, true));
    renderAdmin();
  });
  $('admin-panel').addEventListener('click', async (e) => {
    const t = e.target;
    try {
      if (t.dataset.userToggle) await api(`/api/users/${t.dataset.userToggle}`, { method: 'PATCH', body: JSON.stringify({ disabled: t.dataset.disabled !== '1' }) });
      else if (t.dataset.userDel) await api(`/api/users/${t.dataset.userDel}`, { method: 'DELETE' });
      else if (t.id === 'retention-run') { const r = await api('/api/admin/retention/run', { method: 'POST' }); say(`Retention purge removed ${r.purged} investigation(s).`); loadHistory(); }
      else return;
    } catch (err) { say(err.message, true); }
    renderAdmin();
  });
  $('user-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/users', { method: 'POST', body: JSON.stringify({ username: $('nu-name').value.trim(), password: $('nu-pass').value, role: $('nu-role').value }) });
      $('nu-name').value = ''; $('nu-pass').value = ''; say('Analyst account created.'); renderAdmin();
    } catch (err) { say(err.message, true); }
  });
  $('pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try { await api('/api/auth/password', { method: 'POST', body: JSON.stringify({ current: $('pw-cur').value, new: $('pw-new').value }) }); say('Password changed — please sign in again.'); showAuth(false); }
    catch (err) { say(err.message, true); }
    $('pw-cur').value = ''; $('pw-new').value = '';
  });

  Object.assign(RENDERERS, { analysis: renderAnalysis, history: renderHistory, evidence: renderEvidence, notes: renderNotes, web: renderWebPlus });
  init();
  return { showAuth, loadCases, caseChanged, runAI, monitorCurrent, toggleRedact, refreshAlerts };
})();
window.Console = Console;
