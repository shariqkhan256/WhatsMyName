const $ = (id) => document.getElementById(id);
let current = null, filter = 'FOUND', timer = null;
const esc = (s='') => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#039;'}[c]));

async function scan(username) {
  const response = await fetch('/api/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({username})});
  if (!response.ok) throw new Error((await response.json()).detail || 'Could not start scan');
  current = await response.json();
  $('scan-title').textContent = `Scanning “${username}”`;
  $('message').textContent = '';
  $('json-btn').disabled = $('csv-btn').disabled = false;
  if (timer) clearInterval(timer); poll(); timer = setInterval(poll, 700);
}
async function poll() {
  if (!current) return;
  const state = await (await fetch(`/api/scan/${current.scan_id}`)).json(); render(state);
  if (state.status !== 'running') { clearInterval(timer); timer = null; $('scan-title').textContent = `${state.status === 'completed' ? 'Scan complete' : 'Scan '+state.status} · ${state.username}`; loadHistory(); }
}
function render(s) {
  $('progress-fill').style.width = `${s.progress}%`; $('progress-label').textContent = `${s.progress}% · ${s.completed} / ${s.total} sites checked`;
  $('total').textContent=s.total; $('found').textContent=s.found; $('not-found').textContent=s.not_found; $('errors').textContent=s.errors; $('limited').textContent=s.rate_limited;
  $('duration').textContent=s.duration_ms ? `${(s.duration_ms/1000).toFixed(1)}s` : 'LIVE';
  const term = $('filter-search').value.toLowerCase(); const rows = s.results.filter(r => (filter==='ALL'||r.status===filter) && (!term || `${r.site} ${r.profile_url||''}`.toLowerCase().includes(term)));
  $('results').innerHTML = rows.length ? rows.map(r => `<div class="result"><div class="result-main"><strong>${esc(r.site)}</strong><small>${esc(r.profile_url || r.error || 'No profile URL')}</small></div><span class="status status-${r.status.replace(/[^A-Z]+/g,'-')}">${esc(r.status)}</span>${r.profile_url ? `<a href="${esc(r.profile_url)}" target="_blank" rel="noopener" title="Open profile">↗</a>` : '<span></span>'}</div>`).join('') : '<div class="empty"><span>⌁</span><p>No results match this view.</p></div>';
}
async function loadHistory() { const data=await (await fetch('/api/history')).json(); $('history-list').innerHTML=data.length ? data.slice(0,8).map(s=>`<div class="history-row"><span><strong>${esc(s.username)}</strong><small class="muted"> · ${s.found} found · ${s.status}</small></span><button data-id="${s.scan_id}">VIEW</button></div>`).join('') : '<p class="muted">No scans in this browser session.</p>'; }
$('scan-form').addEventListener('submit', e => { e.preventDefault(); const u=$('username').value.trim(); if(u) scan(u).catch(err => $('message').textContent=err.message); });
$('filters').addEventListener('click', e => { if(e.target.dataset.filter){filter=e.target.dataset.filter; document.querySelectorAll('.filters button').forEach(b=>b.classList.toggle('active',b===e.target)); if(current) poll();} });
$('filter-search').addEventListener('input', () => current && poll());
['json','csv'].forEach(kind => $(`${kind}-btn`).addEventListener('click', async () => { if(!current)return; if(kind==='csv'){location.href=`/api/scan/${current.scan_id}/export.csv`;return;} const s=await (await fetch(`/api/scan/${current.scan_id}`)).json(); const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([JSON.stringify(s,null,2)],{type:'application/json'})); a.download=`whatsmyname-${s.username}.json`; a.click(); }));
$('history-list').addEventListener('click', async e => { if(e.target.dataset.id){ current={scan_id:e.target.dataset.id}; render(await (await fetch(`/api/scan/${current.scan_id}`)).json()); } }); loadHistory();
