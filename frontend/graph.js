/* Dependency-free force-directed identity graph (SVG). */
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  const el = (tag, attrs = {}, parent) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); parent?.appendChild(n); return n; };

  function layout(nodes, links, w, h) {
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const ring = { target: 0, profile: 0.30, category: 0.22, site: 0.46, entity: 0.44, linked: 0.48 };
    nodes.forEach((n, i) => {
      const a = (i / nodes.length) * Math.PI * 2 + (n.kind === 'site' ? 0.3 : 0);
      const r = (ring[n.kind] ?? 0.4) * Math.min(w, h);
      n.x = n.fixed ? w / 2 : w / 2 + Math.cos(a) * r; n.y = n.fixed ? h / 2 : h / 2 + Math.sin(a) * r; n.vx = 0; n.vy = 0;
    });
    const L = links.map((l) => ({ ...l, s: byId.get(l.source), t: byId.get(l.target) })).filter((l) => l.s && l.t);
    for (let tick = 0; tick < 320; tick++) {
      const alpha = 1 - tick / 320;
      for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j]; let dx = b.x - a.x, dy = b.y - a.y; let d2 = dx * dx + dy * dy || 0.01;
        const minD = (a.r + b.r + 14); const f = (a.kind === 'site' && b.kind === 'site' ? 260 : 900) / d2 + (d2 < minD * minD ? 0.6 : 0);
        const d = Math.sqrt(d2); dx /= d; dy /= d; a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f;
      }
      for (const l of L) {
        const dx = l.t.x - l.s.x, dy = l.t.y - l.s.y, d = Math.hypot(dx, dy) || 1;
        const want = l.len || 90; const k = (d - want) * 0.02;
        l.s.vx += dx / d * k; l.s.vy += dy / d * k; l.t.vx -= dx / d * k; l.t.vy -= dy / d * k;
      }
      for (const n of nodes) {
        if (n.fixed) { n.x = w / 2; n.y = h / 2; continue; }
        n.vx += (w / 2 - n.x) * 0.0015; n.vy += (h / 2 - n.y) * 0.0015;
        n.x += Math.max(-12, Math.min(12, n.vx * alpha)); n.y += Math.max(-12, Math.min(12, n.vy * alpha));
        n.vx *= 0.6; n.vy *= 0.6;
      }
    }
    return L;
  }

  function render(svg, data, { onNodeClick, tip, loadImages = true } = {}) {
    svg.innerHTML = '';
    const w = svg.clientWidth || 1000, h = svg.clientHeight || 620;
    let view = { x: 0, y: 0, w, h };
    const setView = () => svg.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
    setView();
    if (!data.nodes.length) { el('text', { x: w / 2, y: h / 2, 'text-anchor': 'middle', class: 'g-empty' }, svg).textContent = 'No graph data yet.'; return; }

    const links = layout(data.nodes, data.links, w, h);
    const defs = el('defs', {}, svg);
    const gLinks = el('g', { class: 'g-links' }, svg), gNodes = el('g', { class: 'g-nodes' }, svg);
    const lineOf = new Map();
    for (const l of links) {
      const line = el('line', { x1: l.s.x, y1: l.s.y, x2: l.t.x, y2: l.t.y, class: `g-link ${l.kind || ''}` }, gLinks);
      (lineOf.get(l.s.id) || lineOf.set(l.s.id, []).get(l.s.id)).push([line, 1]);
      (lineOf.get(l.t.id) || lineOf.set(l.t.id, []).get(l.t.id)).push([line, 2]);
    }
    data.nodes.forEach((n, i) => {
      const g = el('g', { class: `g-node ${n.kind}`, transform: `translate(${n.x},${n.y})`, tabindex: 0 }, gNodes);
      el('circle', { r: n.r, fill: n.color, class: 'g-dot' }, g);
      if (n.image && loadImages) {
        const id = `clip${i}`; const cp = el('clipPath', { id }, defs); el('circle', { r: n.r - 2 }, cp);
        el('image', { href: n.image, x: -(n.r - 2), y: -(n.r - 2), width: (n.r - 2) * 2, height: (n.r - 2) * 2, 'clip-path': `url(#${id})`, preserveAspectRatio: 'xMidYMid slice', referrerpolicy: 'no-referrer' }, g);
      }
      if (n.kind !== 'site') { const t = el('text', { y: n.r + 13, 'text-anchor': 'middle', class: 'g-label' }, g); t.textContent = n.label.length > 26 ? n.label.slice(0, 24) + '…' : n.label; }
      n._g = g;
      g.addEventListener('mouseenter', (e) => { if (!tip) return; tip.hidden = false; tip.innerHTML = `<b>${esc(n.label)}</b>${n.detail ? `<small>${esc(n.detail)}</small>` : ''}`; move(e); highlight(n.id, true); });
      g.addEventListener('mousemove', (e) => move(e));
      g.addEventListener('mouseleave', () => { if (tip) tip.hidden = true; highlight(n.id, false); });
      g.addEventListener('click', () => { if (!dragged) onNodeClick?.(n); });
      g.addEventListener('pointerdown', (e) => startDrag(e, n));
    });

    function highlight(id, on) { svg.classList.toggle('focus', on); for (const [line] of lineOf.get(id) || []) line.classList.toggle('hot', on); }
    function move(e) { if (!tip) return; const r = svg.parentElement.getBoundingClientRect(); tip.style.left = `${e.clientX - r.left + 14}px`; tip.style.top = `${e.clientY - r.top + 10}px`; }
    function toSvg(e) { const r = svg.getBoundingClientRect(); return { x: view.x + (e.clientX - r.left) / r.width * view.w, y: view.y + (e.clientY - r.top) / r.height * view.h }; }

    let dragging = null, dragged = false, panning = null;
    function startDrag(e, n) { e.stopPropagation(); dragging = n; dragged = false; svg.setPointerCapture(e.pointerId); }
    svg.onpointerdown = (e) => { panning = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y }; svg.setPointerCapture(e.pointerId); };
    svg.onpointermove = (e) => {
      if (dragging) {
        dragged = true; const p = toSvg(e); dragging.x = p.x; dragging.y = p.y;
        dragging._g.setAttribute('transform', `translate(${p.x},${p.y})`);
        for (const [line, end] of lineOf.get(dragging.id) || []) { line.setAttribute(`x${end}`, p.x); line.setAttribute(`y${end}`, p.y); }
      } else if (panning) {
        const r = svg.getBoundingClientRect();
        view.x = panning.vx - (e.clientX - panning.x) / r.width * view.w; view.y = panning.vy - (e.clientY - panning.y) / r.height * view.h; setView();
      }
    };
    svg.onpointerup = () => { dragging = null; panning = null; setTimeout(() => { dragged = false; }, 0); };
    svg.onwheel = (e) => {
      e.preventDefault(); const p = toSvg(e); const k = e.deltaY > 0 ? 1.12 : 1 / 1.12;
      const nw = Math.min(w * 4, Math.max(w / 5, view.w * k)), nh = nw * h / w;
      view = { x: p.x - (p.x - view.x) * nw / view.w, y: p.y - (p.y - view.y) * nh / view.h, w: nw, h: nh }; setView();
    };
  }

  const esc = (s = '') => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[c]));
  window.Graph = { render };
})();
