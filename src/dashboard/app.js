'use strict';
const POLL = 5000;
const history = [];
let prev = null;

const $ = (id) => document.getElementById(id);
const fmt = (n, d = 0) => Number(n).toLocaleString('vi-VN', { maximumFractionDigits: d, minimumFractionDigits: d });
const bytes = (n) => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return fmt(n, i ? 1 : 0) + ' ' + u[i]; };
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };

function parseMetrics(text) {
  const m = new Map();
  for (const line of text.split('\n')) {
    if (!line || line[0] === '#') continue;
    const i = line.lastIndexOf(' ');
    m.set(line.slice(0, i), Number(line.slice(i + 1)));
  }
  return m;
}
const get = (m, k) => m.get(k) ?? 0;
const series = (m, prefix) => [...m].filter(([k]) => k.startsWith(prefix + '{')).map(([k, v]) => {
  const labels = {}; for (const [, a, b] of k.matchAll(/(\w+)="([^"]*)"/g)) labels[a] = b; return { labels, v };
});

function table(id, head, rows) {
  const t = $(id); t.replaceChildren();
  const tr = el('tr'); head.forEach(([h, num]) => tr.append(el('th', h, num ? 'num' : ''))); t.append(tr);
  if (!rows.length) { const r = el('tr'); const td = el('td', 'Không có dữ liệu', 'muted'); td.colSpan = head.length; r.append(td); t.append(r); return; }
  for (const row of rows) {
    const r = el('tr');
    row.forEach((c, i) => { const td = el('td', undefined, (head[i][1] ? 'num ' : '') + (c && c.cls ? c.cls : '')); if (c && c.code) td.append(el('code', c.text)); else td.textContent = c && typeof c === 'object' ? c.text : c; r.append(td); });
    t.append(r);
  }
}

function tiles(m, rate) {
  const pq = get(m, 'hitechcloud_edge_tls_requests_total{kx="post-quantum"}');
  const cl = get(m, 'hitechcloud_edge_tls_requests_total{kx="classical"}');
  const xdpAll = rate('hitechcloud_edge_xdp_packets_total{class="all"}');
  const items = [
    ['Request/giây', fmt(rate('hitechcloud_edge_requests_total'), 1)],
    ['P99', fmt(get(m, 'hitechcloud_edge_request_duration_p99_seconds') * 1000) + ' ms'],
    ['Đang xử lý', fmt(get(m, 'hitechcloud_edge_requests_in_flight'))],
    ['5xx/giây', fmt(rate('hitechcloud_edge_responses_total{class="5xx"}'), 2)],
    ['TLS hậu lượng tử', pq + cl ? fmt(100 * pq / (pq + cl), 1) + ' %' : '—'],
    ['WAF chặn (tổng)', fmt(get(m, 'hitechcloud_edge_waf_transactions_total{result="blocked"}'))],
    ['Firewall đã xét', fmt(get(m, 'hitechcloud_edge_firewall_evaluated_total'))],
    ['XDP gói/giây', m.has('hitechcloud_edge_xdp_packets_total{class="all"}') ? fmt(xdpAll) : 'tắt'],
    ['Băng thông ra', bytes(rate('hitechcloud_edge_bytes_sent_total')) + '/s'],
    ['RAM tiến trình', bytes(get(m, 'process_resident_memory_bytes'))],
  ];
  $('tiles').replaceChildren(...items.map(([k, v]) => { const d = el('div', undefined, 'tile'); d.append(el('div', k, 'k'), el('div', v, 'v')); return d; }));
}

function spark() {
  const svg = $('spark'); const n = history.length; svg.replaceChildren();
  if (n < 2) return;
  const max = Math.max(1, ...history); const W = 600, H = 120;
  const pts = history.map((v, i) => [i * W / (60 - 1), H - 4 - (v / max) * (H - 12)]);
  const d = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
  const ns = 'http://www.w3.org/2000/svg';
  const area = document.createElementNS(ns, 'path'); area.setAttribute('class', 'area'); area.setAttribute('d', d + ` L${pts[n - 1][0]} ${H} L0 ${H} Z`);
  const line = document.createElementNS(ns, 'path'); line.setAttribute('d', d);
  const label = document.createElementNS(ns, 'text'); label.setAttribute('x', '4'); label.setAttribute('y', '14'); label.setAttribute('font-size', '11'); label.setAttribute('fill', 'currentColor'); label.textContent = 'tối đa ' + fmt(max, 1) + ' req/s';
  svg.append(area, line, label);
}

async function tick() {
  try {
    const [mt, xdp, fw] = await Promise.all([
      fetch('/metrics').then((r) => r.text()),
      fetch('/xdp/top').then((r) => r.json()),
      fetch('/api/firewall').then((r) => r.json()),
    ]);
    const m = parseMetrics(mt); const now = Date.now();
    const rate = (k) => (prev ? Math.max(0, (get(m, k) - get(prev.m, k)) / ((now - prev.t) / 1000)) : 0);
    tiles(m, rate);
    if (prev) { history.push(rate('hitechcloud_edge_requests_total')); if (history.length > 60) history.shift(); spark(); }
    prev = { m, t: now };

    const peers = series(m, 'hitechcloud_edge_upstream_peer_healthy');
    table('upstreams', [['Upstream'], ['Peer'], ['Trạng thái'], ['Request', 1], ['Lỗi', 1]], peers.map(({ labels, v }) => [
      labels.upstream, { text: labels.peer, code: 1 }, v ? { text: 'khoẻ', cls: 'ok' } : { text: 'hỏng', cls: 'bad' },
      fmt(get(m, `hitechcloud_edge_upstream_peer_requests_total{upstream="${labels.upstream}",peer="${labels.peer}"}`)),
      fmt(get(m, `hitechcloud_edge_upstream_peer_errors_total{upstream="${labels.upstream}",peer="${labels.peer}"}`)),
    ]));
    const xt = [['all', 'Tổng gói/giây'], ['tcp_syn', 'SYN/giây'], ['udp', 'UDP/giây'], ['ipv6', 'IPv6/giây'], ['fragment', 'Phân mảnh/giây']];
    $('xdp-tiles').replaceChildren(...xt.map(([c, k]) => { const d = el('div', undefined, 'tile'); d.append(el('div', k, 'k'), el('div', m.has(`hitechcloud_edge_xdp_packets_total{class="${c}"}`) ? fmt(rate(`hitechcloud_edge_xdp_packets_total{class="${c}"}`), 1) : 'tắt', 'v')); return d; }));
    table('xdp', [['Nguồn'], ['Gói', 1], ['Byte', 1], ['SYN', 1]], (xdp.sources || []).slice(0, 15).map((s) => [{ text: s.source, code: 1 }, fmt(s.packets), bytes(s.bytes), fmt(s.syn)]));
    table('rules', [['Luật'], ['Hành động'], ['Biểu thức'], ['Khớp', 1]], fw.map((r) => [r.id, r.action, { text: r.expr, code: 1 }, fmt(r.hits)]));
    const ok = get(m, 'hitechcloud_edge_responses_total{class="5xx"}') >= 0;
    $('state').textContent = ok ? 'đang chạy' : 'lỗi'; $('state').className = 'pill ' + (ok ? 'ok' : 'bad');
    $('updated').textContent = 'cập nhật ' + new Date().toLocaleTimeString('vi-VN');
  } catch (e) {
    $('state').textContent = 'mất kết nối'; $('state').className = 'pill bad';
  }
}

async function certs() {
  const list = await fetch('/api/certs').then((r) => r.json()).catch(() => []);
  list.sort((a, b) => (a.days_left ?? -1e9) - (b.days_left ?? -1e9));
  table('certs', [['Chứng chỉ'], ['Tên miền (SAN)'], ['Hết hạn'], ['Còn', 1], ['Khoá'], ['Host dùng', 1]], list.map((c) => [
    { text: c.subject || c.path, code: 1 },
    (c.sans || []).slice(0, 4).join(', ') + ((c.sans || []).length > 4 ? ` +${c.sans.length - 4}` : ''),
    c.not_after ? new Date(c.not_after * 1000).toLocaleDateString('vi-VN') : 'không đọc được',
    c.days_left === undefined ? { text: '—', cls: 'bad' } : { text: c.days_left + ' ngày', cls: c.days_left < 14 ? 'bad' : c.days_left < 30 ? 'warn' : 'ok' },
    c.key || '', fmt((c.hosts || []).length),
  ]));
}

function route() {
  const v = (location.hash || '#overview').slice(1);
  document.querySelectorAll('.view').forEach((s) => { s.hidden = s.id !== 'view-' + v; });
  document.querySelectorAll('nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === v));
}
window.addEventListener('hashchange', route);
route();
tick(); certs();
setInterval(tick, POLL);
setInterval(certs, 600000);
