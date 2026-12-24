
const M = JSON.parse(document.getElementById('data').textContent);
const $ = id => document.getElementById(id);

// Country names come from the browser, so the page only stores codes.
const names = new Intl.DisplayNames('en', {type: 'region'});
const country = code => { try { return names.of(code) } catch { return code } };
for (const el of document.querySelectorAll('[data-cc]')) el.textContent = country(el.dataset.cc);

// Source table: filter, sort, download.
const table = $('ips'), body = table.tBodies[0];
$('q').addEventListener('input', e => {
  const q = e.target.value.toLowerCase();
  for (const row of body.rows) row.hidden = !row.textContent.toLowerCase().includes(q);
});
[...table.tHead.rows[0].cells].forEach((th, i) => {
  let dir = 1;
  const value = row => row.cells[i].textContent.replace(/(\d),(?=\d{3})/g, '$1');
  const sort = () => {
    dir = -dir;
    [...body.rows].sort((a, b) => dir * value(a).localeCompare(value(b), undefined, {numeric: true}))
      .forEach(row => body.appendChild(row));
  };
  th.tabIndex = 0;
  th.addEventListener('click', sort);
  th.addEventListener('keydown', e => { if (e.key === 'Enter') sort() });
});
$('csv').addEventListener('click', () => {
  const cell = c => '"' + c.textContent.trim().replace(/(\d),(?=\d{3})/g, '$1').replace(/\s+/g, ' ').replace(/"/g, '""') + '"';
  const csv = [...table.rows].map(row => [...row.cells].map(cell).join(',')).join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], {type: 'text/csv'}));
  a.download = 'delear-sources-' + M.end + '.csv';
  a.click();
});
$('copy').addEventListener('click', e => {
  navigator.clipboard.writeText($('kql').textContent)
    .then(() => e.target.textContent = 'Copied', () => e.target.textContent = 'Select the text and copy');
});

// Attack map. Time runs in hours since the first day with a log.
const COLOR = ['#FF9F45', '#BBE1FA', '#3282B8', '#7b8a93'];
const TOP = 85, SPAN = 145, HOME = [37.98, 23.73], RUN_SECONDS = Math.min(60, 12 + M.hours / 12);
const canvas = $('map'), g = canvas.getContext('2d'), base = document.createElement('canvas');
const play = $('play'), time = $('time'), clock = $('clock'), speed = $('speed'), tip = $('tip');
// Spread one hour's arcs over that hour, so they do not all start at once.
const events = M.ev.map((e, i) => [e[0] + (i * 0.618) % 1, e[1], e[2], e[3]]).sort((a, b) => a[0] - b[0]);
let W = 0, H = 0, now = 0, running = false, prev = 0, next = 0, live = [], seen = new Set();
time.max = M.hours;

const at = (lat, lon) => [(lon + 180) / 360 * W, (TOP - lat) / SPAN * H];
function resize() {
  const box = canvas.getBoundingClientRect(), d = devicePixelRatio || 1;
  W = box.width; H = box.height;
  if (!W || !H) return;
  canvas.width = base.width = W * d; canvas.height = base.height = H * d;
  g.setTransform(d, 0, 0, d, 0, 0);
  const b = base.getContext('2d');
  b.setTransform(d, 0, 0, d, 0, 0);
  b.fillStyle = '#263a45'; b.strokeStyle = '#0F4C75'; b.lineWidth = .5;
  for (const ring of M.land) {
    let last = null;
    b.beginPath();
    for (const [lon, lat] of ring) {
      const p = at(lat, lon);
      if (last === null || Math.abs(lon - last) > 180) b.moveTo(...p); else b.lineTo(...p);
      last = lon;
    }
    b.fill(); b.stroke();
  }
  draw();
}
function curve(s) {
  const a = at(s[1], s[2]), z = at(...HOME), dist = Math.hypot(z[0] - a[0], z[1] - a[1]);
  return [a, [(a[0] + z[0]) / 2, Math.max(4, (a[1] + z[1]) / 2 - dist * .35)], z];
}
const along = ([a, c, z], t) => [0, 1].map(i => (1 - t) ** 2 * a[i] + 2 * (1 - t) * t * c[i] + t * t * z[i]);
function dot(x, y, r, color) { g.fillStyle = color; g.beginPath(); g.arc(x, y, r, 0, 7); g.fill() }
function draw() {
  if (!W || !H) return;
  g.clearRect(0, 0, W, H);
  g.drawImage(base, 0, 0, W, H);
  for (const i of seen) {
    const s = M.src[i];
    dot(...at(s[1], s[2]), Math.min(6, 1.8 + Math.log10(s[3]) * 1.3), COLOR[s[4]]);
  }
  for (const m of live) {
    const q = curve(M.src[m.i]), head = Math.min(1, m.age), tail = Math.max(0, m.age - .35);
    g.strokeStyle = COLOR[m.group]; g.lineWidth = Math.min(5, 1 + Math.log2(m.n) * .6); g.lineCap = 'round';
    g.beginPath();
    for (let j = 0; j <= 16; j++) { const p = along(q, tail + (head - tail) * j / 16); j ? g.lineTo(...p) : g.moveTo(...p) }
    g.stroke();
    if (m.age < 1) dot(...along(q, head), 2.2, '#fff');
    else { g.lineWidth = 1; g.beginPath(); g.arc(...q[2], (m.age - 1) * 40, 0, 7); g.stroke() }
  }
  const home = at(...HOME);
  dot(...home, 4, '#fff');
  g.font = '12px system-ui';
  g.fillText('Athens', home[0] + 8, home[1] + 4);
}
function label() {
  const hour = Math.min(Math.floor(now), M.hours - 1);
  time.value = now;
  if (!M.start) return;
  const t = new Date(Date.parse(M.start + 'T00:00Z') + hour * 36e5);
  clock.textContent = t.toLocaleDateString('en-GB', {day: 'numeric', month: 'short', timeZone: 'UTC'}) +
    ' ' + String(t.getUTCHours()).padStart(2, '0') + ':00';
}
function seek(t) {
  now = t; live = []; seen = new Set(); next = 0;
  while (next < events.length && events[next][0] <= t) seen.add(events[next++][1]);
  label(); draw();
}
function frame(ts) {
  if (!running) return;
  const dt = Math.max(0, Math.min(.05, (ts - prev) / 1000));
  prev = ts;
  now = Math.min(M.hours, now + dt * M.hours / RUN_SECONDS * +speed.value);
  while (next < events.length && events[next][0] <= now) {
    const [, i, group, n] = events[next++];
    seen.add(i);
    if (live.length < 300) live.push({i, group, n, age: 0});
  }
  for (const m of live) m.age += dt / 1.4;
  live = live.filter(m => m.age < 1.35);
  label(); draw();
  if (now >= M.hours && !live.length) { set(false); play.textContent = 'Replay'; return }
  requestAnimationFrame(frame);
}
function set(on) {
  if (on === running) return;
  running = on;
  play.textContent = on ? 'Pause' : 'Play';
  if (on) { prev = performance.now(); requestAnimationFrame(frame) }
}
play.addEventListener('click', () => { if (!running && now >= M.hours) seek(0); set(!running) });
time.addEventListener('input', () => { set(false); seek(+time.value) });
canvas.addEventListener('pointermove', e => {
  const box = canvas.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
  let best = null, reach = 12;
  for (const i of seen) {
    const s = M.src[i], p = at(s[1], s[2]), d = Math.hypot(p[0] - x, p[1] - y);
    if (d < reach) { reach = d; best = s }
  }
  tip.hidden = !best;
  if (!best) return;
  tip.textContent = country(best[0]) + ' · ' + best[3].toLocaleString('en') + (best[3] === 1 ? ' session' : ' sessions');
  tip.style.left = Math.max(0, Math.min(x + 10, W - tip.offsetWidth)) + 'px';
  tip.style.top = y + 12 + 'px';
});
canvas.addEventListener('pointerleave', () => tip.hidden = true);
new ResizeObserver(resize).observe(canvas);
label();
if (matchMedia('(prefers-reduced-motion: reduce)').matches) seek(M.hours); else set(true);
