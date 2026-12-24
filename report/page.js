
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
// Heatmap. Counts are spread over a few degrees, because locations are only approximate, and
// coloured on a logarithmic scale, so that one very busy place does not hide all the others.
const TOP = 85, SPAN = 145, STEP = .5, SPREAD = 1.5;
const COLS = 360 / STEP, ROWS = SPAN / STEP, REACH = Math.ceil(5 * SPREAD / STEP);
const RAMP = [[0, 15, 76, 117], [.4, 50, 130, 184], [.75, 187, 225, 250], [1, 255, 255, 255]];
const canvas = $('map'), g = canvas.getContext('2d'), measure = $('measure'), tip = $('tip');
const heat = document.createElement('canvas');
heat.width = COLS; heat.height = ROWS;
let W = 0, H = 0;
const at = (lat, lon) => [(lon + 180) / 360 * W, (TOP - lat) / SPAN * H];

function color(t) {
  const i = Math.max(1, RAMP.findIndex(stop => t <= stop[0])), a = RAMP[i - 1], b = RAMP[i];
  const f = (t - a[0]) / (b[0] - a[0]);
  return [1, 2, 3].map(k => Math.round(a[k] + (b[k] - a[k]) * f));
}
function buildHeat() {
  const field = new Float64Array(COLS * ROWS), key = +measure.value;
  for (const place of M.places) {
    const x = (place[2] + 180) / STEP, y = (TOP - place[1]) / STEP;
    for (let j = Math.max(0, y - REACH); j <= Math.min(ROWS - 1, y + REACH); j++)
      for (let i = x - REACH; i <= x + REACH; i++) {
        const d = ((i - x) ** 2 + (j - y) ** 2) * STEP * STEP;
        field[j * COLS + (i + COLS) % COLS] += place[key] * Math.exp(-d / (2 * SPREAD * SPREAD));
      }
  }
  const top = field.reduce((a, b) => Math.max(a, b), 1), c = heat.getContext('2d');
  const image = c.createImageData(COLS, ROWS);
  field.forEach((value, i) => {
    if (value < .3) return;
    const t = Math.min(1, Math.log1p(value) / Math.log1p(top));
    image.data.set([...color(t), 255 * Math.min(.95, .25 + t * 1.4)], i * 4);
  });
  c.putImageData(image, 0, 0);
  $('most').textContent = Math.round(top).toLocaleString('en');
}
function draw() {
  const box = canvas.getBoundingClientRect(), d = devicePixelRatio || 1;
  W = box.width; H = box.height;
  if (!W || !H) return;
  canvas.width = W * d; canvas.height = H * d;
  g.setTransform(d, 0, 0, d, 0, 0);
  g.fillStyle = '#263a45'; g.strokeStyle = '#0F4C75'; g.lineWidth = .5;
  for (const ring of M.land) {
    let last = null;
    g.beginPath();
    for (const [lon, lat] of ring) {
      const p = at(lat, lon);
      if (last === null || Math.abs(lon - last) > 180) g.moveTo(...p); else g.lineTo(...p);
      last = lon;
    }
    g.fill(); g.stroke();
  }
  g.imageSmoothingQuality = 'high';
  g.drawImage(heat, 0, 0, W, H);
}
const ramp = $('ramp').getContext('2d');
for (let x = 0; x < 160; x++) { ramp.fillStyle = `rgb(${color(x / 159)})`; ramp.fillRect(x, 0, 1, 10) }

const plural = (n, one, many) => n.toLocaleString('en') + ' ' + (n === 1 ? one : many);
canvas.addEventListener('pointermove', e => {
  const box = canvas.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
  let best = null, reach = 14;
  for (const place of M.places) {
    const p = at(place[1], place[2]), d = Math.hypot(p[0] - x, p[1] - y);
    if (d < reach) { reach = d; best = place }
  }
  tip.hidden = !best;
  if (!best) return;
  tip.textContent = country(best[0]) + ' · ' + plural(best[3], 'session', 'sessions') + ' · ' +
    plural(best[4], 'address', 'addresses');
  tip.style.left = Math.max(0, Math.min(x + 10, W - tip.offsetWidth)) + 'px';
  tip.style.top = y + 12 + 'px';
});
canvas.addEventListener('pointerleave', () => tip.hidden = true);
measure.addEventListener('change', () => { buildHeat(); draw() });
new ResizeObserver(draw).observe(canvas);
buildHeat();
