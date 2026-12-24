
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
// Country map. The colour scale is logarithmic, so that one very busy country does not
// make all the others look the same.
const TOP = 85, SPAN = 145;
const RAMP = [[0, 28, 88, 128], [.5, 50, 130, 184], [.8, 187, 225, 250], [1, 255, 255, 255]];
const canvas = $('map'), g = canvas.getContext('2d'), measure = $('measure'), tip = $('tip');
const at = (lat, lon) => [(lon + 180) / 360 * W, (TOP - lat) / SPAN * H];
let W = 0, H = 0, paths = {}, dots = [];

function color(t) {
  const i = Math.max(1, RAMP.findIndex(stop => t <= stop[0])), a = RAMP[i - 1], b = RAMP[i];
  const f = (t - a[0]) / (b[0] - a[0]);
  return `rgb(${[1, 2, 3].map(k => Math.round(a[k] + (b[k] - a[k]) * f))})`;
}
function draw() {
  const box = canvas.getBoundingClientRect(), d = devicePixelRatio || 1;
  W = box.width; H = box.height;
  if (!W || !H) return;
  canvas.width = W * d; canvas.height = H * d;
  g.setTransform(d, 0, 0, d, 0, 0);
  const key = +measure.value, top = Math.max(1, ...Object.values(M.countries).map(c => c[key]));
  const fill = code => {
    const c = M.countries[code];
    return c ? color(top > 1 ? Math.log(c[key]) / Math.log(top) : 1) : '#2b3b45';
  };
  $('most').textContent = top.toLocaleString('en');
  g.strokeStyle = '#1B262C'; g.lineWidth = .6;
  paths = {};
  for (const [code, rings] of Object.entries(M.shapes)) {
    const path = paths[code] = new Path2D();
    for (const ring of rings) {
      ring.forEach(([lon, lat], i) => i ? path.lineTo(...at(lat, lon)) : path.moveTo(...at(lat, lon)));
      path.closePath();
    }
    g.fillStyle = fill(code);
    g.fill(path, 'evenodd'); g.stroke(path);
  }
  dots = Object.entries(M.countries).filter(([code]) => !M.shapes[code]).map(([code, c]) => [code, ...at(c[2], c[3])]);
  for (const [code, x, y] of dots) {
    g.fillStyle = fill(code);
    g.beginPath(); g.arc(x, y, W < 600 ? 2.5 : 4, 0, 7); g.fill(); g.stroke();
  }
}
const ramp = $('ramp').getContext('2d');
for (let x = 0; x < 160; x++) { ramp.fillStyle = color(x / 159); ramp.fillRect(x, 0, 1, 10) }

const plural = (n, one, many) => n.toLocaleString('en') + ' ' + (n === 1 ? one : many);
canvas.addEventListener('pointermove', e => {
  const box = canvas.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
  const d = devicePixelRatio || 1;
  const code = dots.find(p => Math.hypot(p[1] - x, p[2] - y) < 7)?.[0] ||
    Object.keys(paths).find(c => g.isPointInPath(paths[c], x * d, y * d, 'evenodd'));
  tip.hidden = !code;
  if (!code) return;
  const c = M.countries[code];
  tip.textContent = country(code) + ' · ' +
    (c ? plural(c[0], 'session', 'sessions') + ' · ' + plural(c[1], 'address', 'addresses') : 'no connections');
  tip.style.left = Math.max(0, Math.min(x + 10, W - tip.offsetWidth)) + 'px';
  tip.style.top = y + 12 + 'px';
});
canvas.addEventListener('pointerleave', () => tip.hidden = true);
measure.addEventListener('change', draw);
new ResizeObserver(draw).observe(canvas);
