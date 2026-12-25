
const M = JSON.parse(document.getElementById('data').textContent);
const $ = id => document.getElementById(id);

// Country names come from the browser, so the page only stores codes.
const names = new Intl.DisplayNames('en', {type: 'region'});
const country = code => { try { return names.of(code) } catch { return code } };
for (const el of document.querySelectorAll('[data-cc]')) el.textContent = country(el.dataset.cc);

document.documentElement.classList.add('js');
const make = (tag, props = {}, ...children) => {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) key.includes('-') ? el.setAttribute(key, value) : el[key] = value;
  el.append(...children);
  return el;
};
const plural = (n, one, many) => n.toLocaleString('en') + ' ' + (n === 1 ? one : many);
for (const el of document.querySelectorAll('[data-code]')) el.title = country(el.dataset.code);

// Light or dark. Only a choice that differs from the device setting is saved, in this browser alone.
const theme = $('theme'), deviceDark = matchMedia('(prefers-color-scheme: dark)');
const isDark = () => (document.documentElement.dataset.theme || (deviceDark.matches ? 'dark' : 'light')) === 'dark';
const labelTheme = () => {
  theme.textContent = isDark() ? '\u2600\uFE0E Light' : '\u263E\uFE0E Dark';
  theme.setAttribute('aria-label', `Switch to ${isDark() ? 'light' : 'dark'} mode`);
};
theme.addEventListener('click', () => {
  const next = isDark() ? 'light' : 'dark', save = (next === 'dark') !== deviceDark.matches;
  if (save) document.documentElement.dataset.theme = next;
  else delete document.documentElement.dataset.theme;
  try { save ? localStorage.setItem('theme', next) : localStorage.removeItem('theme') } catch {}
  labelTheme();
});
deviceDark.addEventListener('change', labelTheme);
labelTheme();

// Long cells: three lines, and a button when there is more to show at this width.
const foldSize = new ResizeObserver(entries => {
  for (const {target: text} of entries) {
    if (!text.parentElement.classList.contains('open')) {
      text.parentElement.lastElementChild.hidden = text.scrollHeight <= text.clientHeight + 1;
    }
  }
});
for (const box of document.querySelectorAll('.fold')) {
  const button = make('button', {type: 'button', textContent: 'Show all', 'aria-expanded': 'false'});
  button.addEventListener('click', () => {
    const open = box.classList.toggle('open');
    button.textContent = open ? 'Show less' : 'Show all';
    button.setAttribute('aria-expanded', open);
  });
  box.append(button);
  foldSize.observe(box.firstElementChild);
}

// Every table: search, sort and download.
const tables = {};
function cellText(cell) {
  return (cell.querySelector('.fold') ? cell.querySelector('.fold').firstElementChild || cell.firstChild : cell).textContent.trim();
}
function enhance(table) {
  const {name, label} = table.dataset, body = table.tBodies[0], heads = [...table.tHead.rows[0].cells];
  const isNumber = heads.map(th => 'num' in th.dataset);
  const plainHeads = heads.map(th => th.textContent);
  const rows = [...body.rows].map(row => {
    const texts = [...row.cells].map(cellText);
    const extra = [...row.querySelectorAll('[data-code]')].map(el => el.title);
    return {row, texts, find: [...texts, ...extra].join(' ').toLowerCase(), code: row.querySelector('[data-code]')?.dataset.code,
      keys: texts.map((t, i) => {
        const key = row.cells[i].dataset.sort ?? t;
        return isNumber[i] ? +key.replace(/,/g, '') : key;
      })};
  });
  const state = {query: '', code: '', day: null};
  const input = make('input', {type: 'search', placeholder: 'Search ' + label.toLowerCase(),
    'aria-label': 'Search ' + label.toLowerCase(), 'aria-controls': table.id});
  const count = make('output', {'aria-live': 'polite'});
  const save = make('button', {type: 'button', textContent: 'Download CSV', 'aria-label': 'Download ' + label.toLowerCase() + ' as CSV'});
  const update = () => {
    let shown = 0;
    for (const r of rows) {
      const show = r.find.includes(state.query) && (!state.code || r.code === state.code) && (!state.day || state.day(r.keys[0]));
      r.row.hidden = !show;
      shown += show;
    }
    count.textContent = shown === rows.length ? plural(shown, 'row', 'rows') : shown + ' of ' + plural(rows.length, 'row', 'rows');
  };
  input.addEventListener('input', () => { state.query = input.value.trim().toLowerCase(); update() });
  const tools = make('div', {className: 'tools'}, input, count, save);
  table.parentElement.before(tools);

  const sortBy = (i, down) => {
    heads.forEach((th, k) => k === i ? th.setAttribute('aria-sort', down ? 'descending' : 'ascending') : th.removeAttribute('aria-sort'));
    rows.sort((a, b) => (down ? -1 : 1) * (isNumber[i] ? a.keys[i] - b.keys[i]
      : a.keys[i].localeCompare(b.keys[i], undefined, {numeric: true})));
    body.append(...rows.map(r => r.row));
  };
  heads.forEach((th, i) => {
    const button = make('button', {type: 'button', textContent: plainHeads[i]});
    th.replaceChildren(button);
    // Numbers start with the largest, text with A.
    button.addEventListener('click', () => sortBy(i, th.hasAttribute('aria-sort')
      ? th.getAttribute('aria-sort') === 'ascending' : isNumber[i]));
  });
  // Cards have no visible headings, so sorting gets its own menu there.
  if (table.classList.contains('stacked')) {
    const select = make('select', {'aria-label': 'Sort ' + label.toLowerCase()}, make('option', {value: '', textContent: 'Sort by'}),
      ...plainHeads.map((h, i) => make('option', {value: i, textContent: h})));
    select.addEventListener('change', () => { if (select.value) sortBy(+select.value, isNumber[select.value]) });
    input.after(select);
  }
  save.addEventListener('click', () => {
    const quote = (text, number) => {
      if (number) return text.replace(/,/g, '');
      // A spreadsheet would run a cell that starts like a formula, and attackers wrote some of these.
      return '"' + (/^[=+\-@\t\r]/.test(text) ? "'" : '') + text.replace(/"/g, '""') + '"';
    };
    const lines = [plainHeads.map(h => quote(h)), ...rows.filter(r => !r.row.hidden)
      .map(r => r.texts.map((t, i) => quote(t, isNumber[i] && /^[\d,]+$/.test(t))))];
    const link = make('a', {download: `delear-${name}-${M.end}.csv`,
      href: URL.createObjectURL(new Blob(['\ufeff' + lines.map(l => l.join(',')).join('\r\n')], {type: 'text/csv'}))});
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });
  update();
  tables[name] = {state, update, rows};
}
document.querySelectorAll('table[data-name]').forEach(enhance);

// Daily chart and behaviour cards share one filter: categories and a range of days.
const GROUP_CLASS = ['g-intrusion', 'g-proxy', 'g-check', 'g-other'];
const chart = $('chart'), dayTip = make('div', {id: 'daytip', hidden: true});
const logged = M.days.map((d, i) => i).filter(i => M.days[i][1] !== 'none');
const all = {on: [true, true, true, true], from: 0, to: M.days.length - 1};
let view = {...all, on: [...all.on]};
const dayName = i => new Date(M.days[i][0] + 'T00:00Z').toLocaleDateString('en-GB', {day: 'numeric', month: 'short', timeZone: 'UTC'});
const filtered = () => view.from !== all.from || view.to !== all.to || view.on.includes(false);

const bars = [...document.querySelectorAll('.filters')].map(bar => {
  const buttons = M.groups.map((name, g) => {
    const b = make('button', {type: 'button', className: GROUP_CLASS[g]}, make('i'), name);
    b.addEventListener('click', () => { view.on[g] = !view.on[g]; if (!view.on.includes(true)) view.on.fill(true); show() });
    return b;
  });
  const pick = (key, label) => {
    const select = make('select', {'aria-label': label}, ...logged.map(i => make('option', {value: i, textContent: dayName(i)})));
    select.addEventListener('change', () => {
      view[key] = +select.value;
      if (view.from > view.to) view[key === 'from' ? 'to' : 'from'] = view[key];
      show();
    });
    return select;
  };
  const from = pick('from', 'First day'), to = pick('to', 'Last day');
  const reset = make('button', {type: 'button', textContent: 'Reset'});
  reset.addEventListener('click', () => { view = {...all, on: [...all.on]}; show(); buttons[0].focus() });
  const status = make('output', {'aria-live': 'polite'});
  bar.setAttribute('role', 'group');
  bar.setAttribute('aria-label', 'Filter by category and day');
  bar.append(...buttons, make('label', {}, 'From ', from), make('label', {}, 'to ', to), reset, status);
  return {buttons, from, to, reset, status};
});

function axisTop(value) {
  const step = 10 ** Math.max(String(value).length - 2, 0);
  return step * [4, 8, 12, 16, 20, 24, 32, 40, 60, 80, 100].find(f => step * f >= value);
}
function drawChart(focus) {
  const shown = M.days.map((d, i) => i).filter(i => i >= view.from && i <= view.to);
  const sum = i => M.days[i][2].reduce((a, c, g) => a + (view.on[g] ? c : 0), 0);
  const top = axisTop(Math.max(...shown.map(sum))), every = Math.ceil(shown.length / (chart.clientWidth < 500 ? 3 : 6));
  const cols = shown.map((i, k) => {
    const [, state, counts] = M.days[i], none = state === 'none';
    const lines = none ? ['no log'] : [plural(sum(i), 'session', 'sessions'),
      ...M.groups.map((name, g) => view.on[g] ? name + ': ' + counts[g].toLocaleString('en') : '').filter(Boolean)];
    const title = dayName(i) + (state === 'partial' ? ' (partial day)' : '');
    const single = view.from === view.to;
    const col = make('button', {type: 'button', className: none ? 'col gap' : 'col', tabIndex: -1,
      'aria-label': title + ': ' + lines.join(', '), 'aria-pressed': String(single)});
    if (none) { col.setAttribute('aria-disabled', 'true'); col.removeAttribute('aria-pressed') }
    else {
      // Intrusions sit on the baseline, so their trend can be read.
      const stack = make('div', {className: 'stack'});
      stack.style.height = 100 * sum(i) / top + '%';
      for (const g of [3, 2, 1, 0]) if (view.on[g] && counts[g]) {
        const part = make('i', {className: GROUP_CLASS[g]});
        part.style.flexGrow = counts[g];
        stack.append(part);
      }
      col.append(stack);
      col.addEventListener('click', () => {
        [view.from, view.to] = single ? [all.from, all.to] : [i, i];
        show(i);
      });
    }
    if ((shown.length - 1 - k) % every === 0) col.append(make('span', {textContent: dayName(i)}));
    const tipOn = () => {
      dayTip.textContent = [title, ...lines].join('\n');
      dayTip.hidden = false;
      const x = col.offsetLeft + col.offsetWidth / 2;
      dayTip.style.left = Math.max(-40, Math.min(x - dayTip.offsetWidth / 2, chart.clientWidth - dayTip.offsetWidth)) + 'px';
    };
    col.addEventListener('pointerenter', tipOn);
    col.addEventListener('focus', () => { cols.forEach(c => c.tabIndex = -1); col.tabIndex = 0; tipOn() });
    for (const type of ['pointerleave', 'blur']) col.addEventListener(type, () => dayTip.hidden = true);
    col.addEventListener('keydown', e => {
      const to = {ArrowLeft: k - 1, ArrowRight: k + 1, Home: 0, End: cols.length - 1}[e.key];
      if (to === undefined) return;
      e.preventDefault();
      cols[Math.max(0, Math.min(cols.length - 1, to))].focus();
    });
    return col;
  });
  cols[cols.length - 1].tabIndex = 0;
  const ticks = [1, 2, 3, 4].map(q => {
    const tick = make('div', {className: 'tick', 'aria-hidden': 'true'}, make('span', {textContent: (top * q / 4).toLocaleString('en')}));
    tick.style.bottom = 25 * q + '%';
    return tick;
  });
  dayTip.hidden = true;
  chart.replaceChildren(...ticks, make('div', {className: 'cols'}, ...cols), dayTip);
  if (focus !== undefined) cols[shown.indexOf(focus)]?.focus();
}
function show(focus) {
  drawChart(focus);
  let visible = 0;
  const cards = [...document.querySelectorAll('.card[data-tag]')];
  for (const card of cards) {
    let sessions = 0;
    const who = new Set();
    for (const [day, [n, ids]] of Object.entries(M.behaviours[card.dataset.tag] || {}))
      if (+day >= view.from && +day <= view.to) { sessions += n; ids.forEach(id => who.add(id)) }
    card.hidden = !sessions || !view.on[card.dataset.group];
    visible += !card.hidden;
    card.querySelector('.count').textContent = plural(who.size, 'address', 'addresses') + ' · ' + plural(sessions, 'session', 'sessions');
  }
  const range = filtered() ? (view.from === view.to ? dayName(view.from) + ' only' : 'Filtered') + ', ' : '';
  for (const bar of bars) {
    bar.buttons.forEach((b, g) => b.setAttribute('aria-pressed', view.on[g]));
    bar.from.value = Math.max(view.from, logged[0] ?? 0);
    bar.to.value = Math.min(view.to, logged[logged.length - 1] ?? 0);
    bar.reset.hidden = !filtered();
    bar.status.textContent = range + visible + ' of ' + plural(cards.length, 'behaviour', 'behaviours');
  }
  const first = M.days[view.from][0], last = M.days[view.to][0];
  tables.days.state.day = day => day >= first && day <= last;
  tables.days.update();
}
show();
let chartWidth = chart.clientWidth;
new ResizeObserver(() => { if (chart.clientWidth !== chartWidth) { chartWidth = chart.clientWidth; drawChart() } }).observe(chart);

// Contents: a menu on small screens, and a mark on the section being read.
const menu = $('toc-button'), links = [...document.querySelectorAll('.toc a')];
const toggleMenu = open => menu.setAttribute('aria-expanded', open);
menu.addEventListener('click', () => toggleMenu(menu.getAttribute('aria-expanded') !== 'true'));
document.querySelector('.toc').addEventListener('keydown', e => {
  if (e.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') { toggleMenu(false); menu.focus() }
});
links.forEach(link => link.addEventListener('click', () => toggleMenu(false)));
const sections = links.map(link => document.querySelector(link.getAttribute('href')));
let marked = null, waiting = false;
function mark() {
  waiting = false;
  const end = innerHeight + scrollY >= document.documentElement.scrollHeight - 4;
  let i = end ? sections.length - 1 : sections.findLastIndex(s => s.getBoundingClientRect().top < 120);
  if (i === marked) return;
  marked = i;
  links.forEach((link, k) => k === i ? link.setAttribute('aria-current', 'location') : link.removeAttribute('aria-current'));
  const list = $('toc-list');
  if (i >= 0 && list.scrollWidth > list.clientWidth) list.scrollLeft = links[i].offsetLeft - list.clientWidth / 2;
}
addEventListener('scroll', () => { if (!waiting) { waiting = true; requestAnimationFrame(mark) } }, {passive: true});
mark();

// Country map. The colour scale is logarithmic, so that one very busy country does not
// make all the others look the same.
const TOP = 85, SPAN = 145;
const RAMP = [[0, 16, 62, 134], [.5, 0, 98, 199], [.8, 146, 196, 247], [1, 255, 255, 255]];
const canvas = $('map'), g = canvas.getContext('2d'), measure = $('measure'), tip = $('tip');
const at = (lat, lon) => [(lon + 180) / 360 * W, (TOP - lat) / SPAN * H];
let W = 0, H = 0, paths = {}, dots = [], picked = '';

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
    return c ? color(top > 1 ? Math.log(c[key]) / Math.log(top) : 1) : '#2a3052';
  };
  $('most').textContent = top.toLocaleString('en');
  g.strokeStyle = '#090e2e'; g.lineWidth = .6;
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
  if (!picked) return;
  g.strokeStyle = '#f09c08'; g.lineWidth = 2;
  if (paths[picked]) g.stroke(paths[picked]);
  else {
    const [, x, y] = dots.find(p => p[0] === picked);
    g.beginPath(); g.arc(x, y, 7, 0, 7); g.stroke();
  }
}
const ramp = $('ramp').getContext('2d');
for (let x = 0; x < 160; x++) { ramp.fillStyle = color(x / 159); ramp.fillRect(x, 0, 1, 10) }

function countryAt(e) {
  const box = canvas.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top, d = devicePixelRatio || 1;
  const code = dots.find(p => Math.hypot(p[1] - x, p[2] - y) < 7)?.[0] ||
    Object.keys(paths).find(c => g.isPointInPath(paths[c], x * d, y * d, 'evenodd'));
  return [code, x, y];
}
canvas.addEventListener('pointermove', e => {
  const [code, x, y] = countryAt(e), c = M.countries[code];
  tip.hidden = !code;
  canvas.style.cursor = c ? 'pointer' : '';
  if (!code) return;
  tip.textContent = country(code) + ' · ' +
    (c ? plural(c[0], 'session', 'sessions') + ' · ' + plural(c[1], 'address', 'addresses') : 'no connections');
  tip.style.left = Math.max(0, Math.min(x + 10, W - tip.offsetWidth)) + 'px';
  tip.style.top = y + 12 + 'px';
});

// Choosing a country outlines it and filters the networks table. The menu does the same as a click.
const pick = $('pick');
pick.append(...Object.keys(M.countries).map(code => [country(code), code]).sort((a, b) => a[0].localeCompare(b[0]))
  .map(([name, code]) => make('option', {value: code, textContent: name})));
function choose(code) {
  picked = pick.value = M.countries[code] && code !== picked ? code : '';
  draw();
  tables.networks.state.code = picked;
  tables.networks.update();
  const line = $('picked');
  if (!picked) { line.replaceChildren(); return }
  const c = M.countries[picked], clear = make('button', {type: 'button', textContent: 'Show all countries'});
  clear.addEventListener('click', () => { choose(''); pick.focus() });
  const shown = tables.networks.rows.filter(r => !r.row.hidden).length;
  line.replaceChildren(`${country(picked)}: ${plural(c[0], 'session', 'sessions')} from ${plural(c[1], 'address', 'addresses')}. `,
    make('a', {href: '#networks', textContent: `The networks table shows its ${plural(shown, 'row', 'rows')}`}), '. ', clear);
}
canvas.addEventListener('click', e => choose(countryAt(e)[0]));
pick.addEventListener('change', () => { picked = ''; choose(pick.value) });
canvas.addEventListener('pointerleave', () => tip.hidden = true);
measure.addEventListener('change', draw);
new ResizeObserver(draw).observe(canvas);
