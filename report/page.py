"""Render a Result as one self-contained HTML page."""
import base64
import collections
import hashlib
import json
import re
from html import escape
from pathlib import Path

from analyse import (BEHAVIOURS, GROUPS, INTRUSION, KNOWN_FILES, MAIL_PORTS, OTHER, PROXY, SERVICES,
                     CHECK, mask)
from clean import Cleaner

HERE = Path(__file__).parent
CSS_GROUP = ["g-intrusion", "g-proxy", "g-check", "g-other"]
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,19}")
SAFE_BANNER = re.compile(r"SSH-[\d.]+-[A-Za-z][\w.+ -]{0,38}")
MAX_SOURCES, MAX_FILES, MAX_RAW = 200, 40, 100
MAX_COMMAND = 10_000
HIDDEN_CARDS = ("login", "none", "command")


def n(value):
    return f"{value:,}"


def plural(count, word, many=None):
    return f"{n(count)} {word if count == 1 else many or word + 's'}"


def pct(part, whole):
    return f"{100 * part / whole:.0f}%" if whole else "0%"


def date(day):
    return f"{day.day} {day:%b}"


def top_group(tags):
    return min(BEHAVIOURS[t][1] for t in tags)


class View:
    """The numbers the page needs, grouped once."""

    def __init__(self, r, places, mask_ips):
        self.r, self.places = r, places
        self.name = mask if mask_ips else (lambda ip: ip)
        self.per_day = collections.defaultdict(lambda: [0, 0, 0, 0])
        self.tags = collections.defaultdict(lambda: [0, set()])
        self.per_ip = collections.Counter()
        self.sources = {}
        self.totals = [0, 0, 0, 0]
        self.telnet = 0
        for s in r.sessions.values():
            tags = s.behaviours()
            group = top_group(tags)
            self.per_day[s.start[:10]][group] += 1
            self.totals[group] += 1
            self.telnet += s.telnet
            self.per_ip[s.ip] += 1
            for tag in tags:
                self.tags[tag][0] += 1
                self.tags[tag][1].add(s.ip)
            row = self.sources.setdefault(self.name(s.ip), {
                "ips": set(), "country": collections.Counter(), "sessions": 0, "logins": 0, "commands": 0,
                "forwards": 0, "days": set(), "last": "", "tags": collections.Counter()})
            row["ips"].add(s.ip)
            row["country"][places.get(s.ip, ("",))[0]] += 1
            row["sessions"] += 1
            row["logins"] += s.login
            row["commands"] += s.commands
            row["forwards"] += s.forwards
            row["days"].add(s.start[:10])
            row["last"] = max(row["last"], s.start[:10])
            row["tags"].update(tags)
        self.count = len(r.sessions)
        self.sum_commands = sum(s.commands for s in r.sessions.values())
        self.sum_forwards = sum(s.forwards for s in r.sessions.values())


def auto_findings(v):
    """Plain findings from the counts, for days without written ones."""
    r, out = v.r, []
    if not v.count:
        return [("No data yet.", "No log days have arrived.")]
    ip, most = v.per_ip.most_common(1)[0]
    out.append(("Attention is uneven.", f"One address made {pct(most, v.count)} of all sessions, out of "
                                        f"{plural(len(r.ips), 'address', 'addresses')}."))
    if v.totals[INTRUSION]:
        who = len(set().union(*(v.tags[t][1] for t, b in BEHAVIOURS.items() if b[1] == INTRUSION and t in v.tags)))
        out.append(("A small part goes further.",
                    f"{pct(v.totals[INTRUSION], v.count)} of sessions, from {plural(who, 'address', 'addresses')}, "
                    "profiled the system, planted keys, moved files or searched for something specific."))
    if "proxy" in v.tags:
        mail = any(port in MAIL_PORTS for port in r.ports)
        out.append(("Proxy abuse is a goal of its own.",
                    f"{plural(len(v.tags['proxy'][1]), 'address', 'addresses')} sent {n(v.sum_forwards)} "
                    f"port-forwarding requests{', including towards mail servers' if mail else ''}."))
    if "outlaw" in v.tags:
        out.append(("Known botnet activity.", f"The Outlaw / Dota SSH key was planted in "
                                              f"{plural(v.tags['outlaw'][0], 'session')}."))
    return out


def shown_usernames(r):
    """Common names only. A rare one could be a real person's, or a message from an attacker."""
    names = [(u, c) for u, (c, ips) in r.usernames.items() if len(ips) >= 3 and SAFE_NAME.fullmatch(u)]
    return sorted(names, key=lambda x: (-x[1], x[0]))[:12]


def bars(items, unit):
    if not items:
        return '<p class="note">Nothing in this period.</p>'
    top = max(count for _, count in items)
    return '<ul class="bars">' + "".join(
        f'<li title="{escape(name)}: {n(count)} {unit}"><span class="k">{escape(name)}</span>'
        f'<span><i style="width:{100 * count / top:.2f}%"></i></span><span class="v">{n(count)}</span></li>'
        for name, count in items) + "</ul>"


def table(name, label, head, rows, numbers=(), stacked=False):
    """A table that page.js makes searchable, sortable and downloadable.

    A cell is HTML, or (HTML, value to sort by). `numbers` are the positions of numeric columns.
    A stacked table turns into cards on small screens; the others scroll under a fixed first column.
    """
    role = (lambda r: f' role="{r}"') if stacked else (lambda r: "")  # display:block drops the built-in ones
    out = [f'<div class="scroll" role="region" aria-label="{escape(label)}" tabindex="0">'
           f'<table id="t-{name}" data-name="{name}" data-label="{escape(label)}"'
           f'{" class=stacked" if stacked else ""}{role("table")}><thead{role("rowgroup")}><tr{role("row")}>']
    out += [f'<th scope="col"{role("columnheader")}{" data-num" if i in numbers else ""}>{h}</th>'
            for i, h in enumerate(head)]
    out.append(f"</tr></thead><tbody{role('rowgroup')}>")
    for row in rows:
        out.append(f"<tr{role('row')}>")
        for i, cell in enumerate(row):
            cell, value = cell if isinstance(cell, tuple) else (cell, None)
            out.append(f"<td{role('cell')}" + (f' data-label="{escape(head[i])}"' if stacked else "")
                       + (f' data-sort="{escape(value)}"' if value is not None else "") + f">{cell}</td>")
        out.append("</tr>")
    return "".join(out) + "</tbody></table></div>"


def fold(html, text):
    """Long text is folded by page.js, with a button to open it. Without scripts it is all visible."""
    return f'<div class="fold">{html}</div>' if len(text) > 200 or text.count("\n") > 3 else html


def day_table(v):
    rows = []
    for day in v.r.days:
        counts = v.per_day.get(str(day), [0, 0, 0, 0])
        if day not in v.r.present:
            rows.append([(date(day), str(day))] + [("no log", "-1")] * 5)
        else:
            state = " (partial day)" if day in v.r.partial else ""
            rows.append([(date(day) + state, str(day)), n(sum(counts))] + [n(c) for c in counts])
    return table("days", "Sessions per day", ["Day (UTC)", "Sessions"] + GROUPS, rows, range(1, 6))


def day_data(v):
    """[day, state, sessions per group], for the chart and its filters."""
    r = v.r
    return [[str(d), "none" if d not in r.present else "partial" if d in r.partial else "",
             v.per_day.get(str(d), [0, 0, 0, 0])] for d in r.days]


def behaviour_data(v):
    """{behaviour: {day position: [sessions, address numbers]}}.

    The numbers only tell addresses apart, so that a period can be counted without repeats.
    """
    index = {str(d): i for i, d in enumerate(v.r.days)}
    numbers, out = {}, {}
    for s in v.r.sessions.values():
        for tag in s.behaviours():
            if tag in HIDDEN_CARDS:
                continue
            cell = out.setdefault(tag, {}).setdefault(index[s.start[:10]], [0, set()])
            cell[0] += 1
            cell[1].add(numbers.setdefault(s.ip, len(numbers)))
    return {tag: {d: [c, sorted(ids)] for d, (c, ids) in sorted(days.items())} for tag, days in out.items()}


def map_data(v):
    """{country: [sessions, addresses, lat, lon]}. The point is for countries too small to have a shape."""
    found = collections.defaultdict(lambda: [0, {}])
    for s in v.r.sessions.values():
        place = v.places.get(s.ip)
        if place:
            found[place[0]][0] += 1
            found[place[0]][1][s.ip] = place[1:]
    return {code: [count, len(spots), *(round(sum(p[i] for p in spots.values()) / len(spots)) for i in (0, 1))]
            for code, (count, spots) in sorted(found.items())}


def service(port):
    return f"{port} · {SERVICES[port]}" if port in SERVICES else str(port) if isinstance(port, int) else "?"


def ranked(counts):
    return sorted(counts.items(), key=lambda x: (-x[1][0], -len(x[1][1]), str(x[0])))


def shown_passwords(r):
    """Passwords that several addresses tried. One that a single source used could be a
    real person's, or a message meant for this page."""
    return [(p, c) for p, c in ranked(r.passwords) if len(c[1]) >= 2]


def top_of(count, word):
    return f"the {MAX_RAW} {word} of {n(count)}" if count > MAX_RAW else f"all {n(count)}"


def raw(text):
    return f'<code class="raw">{escape(text)}</code>'


def cards(v):
    out = []
    ranked = sorted((t for t in v.tags if t not in HIDDEN_CARDS),
                    key=lambda t: (BEHAVIOURS[t][1] != INTRUSION, -v.tags[t][0]))
    for tag in ranked:
        _, group, title, text = BEHAVIOURS[tag]
        count, ips = v.tags[tag]
        out.append(f'<article class="card {CSS_GROUP[group]}" data-tag="{tag}" data-group="{group}"><h3>{escape(title)}</h3>'
                   f'<p class="meta count">{plural(len(ips), "address", "addresses")} · {plural(count, "session")}</p>'
                   f"<p>{escape(text)}</p></article>")
    return "".join(out) or '<p class="note">Nothing in this period.</p>'


def file_rows(r):
    rows = []
    for sha, (events, ips, days) in sorted(r.files.items(), key=lambda x: (-max(map(int_day, x[1][2])), -x[1][0])):
        what = KNOWN_FILES.get(sha, "Not analysed")
        rows.append([f'<a class="hash" href="https://www.virustotal.com/gui/file/{sha}" rel="noopener noreferrer" '
                     f'target="_blank">{sha}</a>', fold(f"<span>{escape(what)}</span>", what), n(events), n(len(ips)), f'<span class="date">{max(days)}</span>'])
    return rows[:MAX_FILES]


def int_day(day):
    return int(day.replace("-", ""))


def country_code(code):
    return f'<abbr data-code="{code}">{code}</abbr>' if code else "?"


def source_rows(v):
    rows = []
    for name, s in sorted(v.sources.items(), key=lambda x: (-x[1]["sessions"], x[0]))[:MAX_SOURCES]:
        tags = "".join(f'<span class="tag">{BEHAVIOURS[t][0]}</span> ' for t, _ in s["tags"].most_common(3))
        rows.append([f"<code>{name}</code>", n(len(s["ips"])), country_code(s["country"].most_common(1)[0][0]),
                     n(s["sessions"]), n(s["logins"]), n(s["commands"]), n(s["forwards"]), n(len(s["days"])),
                     f'<span class="date">{s["last"]}</span>', tags])
    return rows


def render(r, places, config, findings=None, geo_date=""):
    mask_ips = config["mask_ips"]
    v = View(r, places, mask_ips)
    clean = Cleaner(r.never_publish, r.ips if mask_ips else set(), mask)
    passwords = [(clean(p, 60), c, ips) for p, (c, ips) in shown_passwords(r)[:MAX_RAW]]
    commands = [x for x in ranked(r.commands) if x[0].strip()]
    have, want = len(r.present), len(r.days)
    missing = [d for d in r.days if d not in r.present and r.present and d > min(r.present)]
    notes = []
    if have < want:
        notes.append(f"{have} of {want} days have a log so far.")
    if missing:
        notes.append(f"Missing since the start: {', '.join(date(d) for d in missing)}.")
    if r.partial:
        notes.append(f"Partial: {', '.join(date(d) for d in sorted(r.partial))}." if len(r.partial) <= 4
                     else f"{len(r.partial)} days are partial.")

    countries = collections.defaultdict(lambda: [set(), 0])
    for s in r.sessions.values():
        code = places.get(s.ip, ("",))[0]
        if code:
            countries[code][0].add(s.ip)
            countries[code][1] += 1
    country_rows = [[f'<span data-cc="{c}">{c}</span>', n(len(ips)), n(k)]
                    for c, (ips, k) in sorted(countries.items(), key=lambda x: (-x[1][1], x[0]))]
    located = sum(len(ips) for ips, _ in countries.values())

    ports = collections.Counter()
    for port, (count, _) in r.ports.items():
        ports[service(port)] += count
    banners = collections.Counter()
    for banner, count in r.banners.items():
        safe = SAFE_BANNER.fullmatch(banner) and not re.search(r"(\d+\.){3}\d+", banner)
        banners[banner if safe else "Unusual banner"] += count
    hassh = [(h, c) for h, c in r.hassh.most_common(10) if re.fullmatch(r"[0-9a-f]{32}", h)]

    items = findings or auto_findings(v)
    protocol = "SSH and Telnet" if v.telnet else "SSH"
    values = {
        "period": f"{date(r.days[0])} to {date(r.last_day)} {r.last_day.year}",
        "protocol": protocol,
        "coverage": escape(" ".join(notes)),
        "kpis": "".join(f'<div class="kpi{extra}"><b>{n(value)}</b><span>{label}</span></div>'
                        for value, label, extra in [
                            (v.count, f"{protocol} sessions", ""),
                            (v.totals[INTRUSION], "sessions with intrusion activity", " hot"),
                            (len(r.ips), "source addresses", ""), (r.accepted, "accepted logins", ""),
                            (v.sum_commands, "commands typed", ""), (v.sum_forwards, "port-forward requests", "")]),
        "findings": "".join(f"<li><b>{escape(t)}</b> {escape(x)}</li>" for t, x in items),
        "findings_note": ('<p class="note">Written by Claude, an AI model, from the numbers that a script counted.</p>\n'
                          if findings else ""),
        "map_note": f"{n(located)} of {plural(len(r.ips), 'address', 'addresses')} located, "
                    f"in {plural(len(countries), 'country', 'countries')}.",
        "countries": table("countries", "Countries", ["Country", "Addresses", "Sessions"], country_rows, (1, 2)),
        "chart_table": day_table(v),
        "cards": cards(v),
        "usernames": bars([(clean(u), c) for u, c in shown_usernames(r)], "attempts"),
        "logins": f"{n(r.accepted)} logins accepted, {n(r.rejected)} rejected, with "
                  f"{plural(len(r.passwords), 'different password')}.",
        "ports": bars(ports.most_common(10), "requests"),
        "passwords": bars([(p, c) for p, c, _ in passwords[:12]], "attempts"),
        "password_table": table("passwords", "Passwords", ["Password", "Attempts", "Addresses"],
                                [[raw(p), n(c), n(len(ips))] for p, c, ips in passwords], (1, 2)),
        "password_shown": n(len(passwords)),
        "targets": table("destinations", "Forwarding destinations", ["Destination", "Service", "Requests", "Addresses"],
                         [[raw(clean(host, 100)), service(port), n(c), n(len(ips))]
                          for (host, port), (c, ips) in ranked(r.targets)[:MAX_RAW]], (2, 3)),
        "target_shown": top_of(len(r.targets), "busiest"),
        "commands": table("commands", "Commands", ["Command", "Times", "Addresses"],
                          [[fold(raw(text), text), n(c), n(len(ips))]
                           for text, c, ips in ((clean(t, MAX_COMMAND), c, ips)
                                                for t, (c, ips) in commands[:MAX_RAW])],
                          (1, 2), stacked=True),
        "command_shown": top_of(len(commands), "most typed").capitalize(),
        "banners": bars([(clean(b), c) for b, c in banners.most_common(10)], "sessions"),
        "hassh": table("hassh", "HASSH fingerprints", ["HASSH", "Sessions"],
                       [[f"<code>{h}</code>", n(c)] for h, c in hassh], (1,)),
        "files": table("files", "Files left behind",
                       ["SHA-256 (opens VirusTotal)", "What it is", "Events", "Addresses", "Last seen"],
                       file_rows(r), (2, 3), stacked=True),
        "file_count": n(len(r.files)),
        "source_word": "networks" if mask_ips else "addresses",
        "source_note": ("The last part of each address is hidden, so one row can stand for several addresses."
                        if mask_ips else "Many of these are likely compromised or rented hosts, and addresses "
                                         "change hands. Check age and context before blocking."),
        "source_shown": (f"The {MAX_SOURCES} busiest of {n(len(v.sources))}." if len(v.sources) > MAX_SOURCES
                         else f"All {n(len(v.sources))}, busiest first."),
        "sources": table("networks", "Busiest sources",
                         ["Network" if mask_ips else "Address", "Addresses", "Country", "Sessions", "Logins",
                          "Commands", "Forwards", "Active days", "Last seen", "Behaviour"],
                         source_rows(v), (1, 3, 4, 5, 6, 7)),
        "masking": ("Published addresses are shortened to their network."
                    if mask_ips else "Source addresses are published in full so that defenders can use them."),
        "contact": contact(config),
        "site": config["site"],
        "geo": f" ({escape(geo_date)} edition)" if geo_date else "",
        "data": json.dumps({"shapes": json.loads((HERE / "countries.json").read_text()), "countries": map_data(v),
                            "days": day_data(v), "groups": GROUPS, "behaviours": behaviour_data(v),
                            "end": str(r.last_day)}, separators=(",", ":")).replace("<", "\\u003c"),
    }
    return fill("template.html", values, config, "switch.js", "page.js")


def render_about(config):
    """The About page. It holds no log data, so it only changes when its source does."""
    return fill("about.html", {"contact": contact(config), "site": config["site"]}, config, "switch.js")


def contact(config):
    address = escape(config["contact"])
    return f'<a href="mailto:{address}">{address}</a>' if address else "<b>[contact address to be added]</b>"


def stats_url(config):
    """Where visits are counted, or "" when counting is off."""
    code = config.get("stats", "")
    if code and not re.fullmatch(r"[a-z0-9][a-z0-9-]*", code):
        raise ValueError('"stats" in config.json must be a GoatCounter code, such as "example".')
    return f"https://{code}.goatcounter.com/count" if code else ""


def stats_note(config):
    if not stats_url(config):
        return ""
    return ('<h3 id="visitors">Visitors to this site</h3>\n'
            '<p>Visits are counted with <a href="https://www.goatcounter.com/privacy" rel="noopener noreferrer" '
            'target="_blank">GoatCounter</a>, to see how much the site is read. No cookies are used and nothing is '
            'stored in your browser for this. Your browser sends the page you opened and the site that linked to it. '
            'Like any web request, this also reveals your IP address and browser type. GoatCounter uses them to work '
            'out your country, browser and system and to recognise repeat visits for up to 8 hours, and says it does '
            'not store the IP address. It keeps totals, on servers in Finland and Germany. The legal basis is '
            'legitimate interest in knowing how the site is used (Article 6(1)(f) of the GDPR). To opt out, turn on '
            'Global Privacy Control in your browser, and the visit is not counted.</p>\n')


def fill(template, values, config, *scripts):
    """Put the values, the shared style and the scripts into a template."""
    script, url = "".join((HERE / name).read_text() for name in scripts), stats_url(config)
    if url:
        script += ((HERE / "visit.js").read_text().replace("SITE", json.dumps(config["site"]), 1)
                   .replace("${STATS_URL}", url))
    values = {**values, "script": script, "stats_note": stats_note(config),
              "stats_csp": f"connect-src {url}; " if url else "",
              "theme": (HERE / "theme.js").read_text(), "style": (HERE / "page.css").read_text()}
    for name in ("script", "theme"):
        values[name + "_hash"] = base64.b64encode(hashlib.sha256(values[name].encode()).digest()).decode()
    # One pass, so a value that happens to contain {{...}} is never filled in again.
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], (HERE / template).read_text())
