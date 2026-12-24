"""Render a Result as one self-contained HTML page."""
import base64
import collections
import hashlib
import json
import re
from html import escape
from pathlib import Path

from analyse import (BEHAVIOURS, GROUPS, INTRUSION, KNOWN_FILES, MAIL_PORTS, OTHER, PROXY, SERVICES,
                     UNAME, mask)

HERE = Path(__file__).parent
CSS_GROUP = ["g-intrusion", "g-proxy", "g-uname", "g-other"]
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,19}")
SAFE_BANNER = re.compile(r"SSH-[\d.]+-[A-Za-z][\w.+ -]{0,38}")
MAX_SOURCES, MAX_FILES = 200, 40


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


def table(head, rows, attrs=""):
    return (f'<div class="scroll"><table{attrs}><thead><tr>' + "".join(f"<th>{h}</th>" for h in head)
            + "</tr></thead><tbody>" + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>"
                                               for row in rows) + "</tbody></table></div>")


def axis_top(value):
    """The next round number that splits into four whole ticks."""
    step = 10 ** max(len(str(value)) - 2, 0)
    return next(step * f for f in (4, 8, 12, 16, 20, 24, 32, 40, 60, 80, 100) if step * f >= value)


def day_chart(v):
    r = v.r
    top = axis_top(max((sum(c) for c in v.per_day.values()), default=0))
    grid = "".join(f'<div class="tick" style="bottom:{25 * i}%"><span>{n(top * i // 4)}</span></div>'
                   for i in range(1, 5))
    cols, rows = [], []
    for i, day in enumerate(r.days):
        label = f"<span>{date(day)}</span>" if i % 5 == 4 else ""
        counts = v.per_day.get(str(day), [0, 0, 0, 0])
        if day not in r.present:
            cols.append(f'<div class="col gap" tabindex="0" data-tip="{date(day)}: no log">{label}</div>')
            rows.append([date(day)] + ["no log"] * 5)
            continue
        state = " (partial day)" if day in r.partial else ""
        tip = f"{date(day)}{state}: {plural(sum(counts), 'session')}, {n(counts[INTRUSION])} intrusion"
        # Intrusions sit on the baseline, so their trend can be read.
        parts = "".join(f'<i class="{CSS_GROUP[g]}" style="flex-grow:{counts[g]}"></i>'
                        for g in (OTHER, UNAME, PROXY, INTRUSION) if counts[g])
        cols.append(f'<div class="col" tabindex="0" data-tip="{tip}">'
                    f'<div class="stack" style="height:{100 * sum(counts) / top:.2f}%">{parts}</div>{label}</div>')
        rows.append([date(day) + state, n(sum(counts))] + [n(c) for c in counts])
    chart = f'<div class="plot">{grid}<div class="cols">{"".join(cols)}</div></div>'
    return chart, table(["Day (UTC)", "Sessions"] + GROUPS, rows)


def map_data(v):
    """Dots are places, not addresses: one dot can stand for many sources."""
    start = min(v.r.present, default=None)
    if not start:
        return {"src": [], "ev": [], "start": "", "hours": 24}
    cells, order = {}, []
    events = collections.Counter()
    for s in v.r.sessions.values():
        place = v.places.get(s.ip)
        if not place:
            continue
        if place not in cells:
            cells[place] = len(order)
            order.append([*place, 0, [0, 0, 0, 0]])
        cell, group = cells[place], top_group(s.behaviours())
        order[cell][3] += 1
        order[cell][4][group] += 1
        hour = (int(s.start[11:13]) + 24 * v.r.days.index(day_of(v, s)) - 24 * v.r.days.index(start))
        events[hour, cell, group] += 1
    # The colour is the most serious thing seen from that place.
    src = [[code, lat, lon, count, next(g for g in range(4) if groups[g])]
           for code, lat, lon, count, groups in order]
    return {"src": src, "ev": [[h, c, g, k] for (h, c, g), k in sorted(events.items())],
            "start": str(start), "hours": 24 * ((v.r.last_day - start).days + 1)}


def day_of(v, s):
    if not hasattr(v, "day_index"):
        v.day_index = {str(day): day for day in v.r.days}
    return v.day_index[s.start[:10]]


def cards(v):
    out = []
    ranked = sorted((t for t in v.tags if t not in ("login", "none", "command")),
                    key=lambda t: (BEHAVIOURS[t][1] != INTRUSION, -v.tags[t][0]))
    for tag in ranked:
        _, group, title, text = BEHAVIOURS[tag]
        count, ips = v.tags[tag]
        out.append(f'<article class="card {CSS_GROUP[group]}"><h3>{escape(title)}</h3>'
                   f'<p class="meta">{plural(len(ips), "address", "addresses")} · {plural(count, "session")}</p>'
                   f"<p>{escape(text)}</p></article>")
    return "".join(out) or '<p class="note">Nothing in this period.</p>'


def file_rows(r):
    rows = []
    for sha, (events, ips, days) in sorted(r.files.items(), key=lambda x: (-max(map(int_day, x[1][2])), -x[1][0])):
        what = KNOWN_FILES.get(sha, ("Not analysed",))[0]
        rows.append([f'<a class="hash" href="https://www.virustotal.com/gui/file/{sha}" rel="noopener noreferrer" '
                     f'target="_blank">{sha}</a>', what, n(events), n(len(ips)), f'<span class="date">{max(days)}</span>'])
    return rows[:MAX_FILES]


def int_day(day):
    return int(day.replace("-", ""))


def kql(v, mask_ips):
    r = v.r
    hashes = [sha for sha in sorted(r.files, key=lambda s: -r.files[s][0])
              if KNOWN_FILES.get(sha, ("", True))[1]][:MAX_FILES]
    parts = []
    if hashes:
        listed = ",\n    ".join(f'"{sha}"' for sha in hashes)
        parts.append(f"""// Files dropped on the honeypot
let HoneypotFiles = dynamic([
    {listed}]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 in (HoneypotFiles)
| project Timestamp, DeviceName, ActionType, FolderPath, SHA256""")
    parts.append("""// Changes to SSH keys on Linux devices
DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName =~ "authorized_keys"
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| project Timestamp, DeviceName, ActionType, FolderPath, InitiatingProcessAccountName, InitiatingProcessCommandLine""")
    if not mask_ips:
        logged_in = sorted({s.ip for s in r.sessions.values() if s.login}, key=lambda ip: -v.per_ip[ip])[:MAX_SOURCES]
        listed = ", ".join(f'"{ip}"' for ip in logged_in)
        parts.append(f"""// Network traffic involving addresses that logged in to the honeypot
let HoneypotIPs = dynamic([{listed}]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (HoneypotIPs)
| project Timestamp, DeviceName, ActionType, RemoteIP, LocalPort, RemotePort""")
    return "\n\n".join(parts)


def source_rows(v):
    rows = []
    for name, s in sorted(v.sources.items(), key=lambda x: (-x[1]["sessions"], x[0]))[:MAX_SOURCES]:
        tags = "".join(f'<span class="tag">{BEHAVIOURS[t][0]}</span> ' for t, _ in s["tags"].most_common(3))
        rows.append([f"<code>{name}</code>", n(len(s["ips"])), s["country"].most_common(1)[0][0] or "?",
                     n(s["sessions"]), n(s["logins"]), n(s["commands"]), n(s["forwards"]), n(len(s["days"])),
                     f'<span class="date">{s["last"]}</span>', tags])
    return rows


def render(r, places, config, findings=None, geo_date=""):
    mask_ips = config["mask_ips"]
    v = View(r, places, mask_ips)
    chart, chart_table = day_chart(v)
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
        port = port if isinstance(port, int) else -1
        ports[f"{port} · {SERVICES[port]}" if port in SERVICES else "Other ports"] += count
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
        "map_note": f"{n(located)} of {plural(len(r.ips), 'address', 'addresses')} located, "
                    f"in {plural(len(countries), 'country', 'countries')}.",
        "countries": table(["Country", "Addresses", "Sessions"], country_rows),
        "chart": chart, "chart_table": chart_table,
        "legend": "".join(f'<span><i class="{CSS_GROUP[g]}"></i>{GROUPS[g]}</span>' for g in range(4)),
        "cards": cards(v),
        "usernames": bars(shown_usernames(r), "attempts"),
        "logins": f"{n(r.accepted)} logins accepted, {n(r.rejected)} rejected, with "
                  f"{plural(len(r.passwords), 'different password')}.",
        "ports": bars(ports.most_common(10), "requests"),
        "banners": bars(banners.most_common(10), "sessions"),
        "hassh": table(["HASSH", "Sessions"], [[f"<code>{h}</code>", n(c)] for h, c in hassh]),
        "files": table(["SHA-256 (opens VirusTotal)", "What it is", "Events", "Addresses", "Last seen"], file_rows(r)),
        "file_count": n(len(r.files)),
        "source_word": "networks" if mask_ips else "addresses",
        "source_head": "Network" if mask_ips else "Address",
        "source_note": ("The last part of each address is hidden, so one row can stand for several addresses."
                        if mask_ips else "Many of these are likely compromised or rented hosts, and addresses "
                                         "change hands. Check age and context before blocking."),
        "source_shown": (f"The {MAX_SOURCES} busiest of {n(len(v.sources))}." if len(v.sources) > MAX_SOURCES
                         else f"All {n(len(v.sources))}, busiest first."),
        "sources": "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in source_rows(v)),
        "kql": escape(kql(v, mask_ips)),
        "masking": ("Published addresses are shortened to their network."
                    if mask_ips else "Source addresses are published in full so that defenders can use them."),
        "contact": (f'<a href="mailto:{escape(config["contact"])}">{escape(config["contact"])}</a>'
                    if config["contact"] else "<b>[contact address to be added]</b>"),
        "geo": f" ({escape(geo_date)} edition)" if geo_date else "",
        "data": json.dumps({"land": json.loads((HERE / "land.json").read_text()), **map_data(v),
                            "end": str(r.last_day)}, separators=(",", ":")).replace("<", "\\u003c"),
        "script": (HERE / "page.js").read_text(),
        "style": (HERE / "page.css").read_text(),
    }
    values["script_hash"] = base64.b64encode(hashlib.sha256(values["script"].encode()).digest()).decode()
    # One pass, so a value that happens to contain {{...}} is never filled in again.
    return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], (HERE / "template.html").read_text())
