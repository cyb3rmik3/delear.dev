"""Turn stored Cowrie days into numbers. Log text is attacker-written: only count it."""
import collections
import datetime as dt
import gzip
import ipaddress
import json
import re

INTRUSION, PROXY, CHECK, OTHER = range(4)
GROUPS = ["Intrusion activity", "Proxy attempts", "Quick checks", "Other"]

# key: (label, group, title, text). Everything printed about a behaviour is written here.
BEHAVIOURS = {
    "outlaw": ("Outlaw / Dota key", INTRUSION, "Outlaw / Dota SSH backdoor",
               "Replaces the account's SSH keys with one well-known public key. Vendors link this key to the "
               "Outlaw (Dota) cryptomining botnet. The original keys are lost in the process."),
    "sshkey": ("SSH key planted", INTRUSION, "SSH keys planted",
               "Writes to authorized_keys so the attacker can return after the password is changed."),
    "upload": ("Upload and run", INTRUSION, "Files uploaded",
               "Copies a file onto the server over the SSH session, usually to run it and delete it again."),
    "download": ("Download and run", INTRUSION, "Files fetched from the internet",
                 "Uses a download tool to pull a script or program from another server."),
    "hunting": ("Telegram and SMS hunting", INTRUSION, "Hunting for Telegram sessions and SMS modems",
                "Looks for Telegram Desktop session data and GSM modem or SMS gateway files. "
                "This points to account takeover and SMS abuse."),
    "miner": ("Miner check", INTRUSION, "Looking for or starting cryptominers",
              "Searches for running miners, or mentions known mining software or pools."),
    "password": ("Password change", INTRUSION, "Changing the account password",
                 "Sets a new password, which locks out other attackers as well as the owner."),
    "profiling": ("Host profiling", INTRUSION, "Host profiling",
                  "Collects processor, graphics card, memory and uptime details. This suggests a search for "
                  "computing power to monetise (assessment)."),
    "proxy": ("Proxy attempt", PROXY, "Using the server as a proxy",
              "Asks for SSH port forwarding after login, often without opening a shell. A real server would "
              "relay this traffic under its own address. The honeypot discards it."),
    "check": ("Quick check", CHECK, 'Mass "is it alive?" checking',
              "Logs in, asks for the system name or echoes one word, and leaves. Probably builds a list "
              "of working credentials for later use."),
    "command": ("Other commands", OTHER, "Other commands",
                "Commands that match none of the groups on this page."),
    "login": ("Login only", OTHER, "Login only", "Gets in and does nothing else."),
    "none": ("No login", OTHER, "No login", "Connects but never gets past the login."),
}

RULES = [(key, re.compile(rule)) for key, rule in {
    "outlaw": r"mdrfckr",
    "sshkey": r"authorized_keys|chattr\b.*\.ssh",
    "upload": r"^\s*scp\s+-\S*t",
    "download": r"\b(wget|curl|tftp|ftpget)\b",
    "hunting": r"TelegramDesktop|D877F783D5D3EF8C|ttyGSM|smsd|qmux",
    "miner": r"[Mm]\]?iner\b|xmrig|stratum\+|nicehash|c3pool",
    "password": r"\bchpasswd\b|(^|[;&|]\s*)passwd\b",
    "profiling": r"check_[0-9a-f]{32}|\b(nproc|lscpu|lspci|nvidia-smi)\b|/proc/(cpuinfo|meminfo|loadavg|uptime)",
}.items()]
QUICK_CHECK = re.compile(r"\s*(/bin/(\./)?|/usr/bin/)?(uname(\s+-[a-z]+)*|echo\s+[\w-]+)\s*")

SERVICES = {22: "SSH", 25: "SMTP (mail)", 53: "DNS", 80: "HTTP", 110: "POP3 (mail)", 143: "IMAP (mail)",
            443: "HTTPS / TLS", 465: "SMTPS (mail)", 587: "Mail submission", 993: "IMAPS (mail)",
            995: "POP3S (mail)", 3389: "Remote Desktop", 8080: "HTTP (alternative)"}
MAIL_PORTS = {25, 110, 143, 465, 587, 993, 995}

# sha256: (what it is, is it worth hunting for)
KNOWN_FILES = {
    "af77b643964afd794460d28ab8a11b0ec8790cd5463abfde126613a4f3bccd32":
        ("Harmless two-line test script used during profiling", False),
    "a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2":
        ("SSH key file with the Outlaw / Dota key", True),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": ("Empty file", False),
}


def mask(ip):
    """192.0.2.77 -> 192.0.2.x, 2001:db8:1:2::3 -> 2001:db8:1:x"""
    if ":" in ip:
        return ":".join(ipaddress.ip_address(ip).exploded.split(":")[:3]) + ":x"
    return ip.rsplit(".", 1)[0] + ".x"


class Session:
    __slots__ = ("ip", "start", "telnet", "login", "commands", "forwards", "tags", "plain",
                 "connected")

    def __init__(self, ip, start, telnet):
        self.ip, self.start, self.telnet = ip, start, telnet
        self.login, self.commands, self.forwards = False, 0, 0
        self.tags, self.plain, self.connected = set(), 0, False

    def behaviours(self):
        tags = set(self.tags)
        if "outlaw" in tags:
            tags.discard("sshkey")
        if self.forwards:
            tags.add("proxy")
        if tags:
            return tags
        if self.commands:
            return {"check"} if self.plain == self.commands else {"command"}
        return {"login" if self.login else "none"}


class Result:
    """Counts for the page, plus the raw values the safety check must keep off it."""

    def __init__(self, last_day, window_days):
        self.last_day = last_day
        self.days = [last_day - dt.timedelta(days=n) for n in range(window_days - 1, -1, -1)]
        self.present, self.partial = set(), set()
        self.sessions = {}
        self.accepted = self.rejected = 0
        self.usernames = collections.defaultdict(lambda: [0, set()])
        self.passwords, self.commands, self.ips = set(), collections.Counter(), set()
        self.command_ips = collections.defaultdict(set)
        self.ports = collections.defaultdict(lambda: [0, set()])
        self.banners, self.hassh = collections.Counter(), collections.Counter()
        self.files = collections.defaultdict(lambda: [0, set(), set()])
        self.never_publish = []


def own_words():
    """Text on the page that this file wrote, whatever is in the logs."""
    return " ".join([*(part for b in BEHAVIOURS.values() for part in b if isinstance(part, str)),
                     *SERVICES.values(), *(what for what, _ in KNOWN_FILES.values())])


def scalar(value):
    return value if isinstance(value, str) else "" if value is None else str(value)


def read(logs, last_day, window_days):
    r = Result(last_day, window_days)
    manifest = logs / "manifest.json"
    if manifest.exists():
        r.never_publish = json.loads(manifest.read_text()).get("never_publish", [])
    for day in r.days:
        path = logs / f"cowrie-{day}.json.gz"
        if not path.exists():
            continue
        first = last = None
        with gzip.open(path, "rb") as lines:
            for line in lines:
                e = json.loads(line)
                stamp = e["timestamp"]
                first, last = first or stamp, stamp
                add(r, e, stamp)
        if first:
            r.present.add(day)
            if first[11:13] > "02" or last[11:13] < "21":
                r.partial.add(day)
    # A session that began before the window has no connect event in it.
    r.sessions = {sid: s for sid, s in r.sessions.items() if s.connected}
    return r


def add(r, e, stamp):
    kind, sid = e["eventid"], e.get("session")
    ip = e.get("src_ip")
    if not sid or not ip:
        return
    s = r.sessions.get(sid)
    if s is None:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return
        s = r.sessions[sid] = Session(ip, stamp, e.get("protocol") == "telnet")
        r.ips.add(ip)

    if kind == "cowrie.session.connect":
        s.connected = True
    elif kind in ("cowrie.login.success", "cowrie.login.failed"):
        user, password = scalar(e.get("username")), scalar(e.get("password"))
        if kind.endswith("success"):
            r.accepted += 1
            s.login = True
        else:
            r.rejected += 1
        count = r.usernames[user]
        count[0] += 1
        count[1].add(s.ip)
        if password:
            r.passwords.add(password)
    elif kind == "cowrie.command.input":
        text = scalar(e.get("input"))
        s.commands += 1
        r.commands[text] += 1
        r.command_ips[text].add(s.ip)
        if QUICK_CHECK.fullmatch(text):
            s.plain += 1
        s.tags.update(tag for tag, rule in RULES if rule.search(text))
    elif kind == "cowrie.direct-tcpip.request":
        s.forwards += 1
        port = r.ports[e.get("dst_port")]
        port[0] += 1
        port[1].add(s.ip)
    elif kind == "cowrie.client.version":
        r.banners[scalar(e.get("version"))] += 1
    elif kind == "cowrie.client.kex":
        r.hassh[scalar(e.get("hassh"))] += 1
    elif kind in ("cowrie.session.file_upload", "cowrie.session.file_download"):
        if kind.endswith("upload"):
            s.tags.add("upload")
        sha = scalar(e.get("shasum"))
        if re.fullmatch(r"[0-9a-f]{64}", sha):
            f = r.files[sha]
            f[0] += 1
            f[1].add(s.ip)
            f[2].add(stamp[:10])


def locate(ips, databases):
    """{ip: (country code, rounded latitude, rounded longitude)} for the addresses found."""
    if not databases:
        return {}
    import maxminddb
    readers = {}
    for path in databases:
        reader = maxminddb.open_database(str(path))
        readers[4 if "ipv4" in path.name else 6] = reader
    places = {}
    for ip in ips:
        reader = readers.get(ipaddress.ip_address(ip).version)
        hit = reader.get(ip) if reader else None
        if hit and hit.get("country_code"):
            places[ip] = (hit["country_code"], round(hit["latitude"]), round(hit["longitude"]))
    return places
