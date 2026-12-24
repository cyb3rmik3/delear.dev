"""Make attacker-written text safe to print, and keep the server's address out of it."""
import ipaddress
import re

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
EMAIL = re.compile(r"[\w.+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
# Names and markers that a script makes up for each run, so repeats of one command look different.
RANDOM = [(re.compile(r"[0-9a-f]{32}(?![0-9a-f])"), "<random>"),
          (re.compile(r"(?<![A-Za-z0-9+=])(?=[a-z]*\d)(?=\d*[a-z])[0-9a-z]{20,31}(?![A-Za-z0-9+/=])"), "<random>"),
          (re.compile(r"\$\(\(\d+\*\d+\+\d+\)\)"), "$((<random>))")]


def same_command(text):
    """One text for all runs of a command that differ only in made-up names."""
    for rule, name in RANDOM:
        text = rule.sub(name, text)
    return text


def server_pattern(never_publish):
    """Matches the server's names and addresses, also when written in a roundabout way.

    An attacker knows which address they reached. They could type it on purpose, so that
    this page gives the honeypot away.
    """
    rules = []
    for value in never_publish:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            rules.append(rf"(?<![\w-]){re.escape(value)}(?![\w-])")
            continue
        if ip.version == 4:
            octets = value.split(".")
            for order in (octets, octets[::-1]):
                rules.append(r"(?<!\d)" + r"\D{1,3}0*".join(order) + r"(?!\d)")
                rules.append("".join(rf"(?:0x|\\x|%)?{int(o):02x}[ :.-]?" for o in order))
            rules.append(rf"(?<!\d){int(ip)}(?!\d)")
        else:
            rules += [re.escape(value), re.escape(ip.compressed), re.escape(ip.exploded)]
    return re.compile("|".join(rules), re.IGNORECASE) if rules else None


def is_one_of(written, ips):
    try:
        return str(ipaddress.ip_address(written)) in ips
    except ValueError:
        return False


def has_source(text, ips):
    """Whether one of the attackers' own addresses appears in a text."""
    return any(is_one_of(match[0], ips) for rule in (IPV4, IPV6) for match in rule.finditer(text))


class Cleaner:
    def __init__(self, never_publish, hidden_ips, mask):
        self.server, self.ips, self.mask = server_pattern(never_publish), hidden_ips, mask

    def __call__(self, text, limit=400):
        if self.server:
            text = self.server.sub("[server]", text)
        for rule in (IPV4, IPV6):
            text = rule.sub(lambda m: self.mask(m[0]) if is_one_of(m[0], self.ips) else m[0], text)
        text = EMAIL.sub("[e-mail]", text)
        # Links must not work, and must not make browsers or scanners flag this page.
        text = re.sub(r"\bhttp(s?)://", r"hxxp\1://", text, flags=re.IGNORECASE)
        # Invisible and direction-changing characters can disguise what is on the page.
        text = "".join(c if c.isprintable() or c == "\n" else "\ufffd" for c in text)
        return text if len(text) <= limit else text[:limit] + " […]"
