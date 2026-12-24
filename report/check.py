"""Refuse a page that contains anything that must stay private.

The page is compared with an empty page made from the same template. Words of
the template itself are fine; anything else must not match a password, a
command, the VPS address or a full source address found in the logs.
"""
import ipaddress
import json
import re
from html.parser import HTMLParser

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
WORD = re.compile(r"\S+")
EDGE = "\"'`.,:;()[]{}<>"
MIN_PASSWORD, MIN_COMMAND = 6, 12


class Text(HTMLParser):
    """Everything a reader can see or find in the source, except code and styles."""

    def __init__(self):
        super().__init__()
        self.parts, self.code, self.kind = [], [], None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style"):
            self.kind = "json" if attrs.get("type") == "application/json" else "code"
        self.parts += [value for name, value in attrs.items() if value and name not in ("style", "class")]

    def handle_endtag(self, tag):
        self.kind = None

    def handle_comment(self, data):
        self.parts.append(data)

    def handle_data(self, data):
        if self.kind == "code":
            self.code.append(data)
        elif self.kind == "json":
            self.walk(json.loads(data))
        else:
            self.parts.append(data)

    def walk(self, value):
        if isinstance(value, str):
            self.parts.append(value)
        elif isinstance(value, dict):
            for key, item in value.items():
                self.parts.append(key)
                self.walk(item)
        elif isinstance(value, list):
            for item in value:
                self.walk(item)


def parse(html):
    text = Text()
    text.feed(html)
    text.close()
    return " ".join(" ".join(text.parts).split()), text.code


def words(text):
    return {w for raw in WORD.findall(text) for w in (raw, raw.strip(EDGE))}


def problems(html, empty_html, r, mask_ips, shown_usernames, own_text=""):
    """Return what is wrong, without repeating the private value itself.

    own_text is text the builder itself can add, which an empty page does not show.
    """
    text, code = parse(html)
    base, base_code = parse(empty_html)
    found = []
    if code != base_code:
        found.append("the page contains code that is not in the template")

    fresh = words(text) - words(base) - words(own_text)
    fresh = {w for w in fresh if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", w)} - set(shown_usernames)

    for secret in r.never_publish:
        try:
            ipaddress.ip_address(secret)
            hit = secret in html
        except ValueError:
            hit = secret in fresh
        if hit:
            found.append("the page contains the address or name of the honeypot server")

    if any(len(p) >= MIN_PASSWORD and (p in fresh or (" " in p and " ".join(p.split()) in text and p not in base))
           for p in r.passwords):
        found.append("the page contains a password from the logs")

    for command in r.commands:
        for line in {command, *command.splitlines()}:
            line = " ".join(line.split())
            if len(line) >= MIN_COMMAND and line in text and line not in base:
                found.append("the page contains a raw command from the logs")
                break
        else:
            continue
        break

    allowed = set() if mask_ips else r.ips
    for candidate in set(IPV4.findall(html)) | {w for w in fresh if w.count(":") >= 2}:
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if candidate not in allowed:
            found.append("the page contains a full IP address that is not allowed there")
            break
    return found
