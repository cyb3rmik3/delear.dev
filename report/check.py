"""Refuse a page that gives away the honeypot, shows hidden addresses or carries foreign code."""
import json
from html.parser import HTMLParser

from clean import has_source, server_pattern


class Text(HTMLParser):
    """Everything a reader can see or find in the source, with code kept apart."""

    def __init__(self):
        super().__init__()
        self.parts, self.code, self.kind = [], [], None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style"):
            self.kind = "json" if attrs.get("type") == "application/json" else "code"
        for name, value in attrs.items():
            if name.startswith("on"):
                self.code.append(f"{name}={value}")
            elif value and name not in ("style", "class"):
                self.parts.append(value)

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
    return text


def problems(html, empty_html, r, mask_ips):
    """Return what is wrong, without repeating the private value itself."""
    page, found = parse(html), []
    if page.code != parse(empty_html).code:
        found.append("the page contains code that is not in the template")
    server = server_pattern(r.never_publish)
    if any(value in html for value in r.never_publish) or (server and any(map(server.search, page.parts))):
        found.append("the page contains the address or name of the honeypot server")
    if mask_ips and any(has_source(part, r.ips) for part in page.parts):
        found.append("the page contains a full source address")
    return found
