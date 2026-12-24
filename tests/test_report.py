"""The page builder and its safety check, on invented logs with documentation addresses."""
import datetime as dt
import gzip
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "report"))
import analyse  # noqa: E402
import check  # noqa: E402
import page  # noqa: E402

DAY = dt.date(2026, 1, 30)
CONFIG = {"window_days": 30, "mask_ips": True, "live": False, "contact": "", "site": "delear.dev"}
PLACES = {"192.0.2.10": ("NL", 52, 5), "192.0.2.11": ("NL", 52, 5), "198.51.100.20": ("JP", 36, 140)}


def session(sid, ip, day=DAY, user="root", password="hunter2222", commands=(), forwards=0, banner="SSH-2.0-Go"):
    def e(kind, **extra):
        return {"eventid": f"cowrie.{kind}", "session": sid, "src_ip": ip, "protocol": "ssh",
                "timestamp": f"{day}T10:00:00.000000Z", **extra}
    return ([e("session.connect"), e("client.version", version=banner),
             e("login.success", username=user, password=password)]
            + [e("command.input", input=c) for c in commands]
            + [e("direct-tcpip.request", dst_ip="203.0.113.99", dst_port=25) for _ in range(forwards)])


@pytest.fixture
def result(tmp_path):
    events = {
        DAY: session("a", "192.0.2.10", commands=["uname -a"])
        + session("b", "192.0.2.11", commands=["cat /proc/cpuinfo", "echo x >> ~/.ssh/authorized_keys"])
        + session("c", "198.51.100.20", forwards=3, banner="<script>alert(1)</script>")
        + session("d", "198.51.100.20", user="john.smith", password="{{data}}"),
        DAY - dt.timedelta(days=2): session("e", "192.0.2.10", DAY - dt.timedelta(days=2)),
        DAY - dt.timedelta(days=30): session("old", "192.0.2.77", DAY - dt.timedelta(days=30)),
    }
    for day, items in events.items():
        with gzip.open(tmp_path / f"cowrie-{day}.json.gz", "wt") as f:
            f.writelines(json.dumps(e) + "\n" for e in items)
    (tmp_path / "manifest.json").write_text(json.dumps({"never_publish": ["203.0.113.5", "vps-host"]}))
    return analyse.read(tmp_path, DAY, 30)


def verdict(r, findings=None, **config):
    config = {**CONFIG, **config}
    html = page.render(r, PLACES, config, findings)
    empty = page.render(analyse.Result(DAY, 30), {}, config)
    return html, check.problems(html, empty, r, config["mask_ips"], [u for u, _ in page.shown_usernames(r)],
                                analyse.own_words())


def test_counts(result):
    v = page.View(result, PLACES, True)
    assert v.count == 5 and len(result.present) == 2
    assert v.totals == [1, 1, 1, 2]
    assert v.sum_forwards == 3
    assert v.sources["192.0.2.x"]["sessions"] == 3 and len(v.sources["192.0.2.x"]["ips"]) == 2
    data = page.map_data(v)
    assert sum(e[3] for e in data["ev"]) == 5 and data["hours"] == 72


def test_masked_page_is_clean(result):
    html, found = verdict(result)
    assert found == []
    assert "192.0.2.x" in html and "192.0.2.10" not in html
    for private in ("hunter2222", "john.smith", "203.0.113.99", "alert(1)", "/proc/cpuinfo"):
        assert private not in html
    assert "Unusual banner" in html and "28 Jan" in html


def test_full_addresses_are_one_switch(result):
    html, found = verdict(result, mask_ips=False)
    assert found == [] and "192.0.2.10" in html and "HoneypotIPs" in html


@pytest.mark.parametrize("text, problem", [
    ("They used hunter2222 a lot.", "password"),
    ("They ran cat /proc/cpuinfo first.", "raw command"),
    ("Seen from 192.0.2.10 today.", "full IP address"),
    ("Aimed at 2001:db8::1 today.", "full IP address"),
    ("The server 203.0.113.5 was hit.", "honeypot server"),
    ("The server (vps-host) was hit.", "honeypot server"),
])
def test_leaks_are_refused(result, text, problem):
    _, found = verdict(result, [("Finding.", text)])
    assert any(problem in f for f in found)


def test_server_address_is_refused_even_with_full_addresses(result):
    result.ips.add("203.0.113.5")
    _, found = verdict(result, [("Finding.", "203.0.113.5")], mask_ips=False)
    assert found


def test_findings_are_escaped(result):
    html, found = verdict(result, [("<script>x()</script>", "{{data}}")])
    assert "<script>x()" not in html and html.count('id="data"') == 1


@pytest.mark.parametrize("value", [0, 1, 7, 99, 100, 101, 2012, 45321])
def test_axis(value):
    top = page.axis_top(value)
    assert top >= value and top % 4 == 0


def test_own_words_may_equal_a_password(result):
    result.passwords |= {"public", "monetise"}
    assert verdict(result)[1] == []
    assert verdict(result, [("Finding.", "The word monetise1 is new.")])[1] == []
    result.passwords.add("monetise1")
    assert verdict(result, [("Finding.", "The word monetise1 is new.")])[1]


def test_echo_is_a_quick_check():
    assert analyse.QUICK_CHECK.fullmatch("echo word") and not analyse.QUICK_CHECK.fullmatch("echo x > file")
