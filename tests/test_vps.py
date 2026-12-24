"""The transfer script, run against a stand-in for `docker` and a local git remote."""
import datetime as dt
import gzip
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "vps" / "delear_logs.py"
DOCKER = """#!{python}
import os, sys, tarfile
if sys.argv[1] == "inspect":
    logs = os.environ["FAKE_LOGS"]
    print(__import__("json").dumps([{{"Destination": "/cowrie/cowrie-git/var", "Source": logs + "/var"}}]))
    sys.exit(0)
name = sys.argv[2].rsplit("/", 1)[1]
path = os.path.join(os.environ["FAKE_LOGS"], name)
if not os.path.exists(path):
    sys.exit("Error response from daemon: Could not find the file " + name + " in container cowrie")
if os.environ.get("CUT") == name:
    info = tarfile.TarInfo(name); info.size = os.path.getsize(path) + 9999
    sys.stdout.buffer.write(info.tobuf()); sys.stdout.buffer.write(open(path, "rb").read())
    sys.exit("write too long")
tar = tarfile.open(fileobj=sys.stdout.buffer, mode="w|"); tar.add(path, name); tar.close()
"""


def event(stamp, kind="cowrie.session.connect", **extra):
    return json.dumps({"eventid": kind, "timestamp": stamp, "session": "s", **extra}) + "\n"


@pytest.fixture
def vps(tmp_path):
    (tmp_path / "bin").mkdir()
    docker = tmp_path / "bin" / "docker"
    docker.write_text(DOCKER.format(python=sys.executable))
    ip = tmp_path / "bin" / "ip"
    ip.write_text('#!/bin/sh\necho \'[{"ifname":"eth0","addr_info":[{"local":"198.51.100.7"}]},'
                  '{"ifname":"docker0","addr_info":[{"local":"172.17.0.1"}]}]\'\n')
    docker.chmod(0o755), ip.chmod(0o755)
    logs = tmp_path / "cowrie"
    logs.mkdir()
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", remote], check=True)
    (tmp_path / "config.json").write_text(json.dumps({"repo": str(remote), "keep_days": 3}))

    def run(today, ok=True, **env):
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--config", tmp_path / "config.json",
             "--repo-dir", tmp_path / "work", "--today", today],
            env={**os.environ, "PATH": f"{tmp_path}/bin:{os.environ['PATH']}",
                 "FAKE_LOGS": str(logs), **env}, capture_output=True, text=True)
        assert (proc.returncode == 0) == ok, proc.stdout + proc.stderr
        return proc

    def remote_git(*args):
        return subprocess.run(["git", "-C", remote, *args], check=True, capture_output=True).stdout

    return logs, run, remote_git


def test_days_cleaning_and_rolling_window(vps):
    logs, run, remote_git = vps
    (logs / "cowrie.json.2026-01-01").write_text(
        event("2026-01-01T10:00:00Z")
        + event("2026-01-01T11:00:00Z", "cowrie.direct-tcpip.data", data="SECRET", message="SECRET", dst_port=25)
        + "not json 2026-01-01\n")
    # No event since midnight, so Cowrie has not rotated the live file yet.
    (logs / "cowrie.json").write_text(event("2026-01-02T10:00:00Z") + event("2026-01-03T00:00:01Z"))
    run("2026-01-03")

    names = remote_git("ls-tree", "--name-only", "main").decode().split()
    assert names == ["README.md", "cowrie-2026-01-01.json.gz", "cowrie-2026-01-02.json.gz", "manifest.json"]
    first = gzip.decompress(remote_git("show", "main:cowrie-2026-01-01.json.gz")).decode()
    assert "SECRET" not in first and '"dst_port":25' in first and first.count("\n") == 2
    manifest = json.loads(remote_git("show", "main:manifest.json"))
    assert manifest["days"]["2026-01-02"]["events"] == 1
    assert "198.51.100.7" in manifest["never_publish"] and "172.17.0.1" not in manifest["never_publish"]

    (logs / "cowrie.json").rename(logs / "cowrie.json.2026-01-04")
    (logs / "cowrie.json.2026-01-04").write_text(event("2026-01-04T10:00:00Z"))
    run("2026-01-05")
    names = remote_git("ls-tree", "--name-only", "main").decode().split()
    assert "cowrie-2026-01-01.json.gz" not in names and "cowrie-2026-01-04.json.gz" in names
    assert remote_git("rev-list", "--count", "main").strip() == b"1"


def test_missing_day_is_reported(vps):
    logs, run, _ = vps
    (logs / "cowrie.json").write_text(event("2026-01-01T10:00:00Z"))
    assert "No events found for 2026-01-02" in run("2026-01-03", ok=False).stdout


def test_cut_off_copy(vps):
    logs, run, _ = vps
    (logs / "cowrie.json.2026-01-02").write_text(event("2026-01-02T10:00:00Z"))
    (logs / "cowrie.json").write_text(event("2026-01-03T10:00:00Z"))
    assert "Could not read" in run("2026-01-03", ok=False, CUT="cowrie.json.2026-01-02").stderr
    run("2026-01-03", CUT="cowrie.json")


def test_pruning_is_opt_in(vps, tmp_path):
    logs, run, _ = vps
    (logs / "cowrie.json.2026-01-05").write_text(event("2026-01-05T10:00:00Z"))
    volume = logs / "var" / "log" / "cowrie"
    volume.mkdir(parents=True)
    names = ["cowrie.json", "cowrie.json.2026-01-02", "cowrie.json.2026-01-03", "cowrie.log.2026-01-01"]
    for name in names:
        (volume / name).write_text("x")
    tty = logs / "var" / "lib" / "cowrie" / "tty"
    tty.mkdir(parents=True)
    for name, day in (("old", "2026-01-02"), ("new", "2026-01-03")):
        (tty / name).write_text("x")
        stamp = dt.datetime.fromisoformat(day + "T12:00:00+00:00").timestamp()
        os.utime(tty / name, (stamp, stamp))
    run("2026-01-06")
    assert sorted(p.name for p in volume.iterdir()) == names and len(list(tty.iterdir())) == 2
    config = tmp_path / "config.json"
    config.write_text(json.dumps({**json.loads(config.read_text()), "prune_cowrie": True}))
    assert "Deleted 3 Cowrie files from before 2026-01-03" in run("2026-01-06").stdout
    assert sorted(p.name for p in volume.iterdir()) == ["cowrie.json", "cowrie.json.2026-01-03"]
    assert [p.name for p in tty.iterdir()] == ["new"]


@pytest.mark.parametrize("local, remote", [("sha1", "sha256"), ("sha256", "sha1")])
def test_object_format_follows_the_remote(vps, tmp_path, local, remote):
    logs, run, remote_git = vps
    (logs / "cowrie.json.2026-01-02").write_text(event("2026-01-02T10:00:00Z"))
    subprocess.run(["git", "init", "-q", "-b", "main", f"--object-format={local}", tmp_path / "work"], check=True)
    shutil.rmtree(tmp_path / "remote.git")
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", f"--object-format={remote}",
                    tmp_path / "remote.git"], check=True)
    run("2026-01-03")
    assert b"cowrie-2026-01-02.json.gz" in remote_git("ls-tree", "--name-only", "main")
    run("2026-01-03")
