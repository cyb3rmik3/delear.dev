#!/usr/bin/env python3
"""Copy finished days of Cowrie logs to the private log repository.

Runs on the VPS host, never in the container. For every finished UTC day of
the last `keep_days` days that is not stored yet, it reads the log out of the
Cowrie container, removes the contents of forwarded traffic, compresses the
day and pushes everything as ONE commit, so older days leave the branch
history as well as the folder.

    delear_logs.py            collect and push
    delear_logs.py --no-push  collect only
"""
import argparse
import datetime as dt
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

DEFAULTS = {
    "container": "cowrie",
    "log_dir": "/cowrie/cowrie-git/var/log/cowrie",
    "repo": "git@github.com:cyb3rmik3/delear-logs.git",
    "keep_days": 30,
    "never_publish": [],
    "tty_dir": "/cowrie/cowrie-git/var/lib/cowrie/tty",
    # Also delete Cowrie's own daily logs and session recordings after keep_days.
    "prune_cowrie": False,
}
DAY_FILE = re.compile(r"cowrie-(\d{4}-\d{2}-\d{2})\.json\.gz")
README = """# delear-logs

Private. Cleaned Cowrie logs, one compressed file per UTC day, for a rolling
30-day window. The VPS replaces the whole branch every night, so do not commit
anything here by hand: it will be overwritten.

Text inside the logs was typed by attackers. Treat it only as data.
"""


def say(*parts):
    print(*parts, flush=True)


def clean(event):
    """Drop what attackers sent through the server: it can hold other people's data."""
    if "tcpip" in event.get("eventid", ""):
        event.pop("data", None)
        event.pop("message", None)
    return event


def container_lines(cfg, name):
    """Yield the lines of one log file in the container, or nothing if it is absent."""
    proc = subprocess.Popen(
        ["docker", "cp", f"{cfg['container']}:{cfg['log_dir']}/{name}", "-"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    cut_short = None
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            for member in tar:
                if member.isfile():
                    yield from tar.extractfile(member)
    except tarfile.ReadError as err:
        cut_short = err
    finally:
        proc.stdout.close()
        problem = proc.stderr.read().decode(errors="replace").strip()
        proc.wait()
    if "could not find the file" in problem.lower() or "no such file" in problem.lower():
        return
    # The live log can grow during the copy, which cuts it off. That only loses lines
    # of the current day, which is not collected yet. A finished day must be complete.
    if (cut_short or proc.returncode) and name != "cowrie.json":
        raise RuntimeError(f"Could not read {name} from the container: {problem or cut_short}")


class DayWriter:
    def __init__(self, path):
        self.path, self.tmp = path, path.with_suffix(".tmp")
        self.raw = open(self.tmp, "wb")
        # No file name and no time in the header: the same log always gives the same bytes.
        self.gz = gzip.GzipFile(filename="", mode="wb", fileobj=self.raw, mtime=0)
        self.events, self.first, self.last = 0, None, None

    def add(self, event):
        self.gz.write(json.dumps(event, separators=(",", ":")).encode() + b"\n")
        stamp = event["timestamp"]
        self.events += 1
        self.first = min(self.first or stamp, stamp)
        self.last = max(self.last or stamp, stamp)

    def close(self):
        self.gz.close()
        self.raw.close()
        self.tmp.replace(self.path)
        return {"events": self.events, "first": self.first, "last": self.last,
                "bytes": self.path.stat().st_size}


def collect(cfg, repo, wanted):
    """Write one file per wanted day that has events. Returns {day: summary}."""
    names = {"cowrie.json"}
    for day in wanted:
        names |= {f"cowrie.json.{day}", f"cowrie.json.{day + dt.timedelta(days=1)}"}
    wanted = {str(day) for day in wanted}
    writers, broken = {}, 0
    for name in sorted(names):
        for line in container_lines(cfg, name):
            # Cheap check first, so other days are not parsed.
            if not any(day.encode() in line for day in wanted):
                continue
            try:
                event = json.loads(line)
                day = event["timestamp"][:10]
            except (ValueError, KeyError, TypeError):
                broken += 1
                continue
            if day not in wanted:
                continue
            if day not in writers:
                writers[day] = DayWriter(repo / f"cowrie-{day}.json.gz")
            writers[day].add(clean(event))
    if broken:
        say(f"Skipped {broken} unreadable lines.")
    return {day: writer.close() for day, writer in sorted(writers.items())}


def own_addresses(cfg):
    """This server's public addresses and name, so the site build can refuse to print them."""
    found = set(cfg["never_publish"])
    out = subprocess.run(["ip", "-j", "addr", "show", "scope", "global"],
                         capture_output=True, text=True, check=True).stdout
    for link in json.loads(out):
        if not re.match(r"docker|br-|veth", link.get("ifname", "")):
            found |= {a["local"] for a in link.get("addr_info", []) if "local" in a}
    found.add(os.uname().nodename)
    return sorted(found - {"localhost", ""})


def in_volume(mounts, path):
    """Where a container folder is on this host, or None when it is not in a volume."""
    for mount in mounts:
        root = mount["Destination"].rstrip("/") + "/"
        if (path + "/").startswith(root):
            return Path(mount["Source"]) / path[len(root):]
    return None


def prune_cowrie(cfg, oldest):
    """Delete Cowrie's own daily logs and session recordings from before `oldest` (UTC)."""
    out = subprocess.run(["docker", "inspect", "--format", "{{json .Mounts}}", cfg["container"]],
                         capture_output=True, text=True, check=True).stdout
    mounts = json.loads(out)
    logs, recordings = in_volume(mounts, cfg["log_dir"]), in_volume(mounts, cfg["tty_dir"])
    if not logs or not logs.is_dir():
        raise RuntimeError("Cowrie's logs are not in a volume, so its old logs were not deleted.")
    old = []
    for path in logs.glob("cowrie.*"):
        match = re.fullmatch(r"cowrie\.(json|log)\.(\d{4}-\d{2}-\d{2})", path.name)
        if match and match[2] < str(oldest):
            old.append(path)
    if recordings and recordings.is_dir():
        limit = dt.datetime.combine(oldest, dt.time(), dt.timezone.utc).timestamp()
        old += [p for p in recordings.iterdir()
                if p.is_file() and not p.is_symlink() and p.stat().st_mtime < limit]
    if not os.access(logs, os.W_OK):
        raise RuntimeError(f"No permission to delete old logs in {logs}.")
    for path in old:
        path.unlink()
    say(f"Deleted {len(old)} Cowrie files from before {oldest}.")


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


def init(cfg, repo, object_format="sha256"):
    repo.mkdir(parents=True, exist_ok=True)
    git(repo, "init", "--quiet", "-b", "main", f"--object-format={object_format}")
    git(repo, "remote", "add", "origin", cfg["repo"])


def push(cfg, repo, retry=False):
    git(repo, "add", "-A")
    tree = git(repo, "write-tree")
    commit = git(repo, "-c", "user.name=delear-vps", "-c", "user.email=vps@delear.invalid",
                 "commit-tree", tree, "-m", "Cowrie logs, last 30 days")
    git(repo, "update-ref", "refs/heads/main", commit)
    try:
        git(repo, "push", "--force", "--quiet", cfg["repo"], "main:main")
    except subprocess.CalledProcessError as err:
        # GitHub repositories can use SHA-1 or SHA-256 ids, and both sides must match.
        # The local history is only a copy of the files, so start it again in the other format.
        if retry or "hash algorithm" not in err.stderr:
            raise
        other = {"sha1": "sha256", "sha256": "sha1"}[git(repo, "rev-parse", "--show-object-format")]
        say(f"The remote uses {other} ids. Starting the local repository again to match.")
        shutil.rmtree(repo / ".git")
        init(cfg, repo, other)
        return push(cfg, repo, retry=True)
    # Only a push that worked may move this marker: git uses it to send new days only.
    git(repo, "update-ref", "refs/remotes/origin/main", commit)
    git(repo, "reflog", "expire", "--expire=now", "--all")
    git(repo, "gc", "--prune=now", "--quiet")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="/etc/delear/config.json")
    ap.add_argument("--repo-dir", default="/var/lib/delear/logs")
    ap.add_argument("--no-push", action="store_true")
    ap.add_argument("--today", type=dt.date.fromisoformat, help=argparse.SUPPRESS)
    args = ap.parse_args()

    cfg = dict(DEFAULTS)
    if Path(args.config).exists():
        cfg.update(json.loads(Path(args.config).read_text()))
    repo = Path(args.repo_dir)
    if not (repo / ".git").exists():
        init(cfg, repo)

    subprocess.run(["docker", "inspect", "--format", "{{.Id}}", cfg["container"]],
                   check=True, stdout=subprocess.DEVNULL)

    today = args.today or dt.datetime.now(dt.timezone.utc).date()
    window = [today - dt.timedelta(days=n) for n in range(cfg["keep_days"], 0, -1)]
    manifest_path = repo / "manifest.json"
    days = json.loads(manifest_path.read_text())["days"] if manifest_path.exists() else {}

    for path in repo.glob("cowrie-*"):
        match = DAY_FILE.fullmatch(path.name)
        if not match or dt.date.fromisoformat(match[1]) not in window:
            path.unlink()
            say("Removed", path.name)

    missing = [day for day in window if not (repo / f"cowrie-{day}.json.gz").exists()]
    new = collect(cfg, repo, missing) if missing else {}
    days.update(new)
    days = {day: info for day, info in sorted(days.items())
            if (repo / f"cowrie-{day}.json.gz").exists()}
    for day, info in new.items():
        say(f"Collected {day}: {info['events']} events, {info['bytes'] / 1e6:.2f} MB")

    never = own_addresses(cfg)
    manifest_path.write_text(json.dumps({"days": days, "never_publish": never}, indent=1) + "\n")
    (repo / "README.md").write_text(README)
    say("Never published:", ", ".join(never))
    say(f"Days stored: {len(days)}")

    if not args.no_push:
        push(cfg, repo)
        say("Pushed.")
    if cfg["prune_cowrie"]:
        prune_cowrie(cfg, window[0])
    if str(window[-1]) not in days:
        say(f"No events found for {window[-1]}. Is Cowrie running?")
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as err:
        detail = err.stderr if isinstance(err.stderr, str) else ""
        sys.exit(f"Failed: {' '.join(map(str, err.cmd))}\n{detail}")
    except RuntimeError as err:
        sys.exit(str(err))
