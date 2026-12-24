# delear.dev

A daily report on attacks against a [Cowrie](https://github.com/cowrie/cowrie) SSH honeypot.

```
VPS, nightly            vps/      cleans, compresses and sends the finished UTC day
Private log repository            rolling 30 days, replaced as one commit
Page builder            report/   counts, renders and runs the safety check
GitHub Pages            docs/     the finished page, and nothing else
```

This repository is public. Logs never belong here, and neither do real addresses, passwords or
commands from them, including in tests, commits and pull requests. The one exception is the finished
page in `docs/`, which has passed the safety check. The tests use invented logs.

- **On the VPS:** `bash install.sh <commit>` installs a systemd timer. It uses a deploy key that can
  only write to the private log repository, so a compromised VPS cannot change this site or its code.
- **Building the page:** see [report/DAILY.md](report/DAILY.md).
- **Tests:** `pip install pytest -r requirements.txt && python3 -m pytest tests`

Code: MIT. Geolocation: [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0). Map outlines: Natural Earth.
