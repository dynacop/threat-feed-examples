#!/usr/bin/env python3
"""Fetch the Dynacop Threat Feed (JSON) and print blocked attacker sources.

Standard library only — no dependencies.

    export DYNACOP_API_KEY="dyn_live_XXXXXXXX"
    python3 fetch_threat_feed.py
"""
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.dynacop.com/api/v1/attacks"
USER_AGENT = "dynacop-threat-feed-examples/1.0 (+https://github.com/dynacop/threat-feed-examples)"


def fetch(params: dict, retries: int = 3) -> dict:
    key = os.environ.get("DYNACOP_API_KEY")
    if not key:
        sys.exit("Set DYNACOP_API_KEY to your dyn_live_ key")
    url = f"{API}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {key}", "User-Agent": USER_AGENT},
    )
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                ctype = resp.headers.get("Content-Type", "")
                if "application/json" not in ctype:
                    sys.exit(f"Unexpected Content-Type: {ctype!r}")
                data = json.load(resp)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                sys.exit("401: invalid or missing API key")
            if e.code == 403:
                sys.exit("403: key lacks the required permission (audit.view)")
            if e.code == 429:
                if attempt + 1 < retries:
                    time.sleep(int(e.headers.get("Retry-After", "5") or "5"))
                    continue
                sys.exit("429: rate limited; try again later")
            if 500 <= e.code < 600 and attempt + 1 < retries:
                time.sleep(2 ** attempt)
                continue
            sys.exit(f"HTTP {e.code}: {e.reason}")
        except urllib.error.URLError as e:
            if attempt + 1 < retries:
                time.sleep(2 ** attempt)
                continue
            sys.exit(f"Network error: {e.reason}")
        except json.JSONDecodeError:
            sys.exit("Response was not valid JSON")
        else:
            if "attacks" not in data or "count" not in data:
                sys.exit("Unexpected response shape (missing 'attacks'/'count')")
            return data
    sys.exit("Exhausted retries")


def main() -> None:
    data = fetch({"days": 7, "blocked": "true", "min_attempts": 5})
    print(f"{data['count']} blocked sources in the last 7 days:\n")
    for a in data["attacks"]:
        ip = a.get("ip", "")
        try:
            ipaddress.ip_address(ip)  # skip anything that isn't a valid IP
        except ValueError:
            continue
        geo = a.get("geo") or {}
        loc = ", ".join(x for x in (geo.get("city"), geo.get("country")) if x) or "unknown"
        svc = ", ".join(f"{k}={v}" for k, v in a.get("services", {}).items())
        print(f"  {ip:<18} {a.get('attempts', 0):>6} attempts  [{svc}]  {loc}")


if __name__ == "__main__":
    main()
