#!/usr/bin/env python3
"""Fetch the Dynacop Threat Feed (JSON) and print blocked attacker sources.

Standard library only — no dependencies.

    export DYNACOP_API_KEY="dyn_live_XXXXXXXX"
    python3 fetch_threat_feed.py
"""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.dynacop.com/api/v1/attacks"


def fetch(params: dict) -> dict:
    key = os.environ.get("DYNACOP_API_KEY")
    if not key:
        sys.exit("Set DYNACOP_API_KEY to your dyn_live_ key")
    url = f"{API}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            sys.exit("401: invalid or missing API key")
        if e.code == 403:
            sys.exit("403: key lacks the required permission (audit.view)")
        if e.code == 429:
            sys.exit(f"429: rate limited; retry after {e.headers.get('Retry-After', '?')}s")
        raise


def main() -> None:
    data = fetch({"days": 7, "blocked": "true", "min_attempts": 5})
    print(f"{data['count']} blocked sources in the last 7 days:\n")
    for a in data["attacks"]:
        geo = a.get("geo") or {}
        loc = ", ".join(x for x in (geo.get("city"), geo.get("country")) if x) or "unknown"
        svc = ", ".join(f"{k}={v}" for k, v in a.get("services", {}).items())
        print(f"  {a['ip']:<18} {a['attempts']:>6} attempts  [{svc}]  {loc}")


if __name__ == "__main__":
    main()
