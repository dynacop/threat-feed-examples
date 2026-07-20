# Dynacop Threat Feed — examples

Example clients for the **Dynacop Threat Feed API** — first-party attacker data from
your own Windows fleet, ready for a firewall, SIEM, or script.

[Dynacop](https://dynacop.com) adds person-based MFA to Windows console and RDP
sign-ins and automatically blocks brute-force attacker IPs. The Threat Feed lets you
pull that attacker signal out of your workspace and act on it anywhere else.

> The product already blocks attackers on each protected machine. These examples are
> for **propagating** that signal elsewhere — a perimeter firewall, a second host, a
> SIEM, or a shared blocklist.

## Get an API key

In the panel, open **Integrations → Create API key** and choose a scope:

- **workspace** — this workspace's data only
- **provider** — your whole MSP scope (you + managed customers) with one key

The key must carry the attack-read permission (`audit.view`). The full key
(`dyn_live_…`) is shown **once** at creation — store it then. Keep it in an
environment variable, never in source control (see [`examples/.env.example`](examples/.env.example)):

```bash
export DYNACOP_API_KEY="dyn_live_XXXXXXXX"
```

> **Provider keys are powerful.** A provider-scoped key can read exported attack data
> across *all* of your managed customer workspaces. Prefer workspace-scoped keys, store
> provider keys only on a centrally managed integration host, and rotate or revoke
> immediately if a key may be exposed. See [SECURITY.md](SECURITY.md).

## Authentication

Send the key in the `Authorization` header (never in the URL — it must not leak into
proxy or access logs):

```bash
curl --fail-with-body --show-error --silent \
  -H "Authorization: Bearer $DYNACOP_API_KEY" \
  "https://api.dynacop.com/api/v1/attacks"
```

## Endpoint

`GET https://api.dynacop.com/api/v1/attacks` — attacking source IPs seen against your
fleet, with attempt counts, service, first/last seen, and block state.

| Parameter | Meaning |
| --- | --- |
| `days` / `since` | `days=1..30` (default 7) or an ISO 8601 `since` timestamp. If both are sent, `since` wins. |
| `min_attempts` | Only sources at or above this attempt count |
| `blocked` | `true` / `false` — only currently-active blocks (or only unblocked) sources |
| `format` | `json` (default) or `text` — a plaintext IP list, one per line, for firewall ingestion (`Accept: text/plain` also selects it) |
| `comments` | `true` (text only) — prepend `#` header lines with generation time and count |

Responses carry an **ETag**; send `If-None-Match` to get a cheap `304 Not Modified`
when nothing changed (a `304` does not consume rate limit). Each key is rate-limited to
60 requests/minute (`429` with `Retry-After` when exceeded) — poll politely.

### JSON shape

```json
{
  "generatedAt": "2026-07-20T18:00:00.000Z",
  "window": { "since": "2026-07-13T18:00:00.000Z" },
  "count": 2,
  "attacks": [
    {
      "ip": "203.0.113.10",
      "attempts": 128,
      "firstSeenAt": "2026-07-19T02:11:00.000Z",
      "lastSeenAt": "2026-07-20T17:52:00.000Z",
      "resources": ["APP-SRV01"],
      "customers": ["Acme"],
      "blocked": true,
      "services": { "rdp": 120, "ssh": 8 },
      "geo": { "country": "US", "city": "Ashburn", "isp": "Example ISP" }
    }
  ]
}
```

`customers` appears only for **provider**-scope keys. `services` includes only the
non-zero buckets. `geo` may be `null`. Each source IP appears once (aggregated across
your resources).

## Examples

| File | What it does |
| --- | --- |
| [`examples/curl.sh`](examples/curl.sh) | Common requests: filters, plaintext list, ETag/304 polling |
| [`examples/fetch_threat_feed.py`](examples/fetch_threat_feed.py) | Fetch JSON and print blocked sources (stdlib only, defensive) |
| [`examples/Update-DynacopFirewall.ps1`](examples/Update-DynacopFirewall.ps1) | Block the feed's IPs in Windows Firewall (atomic, schedulable) |
| [`examples/threat_feed_to_ipset.sh`](examples/threat_feed_to_ipset.sh) | Load the feed into a Linux `ipset` (download → validate → atomic swap) |

## What is (and isn't) in the feed

The feed is **scoped to your key**: a workspace key sees only that workspace; a provider
key sees your managed customers. For each attacker IP it returns **your own resource
names** — and, for provider keys, your **customer workspace names** — so you can tell
which of *your* machines an IP hit. These are your own names for your own assets,
returned only to your own scoped key.

It does **not** include the usernames attackers tried (those stay in the panel) or any
internal database identifiers. Any resource can be excluded from all API output with its
**API export** policy switch (for example, domain controllers) — opt-out wins everywhere.

## FAQ

**Is this a global threat-intelligence feed?**
No. It contains first-party attack sources observed against your own exported Dynacop
resources — not a shared or third-party blocklist.

**Does the feed contain the usernames attackers tried?**
No. Those are visible in the panel only.

**Does Dynacop send Windows passwords to the feed?**
No. Windows passwords are never part of the Threat Feed API.

**Does the feed include the names of my machines or customers?**
Yes — your own resource names, and (for provider keys) your customer workspace names, so
you can attribute an IP to a machine. They are returned only to your scoped key.

**Is the plaintext (`format=text`) response a complete snapshot?**
Yes — it is the current set of source IPs matching your filters, one per line, deduplicated.

## License

MIT — see [LICENSE](LICENSE). © 2026 Forty2 LLC.

Docs: <https://help.dynacop.com/api/threat-feed/>
