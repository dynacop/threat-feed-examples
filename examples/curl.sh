#!/usr/bin/env bash
# Dynacop Threat Feed — curl examples.
# Get a key from the panel: Integrations -> Create API key (scope: workspace or provider).
#   export DYNACOP_API_KEY="dyn_live_XXXXXXXX"
set -euo pipefail

API="https://api.dynacop.com/api/v1/attacks"
KEY="${DYNACOP_API_KEY:?Set DYNACOP_API_KEY to your dyn_live_ key}"
AUTH=(-H "Authorization: Bearer ${KEY}")

echo "# 1) Last 7 days, JSON (default)"
curl -s "${AUTH[@]}" "${API}"
echo

echo "# 2) Last 24 hours, only blocked sources with >= 5 attempts"
curl -s "${AUTH[@]}" "${API}?days=1&blocked=true&min_attempts=5"
echo

echo "# 3) Plaintext IP list (one per line) for a firewall/blocklist"
curl -s "${AUTH[@]}" "${API}?format=text&blocked=true"
echo

echo "# 4) Since a specific ISO 8601 timestamp"
curl -s "${AUTH[@]}" "${API}?since=2026-07-01T00:00:00Z"
echo

echo "# 5) Polite polling with ETag -> 304 Not Modified when unchanged"
etag=$(curl -sD - -o /dev/null "${AUTH[@]}" "${API}" | tr -d '\r' | awk 'tolower($1)=="etag:"{print $2}')
code=$(curl -s -o /dev/null -w '%{http_code}' "${AUTH[@]}" -H "If-None-Match: ${etag}" "${API}")
echo "ETag ${etag} -> HTTP ${code}   (304 = nothing changed since last poll)"
