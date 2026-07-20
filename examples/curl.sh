#!/usr/bin/env bash
# Dynacop Threat Feed — curl examples.
# Get a key from the panel: Integrations -> Create API key (scope: workspace or provider).
#   export DYNACOP_API_KEY="dyn_live_XXXXXXXX"
set -euo pipefail

API="https://api.dynacop.com/api/v1/attacks"
KEY="${DYNACOP_API_KEY:?Set DYNACOP_API_KEY to your dyn_live_ key}"

# Pass the key via a 0600 curl config file so it does not appear in the process
# list (ps) as a command-line argument.
cfg="$(mktemp)"; chmod 600 "$cfg"
printf 'header = "Authorization: Bearer %s"\n' "$KEY" > "$cfg"
trap 'rm -f "$cfg"' EXIT
# --fail-with-body: non-zero exit on HTTP >= 400, but still print the error body.
CURL=(curl --silent --show-error --fail-with-body --config "$cfg")

echo "# 1) Last 7 days, JSON (default)"
"${CURL[@]}" "${API}"; echo

echo "# 2) Last 24 hours, only blocked sources with >= 5 attempts"
"${CURL[@]}" "${API}?days=1&blocked=true&min_attempts=5"; echo

echo "# 3) Plaintext IP list (one per line) for a firewall/blocklist"
"${CURL[@]}" "${API}?format=text&blocked=true"; echo

echo "# 4) Since a specific ISO 8601 timestamp"
"${CURL[@]}" "${API}?since=2026-07-01T00:00:00Z"; echo

echo "# 5) Polite polling with ETag -> 304 Not Modified when unchanged"
etag="$("${CURL[@]}" -D - -o /dev/null "${API}" | tr -d '\r' | awk 'tolower($1)=="etag:"{print $2}')"
if [[ -z "${etag}" ]]; then
  echo "Server did not return an ETag" >&2
  exit 1
fi
code="$(curl --silent -o /dev/null -w '%{http_code}' --config "$cfg" -H "If-None-Match: ${etag}" "${API}")"
echo "ETag ${etag} -> HTTP ${code}   (304 = nothing changed since last poll)"
