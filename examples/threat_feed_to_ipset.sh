#!/usr/bin/env bash
# Load the Dynacop plaintext IP list into a Linux ipset for iptables/nftables.
# Downloads and validates first, then swaps atomically, so the live set is never
# emptied if the feed is unreachable. Run on a schedule (cron). Needs root for ipset.
#   export DYNACOP_API_KEY="dyn_live_XXXXXXXX"
set -euo pipefail

API="https://api.dynacop.com/api/v1/attacks?format=text&blocked=true"
KEY="${DYNACOP_API_KEY:?Set DYNACOP_API_KEY to your dyn_live_ key}"
SET="dynacop-threat"
NEXT="${SET}-next"

# Key via a 0600 curl config file (keeps it out of the process list).
cfg="$(mktemp)"; chmod 600 "$cfg"
printf 'header = "Authorization: Bearer %s"\n' "$KEY" > "$cfg"
tmp="$(mktemp)"
trap 'rm -f "$cfg" "$tmp"' EXIT

# 1) Download; fail loudly on any HTTP/network error (don't treat error bodies as IPs).
curl --silent --show-error --fail-with-body --config "$cfg" "${API}" > "$tmp"

# 2) Load only valid-looking IP literals into a staging set.
sudo ipset create "${NEXT}" hash:ip -exist
sudo ipset flush "${NEXT}"
count=0
while read -r ip; do
  [ -n "${ip}" ] || continue
  if [[ "${ip}" =~ ^[0-9.]+$ || "${ip}" =~ ^[0-9a-fA-F:]+$ ]]; then
    sudo ipset add "${NEXT}" "${ip}" -exist && count=$((count + 1))
  fi
done < "$tmp"

# 3) Swap staging into the live set atomically, then drop staging.
sudo ipset create "${SET}" hash:ip -exist
sudo ipset swap "${NEXT}" "${SET}"
sudo ipset destroy "${NEXT}"

# One-time, to enforce the set (drop inbound from listed IPs):
#   sudo iptables -I INPUT -m set --match-set dynacop-threat src -j DROP

echo "Loaded ${count} IP(s) into ipset '${SET}' (atomic swap)."
