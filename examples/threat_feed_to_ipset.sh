#!/usr/bin/env bash
# Load the Dynacop plaintext IP list into a Linux ipset for iptables/nftables.
# Run on a schedule (cron) to keep it fresh. Needs root (sudo) for ipset.
#   export DYNACOP_API_KEY="dyn_live_XXXXXXXX"
set -euo pipefail

API="https://api.dynacop.com/api/v1/attacks?format=text&blocked=true"
KEY="${DYNACOP_API_KEY:?Set DYNACOP_API_KEY to your dyn_live_ key}"
SET="dynacop-threat"

sudo ipset create "${SET}" hash:ip -exist
sudo ipset flush "${SET}"

count=0
while read -r ip; do
  [ -n "${ip}" ] || continue
  sudo ipset add "${SET}" "${ip}" -exist
  count=$((count + 1))
done < <(curl -s -H "Authorization: Bearer ${KEY}" "${API}")

# One-time, to enforce the set (drop inbound from listed IPs):
#   sudo iptables -I INPUT -m set --match-set dynacop-threat src -j DROP

echo "Loaded ${count} IP(s) into ipset '${SET}'."
