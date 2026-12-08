#!/usr/bin/env bash
# Probe of DigitalOcean's TTL bounds. Never add `set -x`.
set -uo pipefail
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || exit 2
eval "$(grep -E "^ZONEWRIGHT_LIVE_DIGITALOCEAN_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="$ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE"; api="https://api.digitalocean.com/v2"
log="$(cd "$(dirname "$0")/../.." && pwd)/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-digitalocean.log"
say() { echo "$*" | tee -a "$log"; }
hdr() { jq -rn '"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS|fromjson).api_token'; }
label="zwprobe-$(openssl rand -hex 4)"
say "# digitalocean ttl, zone $zone, label $label, $(date -u +%FT%TZ)"
for t in 29 1 0 86401 604800 2147483647 none; do
  if [ "$t" = none ]; then b="$(jq -cn --arg n "t$t.$label" '{type:"A",name:$n,data:"192.0.2.9"}')"; else b="$(jq -cn --arg n "t$t.$label" --argjson t "$t" '{type:"A",name:$n,data:"192.0.2.9",ttl:$t}')"; fi
  out="$(hdr | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X POST -d "$b" -w '\n%{http_code}' "$api/domains/$zone/records")"
  st="$(tail -n1 <<<"$out")"; body="$(sed '$d' <<<"$out")"; id="$(jq -r '.domain_record.id // empty' <<<"$body")"
  say "ttl $t: $st stored ttl=$(jq -r '.domain_record.ttl // "-"' <<<"$body") $(jq -c 'select(.id!=null)|{id,message}' <<<"$body" 2>/dev/null | cut -c1-200)"
  if [ -n "$id" ]; then d="$(hdr | curl -sS --max-time 40 -H @- -X DELETE -o /dev/null -w '%{http_code}' "$api/domains/$zone/records/$id")"; say "   delete $d"; fi
done
out="$(hdr | curl -sS --max-time 40 -H @- "$api/domains/$zone/records?per_page=200")"
say "left with the label: $(jq -r --arg l "$label" '[.domain_records[]|select(.name|contains($l))|.id]|join(" ")' <<<"$out")"
