#!/usr/bin/env bash
# Probe of Porkbun's TTL bounds. Never add `set -x`: it would print the keys.
# Writes only TXT records below a random label `zwprobe-<hex>` of the zone and deletes each by id.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || { echo "env file must be mode 600" >&2; exit 2; }
eval "$(grep -E "^ZONEWRIGHT_LIVE_PORKBUN_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="$ZONEWRIGHT_LIVE_PORKBUN_ZONE"
log="$repo/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-porkbun.log"
say() { echo "$*" | tee -a "$log"; }
label="zwprobe-$(openssl rand -hex 4)"
call() { # <path> <jq object of extra fields>: sets $body
  body="$(jq -cn --argjson x "$2" '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $c | {apikey:$c.api_key, secretapikey:$c.secret_api_key} + $x' \
    | curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- "https://api.porkbun.com/api/json/v3$1" 2>&1)"
  sleep 1
}
ids=()
try() { # <ttl or "none">: create one TXT, read its TTL back, delete it; sets $ok (0/1) and $got
  local t="$1" extra id
  if [ "$t" = none ]; then extra='{}'; else extra="{\"ttl\":\"$t\"}"; fi
  call "/dns/create/$zone" "$(jq -cn --arg n "t$t.$label" --argjson e "$extra" '{name:$n,type:"TXT",content:"zw-probe"} + $e')"
  id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
  if [ -z "$id" ]; then ok=0; got=""; say "   ttl $t: refused: $(cut -c1-200 <<<"$body")"; return; fi
  ids+=("$id")
  call "/dns/retrieve/$zone/$id" '{}'
  got="$(jq -r '.records[0].ttl // "?"' <<<"$body" 2>/dev/null)"
  ok=1; say "   ttl $t: created, listed with ttl $got"
  call "/dns/delete/$zone/$id" '{}'
  say "      delete: $(jq -r '.status // "?"' <<<"$body" 2>/dev/null)"
}
say "# porkbun TTL bounds, zone $zone, label $label, $(date -u +%FT%TZ)"
say "# 1. below the documented minimum, and none"
for t in none 599 300 60 1 0; do try "$t"; done
say "# 2. ladder up"
lo=600; hi=""
for t in 3600 86400 604800 2592000 31536000 100000000 1000000000 2147483647; do
  try "$t"; if [ "$ok" = 1 ]; then lo="$t"; else hi="$t"; break; fi
done
if [ -n "$hi" ]; then
  say "# 3. bisect between $lo (accepted) and $hi (refused)"
  n=0
  while [ $((hi - lo)) -gt 1 ] && [ $n -lt 34 ]; do
    mid=$(( (lo + hi) / 2 )); try "$mid"; n=$((n + 1))
    if [ "$ok" = 1 ]; then lo="$mid"; else hi="$mid"; fi
  done
  say "   largest accepted: $lo; smallest refused: $hi"
else
  say "   every step accepted up to $lo"
fi
say "# 4. leftovers with the label"
call "/dns/retrieve/$zone" '{}'
say "   left: $(jq -r --arg l "$label" '[.records[]? | select(.name|contains($l)) | .id] | join(" ")' <<<"$body" 2>/dev/null)"
