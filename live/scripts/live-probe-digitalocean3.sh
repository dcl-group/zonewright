#!/usr/bin/env bash
# Probe of DigitalOcean's rate limit: reads only, stops at the first refusal.
set -uo pipefail
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || exit 2
eval "$(grep -E "^ZONEWRIGHT_LIVE_DIGITALOCEAN_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="$ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE"; api="https://api.digitalocean.com/v2"
log="$(cd "$(dirname "$0")/../.." && pwd)/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-digitalocean-rate.log"
say() { echo "$*" | tee -a "$log"; }
tmpd="$(mktemp -d /var/tmp/zwprobe-rate.XXXXXX)"
jq -rn '"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS|fromjson).api_token' > "$tmpd/h"; chmod 600 "$tmpd/h"
start=$(date +%s); n=0
while [ $n -lt 640 ] && [ ! -f "$tmpd/hit.h" ]; do
  seq 1 16 | xargs -P 16 -I{} sh -c "curl -sS --max-time 30 -H @$tmpd/h -D $tmpd/hd.\$\$ -o $tmpd/b.\$\$ -w '%{http_code}\n' '$api/domains/$zone/records?per_page=1' >> $tmpd/codes; if grep -q '^HTTP/[0-9.]* 429' $tmpd/hd.\$\$; then cp $tmpd/hd.\$\$ $tmpd/hit.h; cp $tmpd/b.\$\$ $tmpd/hit.b; else cp $tmpd/hd.\$\$ $tmpd/ok.h; fi; rm -f $tmpd/hd.\$\$ $tmpd/b.\$\$"
  n=$((n + 16))
done
rm -f "$tmpd/h"
say "# digitalocean rate, $(date -u +%FT%TZ): requests sent: $n in $(( $(date +%s) - start )) s; statuses: $(sort "$tmpd/codes" | uniq -c | tr '\n' ' ')"
say "headers of an accepted answer: $(grep -iE '^(ratelimit|x-ratelimit)' "$tmpd/ok.h" 2>/dev/null | tr -d '\r' | tr '\n' '|')"
if [ -f "$tmpd/hit.h" ]; then
  say "refusal headers: $(grep -iE '^(HTTP/|retry-after|ratelimit|x-ratelimit|content-type)' "$tmpd/hit.h" | tr -d '\r' | tr '\n' '|')"
  say "refusal body: $(cut -c1-400 "$tmpd/hit.b")"
else say "no refusal within $n requests"; fi
rm -rf "$tmpd"
