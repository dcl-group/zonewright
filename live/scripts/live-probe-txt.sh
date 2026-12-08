#!/usr/bin/env bash
# Probe: how Porkbun or Gcore stores and serves TXT values with special characters.
# Usage: live-probe-txt.sh porkbun|gcore. Never add `set -x`.
set -uo pipefail
p="${1:?porkbun|gcore}"; P="${p^^}"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || exit 2
eval "$(grep -E "^ZONEWRIGHT_LIVE_${P}_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zv="ZONEWRIGHT_LIVE_${P}_ZONE"; zone="${!zv%.}"
log="$(cd "$(dirname "$0")/../.." && pwd)/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-$p-txt.log"
say() { echo "$*" | tee -a "$log"; }
label="zwprobe-$(openssl rand -hex 4)"
ns="$(dig +short NS "$zone." | sort | head -n1)"
say "# $p txt, zone $zone, label $label, name server $ns, $(date -u +%FT%TZ)"
served() { local a=""; for try in $(seq 1 "${2:-10}"); do sleep 3; a="$(dig +norec +short +tries=2 TXT "$1" "@$ns" | tr '\n' ' ')"; [ -n "$a" ] && break; done; echo "${a:-<nothing>}"; }
i=0
while IFS= read -r v; do
  i=$((i + 1)); rel="t$i.$label"
  say "sent    $(jq -cn --arg c "$v" '$c' | cut -c1-120)"
  if [ "$p" = porkbun ]; then
    body="$(jq -cn --arg n "$rel" --arg c "$v" '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $k | {apikey:$k.api_key, secretapikey:$k.secret_api_key, name:$n, type:"TXT", content:$c, ttl:"600"}' | curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- "https://api.porkbun.com/api/json/v3/dns/create/$zone")"
    id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
    if [ -z "$id" ]; then say "   refused $(cut -c1-220 <<<"$body")"; sleep 1; continue; fi
    body="$(jq -cn '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $k | {apikey:$k.api_key, secretapikey:$k.secret_api_key}' | curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- "https://api.porkbun.com/api/json/v3/dns/retrieve/$zone/$id")"
    say "   listed  $(jq -c '.records[0].content' <<<"$body" | cut -c1-360)"
    say "   served  $(served "$rel.$zone" | cut -c1-400)"
    body="$(jq -cn '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $k | {apikey:$k.api_key, secretapikey:$k.secret_api_key}' | curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- "https://api.porkbun.com/api/json/v3/dns/delete/$zone/$id")"
    say "   delete  $(jq -r '.status' <<<"$body")"; sleep 1
  else
    h() { jq -rn '"Authorization: APIKey " + ($ENV.ZONEWRIGHT_LIVE_GCORE_CREDENTIALS|fromjson).api_token'; }
    u="https://api.gcore.com/dns/v2/zones/$zone/$rel.$zone/TXT"
    out="$(h | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X POST -d "$(jq -cn --arg c "$v" '{ttl:120,resource_records:[{content:[$c]}]}')" -w '\n%{http_code}' "$u")"
    st="$(tail -n1 <<<"$out")"
    if [ "$st" != 200 ] && [ "$st" != 201 ]; then say "   refused $st $(sed '$d' <<<"$out" | cut -c1-220)"; continue; fi
    out="$(h | curl -sS --max-time 40 -H @- "$u")"; say "   listed  $(jq -c '[.resource_records[].content]' <<<"$out" | cut -c1-360)"
    say "   served  $(served "$rel.$zone" 20 | cut -c1-400)"
    st="$(h | curl -sS --max-time 40 -H @- -X DELETE -o /dev/null -w '%{http_code}' "$u")"; say "   delete  $st"
  fi
done <<VALUES
plain
two words
semi;colon k=v
a"b
a\\b
café
$(printf 'x%.0s' $(seq 1 300))
"quoted words"
"part one" "part two"
a\\\\b
caf\\195\\169
 lead and trail 
VALUES
if [ "$p" = gcore ]; then
  u="https://api.gcore.com/dns/v2/zones/$zone/t99.$label.$zone/TXT"; h() { jq -rn '"Authorization: APIKey " + ($ENV.ZONEWRIGHT_LIVE_GCORE_CREDENTIALS|fromjson).api_token'; }
  out="$(h | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X POST -d '{"ttl":120,"resource_records":[{"content":["part one","part two"]}]}' -w '\n%{http_code}' "$u")"
  say "sent    two members of one content array: $(tail -n1 <<<"$out")"
  out="$(h | curl -sS --max-time 40 -H @- "$u")"; say "   listed  $(jq -c '[.resource_records[].content]' <<<"$out" | cut -c1-300)"
  say "   served  $(served "t99.$label.$zone" 20)"
  say "   delete  $(h | curl -sS --max-time 40 -H @- -X DELETE -o /dev/null -w '%{http_code}' "$u")"
fi
