#!/usr/bin/env bash
# Probes of DigitalOcean: txt | page make | page drop. Never add `set -x`.
set -uo pipefail
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || exit 2
eval "$(grep -E "^ZONEWRIGHT_LIVE_DIGITALOCEAN_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="$ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE"; api="https://api.digitalocean.com/v2"; mode="${1:-txt}"
log="$(cd "$(dirname "$0")/../.." && pwd)/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-digitalocean-$mode.log"
say() { echo "$*" | tee -a "$log"; }
hdr() { jq -rn '"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS|fromjson).api_token'; }
req() { local out; if [ $# -ge 3 ]; then out="$(hdr | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X "$1" -d "$3" -w '\n%{http_code}' "$api$2")"; else out="$(hdr | curl -sS --max-time 40 -H @- -X "$1" -w '\n%{http_code}' "$api$2")"; fi; status="$(tail -n1 <<<"$out")"; body="$(sed '$d' <<<"$out")"; }
label="zwprobe-$(openssl rand -hex 4)"
say "# digitalocean $mode, zone $zone, label $label, $(date -u +%FT%TZ)"
case "$mode" in
  txt)
    i=0
    while IFS= read -r content; do
      i=$((i + 1)); rel="t$i.$label"
      req POST "/domains/$zone/records" "$(jq -cn --arg n "$rel" --arg c "$content" '{type:"TXT",name:$n,data:$c,ttl:30}')"
      id="$(jq -r '.domain_record.id // empty' <<<"$body")"
      say "sent    $(jq -cn --arg c "$content" '$c')"
      if [ -z "$id" ]; then say "   refused $status: $(jq -c '{id,message}' <<<"$body" 2>/dev/null | cut -c1-300)"; continue; fi
      say "   stored  $(jq -c '.domain_record.data' <<<"$body")  name=$(jq -c '.domain_record.name' <<<"$body")"
      req GET "/domains/$zone/records/$id"; say "   listed  $(jq -c '.domain_record.data' <<<"$body")"
      ans=""; for try in 1 2 3 4 5; do sleep 2; ans="$(dig +norec +short +tries=2 TXT "$rel.$zone" @ns1.digitalocean.com | tr '\n' ' ')"; [ -n "$ans" ] && break; done
      say "   served  ${ans:-<nothing in 10 s>}" | cut -c1-700
      req DELETE "/domains/$zone/records/$id"; say "   delete  $status"
    done <<VALUES
plain
"quoted plain"
two words
"two words"
"a\\"b"
a"b
"a\\\\b"
a\\b
semi;colon
"caf\\195\\169"
café
"part one" "part two"
$(printf 'x%.0s' $(seq 1 300))
VALUES
    for extra in mx caa host; do
      case "$extra" in
        mx) b="$(jq -cn --arg n "m.$label" '{type:"MX",name:$n,data:"mx.example.net.",priority:10,ttl:30}')";;
        caa) b="$(jq -cn --arg n "c.$label" '{type:"CAA",name:$n,data:"letsencrypt.org.",flags:0,tag:"issue",ttl:30}')";;
        host) b="$(jq -cn --arg n "h.$label" --arg z "$zone" '{type:"CNAME",name:$n,data:("www."+$z+"."),ttl:30}')";;
      esac
      req POST "/domains/$zone/records" "$b"; id="$(jq -r '.domain_record.id // empty' <<<"$body")"
      say "$extra as the API states it: $status name=$(jq -c '.domain_record.name' <<<"$body") data=$(jq -c '.domain_record.data' <<<"$body")"
      [ -n "$id" ] && { req DELETE "/domains/$zone/records/$id"; say "   delete $status"; }
    done
    req GET "/domains/$zone/records?type=NS"; say "apex NS as stated: $(jq -c '[.domain_records[]|{name,data}]' <<<"$body" | cut -c1-300)"
    ;;
  page)
    if [ "${2:-make}" = make ]; then
      ok=0; for n in $(seq 1 205); do req POST "/domains/$zone/records" "$(jq -cn --arg n "p$n.$label" '{type:"TXT",name:$n,data:"zw-probe",ttl:30}')"; [ "$status" = 201 ] && ok=$((ok + 1)) || { say "create $n: $status $(cut -c1-200 <<<"$body")"; [ "$status" = 429 ] && break; }; done
      say "created $ok"
      req GET "/domains/$zone/records?per_page=200&page=1"; say "page 1: $status items $(jq -r '.domain_records|length' <<<"$body") meta $(jq -c '.meta' <<<"$body") links $(jq -c '.links.pages|keys' <<<"$body" 2>/dev/null)"
      req GET "/domains/$zone/records?per_page=200&page=2"; say "page 2: $status items $(jq -r '.domain_records|length' <<<"$body") meta $(jq -c '.meta' <<<"$body") links $(jq -c '.links.pages|keys' <<<"$body" 2>/dev/null)"
    else
      n=0; while :; do req GET "/domains/$zone/records?per_page=200&type=TXT"; ids="$(jq -r '.domain_records[]|select(.name|test("^p[0-9]+\\.zwprobe-"))|.id' <<<"$body")"; [ -n "$ids" ] || break; for id in $ids; do req DELETE "/domains/$zone/records/$id"; n=$((n + 1)); done; done
      say "deleted $n"; req GET "/domains/$zone/records?per_page=5"; say "left in the zone: total $(jq -r '.meta.total' <<<"$body")"
    fi
    ;;
esac
