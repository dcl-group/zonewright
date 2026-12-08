#!/usr/bin/env bash
# Probes of the Cloudflare API. Never add `set -x`: it would print the token.
# Modes: txt | page [make|drop] | zone | rate
# Writes only below a random label `zwprobe-<hex>` of the zone; deletes what it creates by id.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || { echo "env file must be mode 600" >&2; exit 2; }
eval "$(grep -E "^ZONEWRIGHT_LIVE_CLOUDFLARE_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="$ZONEWRIGHT_LIVE_CLOUDFLARE_ZONE"
mode="${1:-txt}"
log="$repo/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-cloudflare-$mode.log"
say() { echo "$*" | tee -a "$log"; }
api="https://api.cloudflare.com/client/v4"
hdr() { jq -rn '"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_CLOUDFLARE_CREDENTIALS|fromjson).api_token'; }
req() { # <METHOD> <path> [json]: sets $status and $body
  local out
  if [ $# -ge 3 ]; then out="$(hdr | curl -sS --max-time 60 -H @- -H 'Content-Type: application/json' -X "$1" -d "$3" -w '\n%{http_code}' "$api$2" 2>&1)"
  else out="$(hdr | curl -sS --max-time 60 -H @- -X "$1" -w '\n%{http_code}' "$api$2" 2>&1)"; fi
  status="$(tail -n1 <<<"$out")"; body="$(sed '$d' <<<"$out")"
}
req GET "/zones?name=$zone"
zid="$(jq -r '.result[0].id // empty' <<<"$body")"; acct="$(jq -r '.result[0].account.id // empty' <<<"$body")"
[ -n "$zid" ] || { say "zone not found: $status $(cut -c1-300 <<<"$body")"; exit 1; }
nss="$(jq -r '.result[0].name_servers[]' <<<"$body")"
label="zwprobe-$(openssl rand -hex 4)"
say "# cloudflare $mode, zone $zone, label $label, $(date -u +%FT%TZ)"
case "$mode" in
  txt)
    i=0
    while IFS= read -r content; do
      i=$((i + 1)); name="t$i.$label.$zone"
      req POST "/zones/$zid/dns_records" "$(jq -cn --arg n "$name" --arg c "$content" '{type:"TXT",name:$n,content:$c,ttl:60}')"
      id="$(jq -r '.result.id // empty' <<<"$body")"
      say "sent    $(jq -cn --arg c "$content" '$c')"
      if [ -z "$id" ]; then say "   refused $status: $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"; continue; fi
      say "   stored  $(jq -c '.result.content' <<<"$body")"
      req GET "/zones/$zid/dns_records/$id"; say "   listed  $(jq -c '.result.content' <<<"$body")"
      ns="$(head -n1 <<<"$nss")"; ans=""
      for try in 1 2 3 4 5 6 7 8 9 10; do sleep 3; ans="$(dig +norec +short +tries=2 TXT "$name" "@$ns" | tr '\n' ' ')"; [ -n "$ans" ] && break; done
      say "   served  ${ans:-<nothing in 30 s; $(dig +norec TXT "$name" "@$ns" | grep -E 'status:' | cut -c1-80)>}" | cut -c1-500
      req DELETE "/zones/$zid/dns_records/$id"; say "   delete  $status"
    done <<'VALUES'
plain
"quoted plain"
two words
"two words"
"a\"b"
a"b
"a\\b"
a\b
"semi;colon"
semi;colon
"caf\195\169"
"café"
café
"part one" "part two"
"\065BC"
VALUES
    ;;
  page)
    sub="${2:-make}"
    if [ "$sub" = make ]; then
      posts="$(jq -cn --arg l "$label" --arg z "$zone" '[range(0;110) | {type:"TXT",name:("p\(.).\($l).\($z)"),content:"\"zw-probe\"",ttl:60}]')"
      req POST "/zones/$zid/dns_records/batch" "{\"posts\":$posts}"
      say "batch create: $status, created $(jq -r '.result.posts | length' <<<"$body" 2>/dev/null) $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
      req GET "/zones/$zid/dns_records?per_page=100&page=1"; say "page 1: $status result_info $(jq -c '.result_info' <<<"$body") items $(jq -r '.result|length' <<<"$body")"
      req GET "/zones/$zid/dns_records?per_page=100&page=2"; say "page 2: $status result_info $(jq -c '.result_info' <<<"$body") items $(jq -r '.result|length' <<<"$body")"
      req GET "/zones/$zid/dns_records?per_page=100&page=3"; say "page 3: $status result_info $(jq -c '.result_info' <<<"$body") items $(jq -r '.result|length' <<<"$body")"
      say "label kept for the client's listing: $label (remove with: page drop)"
    else
      ids=""; page=1
      while :; do
        req GET "/zones/$zid/dns_records?per_page=100&page=$page&type=TXT"
        ids="$ids $(jq -r '.result[] | select(.name|test("^p[0-9]+\\.zwprobe-")) | .id' <<<"$body" | tr '\n' ' ')"
        [ "$(jq -r '.result|length' <<<"$body")" = 100 ] || break; page=$((page + 1))
      done
      dels="$(for id in $ids; do echo "$id"; done | jq -Rcn '[inputs | select(length>0) | {id:.}]')"
      say "probe records found: $(jq -r length <<<"$dels")"
      if [ "$(jq -r length <<<"$dels")" != 0 ]; then req POST "/zones/$zid/dns_records/batch" "{\"deletes\":$dels}"; say "batch delete: $status, deleted $(jq -r '.result.deletes | length' <<<"$body" 2>/dev/null)"; fi
      req GET "/zones/$zid/dns_records?per_page=5"; say "left in the zone: total_count $(jq -r '.result_info.total_count' <<<"$body")"
    fi
    ;;
  zone)
    fake="$(openssl rand -hex 16)"
    req GET "/zones/$fake/dns_records"; say "records of an unknown zone id: $status $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
    req GET "/zones/$fake"; say "an unknown zone id: $status $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
    req GET "/zones?name=$label.invalid"; say "listing by a name the account lacks: $status items $(jq -r '.result|length' <<<"$body") result_info $(jq -c '.result_info' <<<"$body")"
    tmp="$label-zw.com"
    req POST "/zones" "$(jq -cn --arg n "$tmp" --arg a "$acct" '{name:$n,account:{id:$a},type:"full"}')"
    tid="$(jq -r '.result.id // empty' <<<"$body")"
    say "create a temporary zone ($tmp): $status status=$(jq -r '.result.status // "-"' <<<"$body") $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
    if [ -n "$tid" ]; then
      req GET "/zones?name=$tmp"; say "   listed by name: $status items $(jq -r '.result|length' <<<"$body") status=$(jq -r '.result[0].status // "-"' <<<"$body")"
      req POST "/zones/$tid/dns_records" "$(jq -cn --arg n "t.$tmp" '{type:"TXT",name:$n,content:"\"zw-probe\"",ttl:60}')"; say "   create a record in it: $status $(jq -c '.errors' <<<"$body" | cut -c1-200)"
      req DELETE "/zones/$tid"; say "   delete the zone: $status"
      sleep 2
      req GET "/zones/$tid/dns_records"; say "   records by the stale id: $status $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
      req POST "/zones/$tid/dns_records" "$(jq -cn --arg n "t2.$tmp" '{type:"TXT",name:$n,content:"\"zw-probe\"",ttl:60}')"; say "   create by the stale id: $status $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
      req GET "/zones?name=$tmp"; say "   listed by name afterwards: $status items $(jq -r '.result|length' <<<"$body")"
    fi
    ;;
  rate)
    # Reads only, 16 at a time, stops at the first refusal. The limit refuses the whole user for up to five minutes.
    tmpd="$(mktemp -d /var/tmp/zwprobe-rate.XXXXXX)"; hdr > "$tmpd/h"; chmod 600 "$tmpd/h"
    start=$(date +%s); n=0; hit=""
    while [ $n -lt 1600 ] && [ -z "$hit" ]; do
      seq 1 16 | xargs -P 16 -I{} sh -c "curl -sS --max-time 30 -H @$tmpd/h -D $tmpd/hd.\$\$ -o $tmpd/b.\$\$ -w '%{http_code}\n' '$api/zones/$zid/dns_records?per_page=1' >> $tmpd/codes; if grep -q '^HTTP/[0-9.]* 429' $tmpd/hd.\$\$; then cp $tmpd/hd.\$\$ $tmpd/hit.h; cp $tmpd/b.\$\$ $tmpd/hit.b; fi; rm -f $tmpd/hd.\$\$ $tmpd/b.\$\$"
      n=$((n + 16)); [ -f "$tmpd/hit.h" ] && hit=1
    done
    rm -f "$tmpd/h"
    say "requests sent: $n in $(( $(date +%s) - start )) s; statuses: $(sort "$tmpd/codes" | uniq -c | tr '\n' ' ')"
    if [ -n "$hit" ]; then
      say "refusal headers: $(grep -iE '^(HTTP/|retry-after|ratelimit|x-ratelimit|cf-ray|content-type)' "$tmpd/hit.h" | grep -vi cf-ray | tr -d '\r' | tr '\n' '|')"
      say "refusal body: $(cut -c1-400 "$tmpd/hit.b")"
    else say "no refusal within $n requests"; fi
    rm -rf "$tmpd"
    ;;
esac
