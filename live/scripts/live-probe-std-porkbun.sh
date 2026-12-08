#!/usr/bin/env bash
# Standard probes of Porkbun (TESTING_PROVIDERS.md, section 6). Never add
# `set -x`: it would print the keys. The keys go into the JSON body through `jq` and stdin only,
# and every line written to the terminal or the log passes `mask`, which replaces them.
#
# Usage:
#   live-probe-std-porkbun.sh forms            P2: the literal form of names and values
#   live-probe-std-porkbun.sh page make [N]    P5: N records (default 1010) under one label
#   live-probe-std-porkbun.sh page drop [FILE] P5: delete them by id (the newest id file)
#   live-probe-std-porkbun.sh rate [MAX] [PAR] P6: pings, PAR at a time (default 300, 5)
#   live-probe-std-porkbun.sh zone             P4: a domain not held, one without API access
#   live-probe-std-porkbun.sh pace             pings one at a time every 1000, 500, 250 ms
#   live-probe-std-porkbun.sh pace2            zone reads one at a time every 1000, 500 ms
#   live-probe-std-porkbun.sh deleg            NS delegations and all-digit MX/NS targets
#   live-probe-std-porkbun.sh txt2             TXT forms the client refuses or never sends
#   live-probe-std-porkbun.sh types            ALIAS/SSHFP/HTTPS/SVCB/DS, CAA, root, twins
#   live-probe-std-porkbun.sh api              listAll paging, wrong key, request shapes
#   live-probe-std-porkbun.sh ratelast         burst to the first refusal, then how long
#   live-probe-std-porkbun.sh rest             forms the client still refuses (not tried)
#
# Every write is below a random label `zwprobe-<hex>` of ZONEWRIGHT_LIVE_PORKBUN_ZONE, never at the
# zone itself, and is deleted by id. Run `rate` last of everything: it can block the account.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || { echo "env file must be mode 600" >&2; exit 2; }
eval "$(grep -E "^ZONEWRIGHT_LIVE_PORKBUN_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="${ZONEWRIGHT_LIVE_PORKBUN_ZONE%.}"
api="https://api.porkbun.com/api/json/v3"
mode="${1:?forms|page make [N]|page drop [FILE]|rate [MAX] [PAR]|zone|pace|pace2|deleg|txt2|types|api|ratelast|rest}"
mkdir -p "$repo/live-logs"
log="$repo/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-porkbun-std-$mode${2:+-$2}.log"
label="zwprobe-$(openssl rand -hex 4)"

# Replaces both keys wherever they appear (an answer that echoes them).
mask() {
  jq -Rr '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $c
    | gsub($c.api_key; "<api_key>") | gsub($c.secret_api_key; "<secret_api_key>")'
}
say() { printf '%s\n' "$*" | mask | tee -a "$log"; }

# The keys and the extra members as one JSON object, on standard output (piped, never printed).
keys() {
  local extra="${1-}"
  [ -n "$extra" ] || extra='{}'
  jq -cn --argjson x "$extra" \
    '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $c | {apikey:$c.api_key, secretapikey:$c.secret_api_key} + $x'
}

now_ms() { echo $(( $(date +%s%N) / 1000000 )); }
secs() { awk -v ms="$1" 'BEGIN { printf "%.2f", ms / 1000 }'; }

# post <path> [extra JSON]: sets $status and $body. One request a second at most: the API refuses
# bursts (2026-12-07).
last_post=0
post() {
  local out n
  n="$(now_ms)"
  if [ $(( n - last_post )) -lt 1000 ]; then sleep "$(secs $(( 1000 - n + last_post )))"; fi
  last_post="$(now_ms)"
  out="$(keys "${2-}" | curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- \
    -w '\n%{http_code}' "$api$1" 2>&1)"
  status="$(tail -n1 <<<"$out")"
  body="$(sed '$d' <<<"$out")"
}

# The zone's name servers, from the delegation as a public resolver states it.
nss="$(dig +short NS "$zone." @1.1.1.1 | sort)"
ns="$(head -n1 <<<"$nss")"
served() { # <fqdn> <type>: what one name server answers, asked once after the write
  dig +norec +noall +answer +authority +tries=2 "$2" "$1" "@$ns" | tr '\t' ' ' | tr -s ' '
}
served_all() { # <fqdn> <type>: what every name server answers, one line each
  local server
  for server in $nss; do
    say "      @$server: $(dig +norec +noall +answer +authority +tries=2 "$2" "$1" "@$server" \
      | tr '\t' ' ' | tr -s ' ' | tr '\n' ';' | cut -c1-400)"
  done
}
# The served octets of a TXT answer, as `dig` spells them.
served_txt() { dig +norec +short +tries=2 TXT "$1" "@$ns" | tr '\n' ' ' | cut -c1-600; }

# mk <relative name> <type> <content> [prio] [ttl]: one create; on success its id is in $id and in
# `ids`; the answer is printed either way.
ids=()
mk() {
  local extra
  extra="$(jq -cn --arg n "$1" --arg t "$2" --arg c "$3" --arg p "${4-}" --arg l "${5-600}" \
    '{name:$n, type:$t, content:$c} + (if $p == "" then {} else {prio:$p} end)
     + (if $l == "" then {} else {ttl:$l} end)')"
  post "/dns/create/$zone" "$extra"
  id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
  if [ -n "$id" ]; then
    ids+=("$id")
    say "create  $(jq -c . <<<"$extra" | cut -c1-300): accepted, id $id"
  else
    say "create  $(jq -c . <<<"$extra" | cut -c1-300): REFUSED $status $(cut -c1-300 <<<"$body")"
  fi
}
# show <id>: the record as `/dns/retrieve/<zone>/<id>` states it.
show() {
  post "/dns/retrieve/$zone/$1"
  say "   stated: $(jq -c '.records[0] | {name, type, content, prio, ttl}' <<<"$body" 2>/dev/null | cut -c1-500)"
}
# drop_all: deletes every id of `ids`, then prints what is left under the label.
drop_all() {
  local id gone=0
  for id in "${ids[@]}"; do
    post "/dns/delete/$zone/$id"
    if [ "$(jq -r '.status // empty' <<<"$body" 2>/dev/null)" = SUCCESS ]; then
      gone=$((gone + 1))
    else
      say "   delete $id: $status $(cut -c1-200 <<<"$body")"
    fi
  done
  post "/dns/retrieve/$zone"
  left="$(jq -r --arg l "$label" '[.records[]? | select(.name|contains($l)) | .id] | join(" ")' <<<"$body" 2>/dev/null)"
  say "# deleted $gone of ${#ids[@]}; left with the label: ${left:-none}"
}

case "$mode" in
forms)
  say "# P2 porkbun forms, zone $zone, label $label, name server $ns, $(date -u +%FT%TZ)"
  ids=()
  # name (relative to the zone) | type | content | prio | ttl ("" for none)
  while IFS='|' read -r name type content prio ttl; do
    [ -n "$name" ] || continue
    extra="$(jq -cn --arg n "$name" --arg t "$type" --arg c "$content" --arg p "$prio" --arg l "$ttl" \
      '{name:$n, type:$t, content:$c}
       + (if $p == "" then {} else {prio:$p} end)
       + (if $l == "" then {} else {ttl:$l} end)')"
    say "create  $extra"
    post "/dns/create/$zone" "$extra"
    id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
    if [ -z "$id" ]; then say "   refused $status $(cut -c1-300 <<<"$body")"; sleep 1; continue; fi
    ids+=("$id")
    post "/dns/retrieve/$zone/$id"
    say "   status $status, record: $(jq -c '.records[0]' <<<"$body" 2>/dev/null | cut -c1-400)"
    sleep 1
  done <<RECORDS
$label|A|192.0.2.1||600
*.$label|A|192.0.2.2||600
below.$label|A|192.0.2.3||
v6.$label|AAAA|2001:DB8:0::1||600
alias.$label|CNAME|Target.Example.NET||600
alias-dot.$label|CNAME|target.example.net.||600
alias-apex.$label|CNAME|$zone||600
mx.$label|MX|mail.example.net|20|600
mx.$label|MX|Mail2.Example.NET.|10|600
mx-apex.$label|MX|$zone|10|600
sub.$label|NS|ns1.example.net||600
_sip._tcp.$label|SRV|20 5060 sip.example.net|10|600
_apex._tcp.$label|SRV|0 5060 $zone|10|600
$label|CAA|0 issue "letsencrypt.org"||600
caa.$label|CAA|128 iodef "mailto:security@example.net"||600
_25._tcp.$label|TLSA|3 1 1 0A1B2C3D||600
$label|TXT|zw-probe||600
RECORDS
  say "# the records under the label in one listing, in the order the API states them"
  post "/dns/retrieve/$zone"
  say "   status $status, top-level members: $(jq -c 'keys' <<<"$body" 2>/dev/null)"
  jq -c --arg l "$label" '.records[]? | select(.name|contains($l))' <<<"$body" 2>/dev/null \
    | while IFS= read -r r; do say "   $r"; done
  say "# served by $ns (the NS set below the label is a delegation: a referral is expected)"
  for q in "$label A" "x.$label A" "below.$label A" "v6.$label AAAA" "alias.$label CNAME" \
    "alias-dot.$label CNAME" "alias-apex.$label CNAME" "mx.$label MX" "mx-apex.$label MX" \
    "sub.$label NS" "_sip._tcp.$label SRV" "_apex._tcp.$label SRV" "$label CAA" "caa.$label CAA" \
    "_25._tcp.$label TLSA" "$label TXT"; do
    set -- $q
    say "   $1 $2: $(served "$1.$zone" "$2" | tr '\n' ';' | cut -c1-400)"
  done
  say "# delete by id"
  for id in "${ids[@]}"; do
    post "/dns/delete/$zone/$id"
    say "   $id: $status $(jq -r '.status // "?"' <<<"$body" 2>/dev/null)"
    sleep 1
  done
  post "/dns/retrieve/$zone"
  say "# left with the label: $(jq -r --arg l "$label" '[.records[]? | select(.name|contains($l)) | .id] | join(" ")' <<<"$body" 2>/dev/null)"
  ;;
page)
  sub="${2:?page make [N] | page drop [FILE]}"
  case "$sub" in
  make)
    # The documentation cited in the client (the spec, `/dns/retrieve/{domain}`) states no page
    # for the records of a domain: one answer holds them all. The only page size of the API is
    # that of `/domain/listAll`, 1000; N exceeds it in case the records page the same way.
    n="${3:-1010}"
    ids_file="$repo/live-logs/porkbun-page-$label.ids"
    say "# P5 porkbun page make, zone $zone, label $label, $n A records, ids in $ids_file, $(date -u +%FT%TZ)"
    made=0
    for i in $(seq 1 "$n"); do
      post "/dns/create/$zone" "$(jq -cn --arg n "p$i.$label" '{name:$n, type:"A", content:"192.0.2.1", ttl:"600"}')"
      id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
      if [ -z "$id" ]; then
        say "   create $i refused: $status $(cut -c1-300 <<<"$body"); stopping"
        break
      fi
      echo "$id" >>"$ids_file"
      made=$((made + 1))
      [ $((i % 100)) = 0 ] && say "   $i created"
      sleep 0.2
    done
    say "# $made created"
    post "/dns/retrieve/$zone"
    say "   listing: status $status, top-level members $(jq -c 'keys' <<<"$body" 2>/dev/null), records $(jq '.records|length' <<<"$body" 2>/dev/null), under the label $(jq --arg l "$label" '[.records[]? | select(.name|contains($l))]|length' <<<"$body" 2>/dev/null), distinct ids $(jq '[.records[]?.id]|unique|length' <<<"$body" 2>/dev/null), bytes $(wc -c <<<"$body")"
    say "   paging members of the answer, if any: $(jq -c 'del(.records)' <<<"$body" 2>/dev/null | cut -c1-300)"
    say "# delete them with: $0 page drop $ids_file"
    ;;
  drop)
    ids_file="${3:-$(ls -t "$repo"/live-logs/porkbun-page-*.ids 2>/dev/null | head -n1)}"
    [ -f "$ids_file" ] || { say "no id file"; exit 1; }
    plabel="$(basename "$ids_file" .ids)"; plabel="${plabel#porkbun-page-}"
    say "# P5 porkbun page drop, zone $zone, ids from $ids_file, $(date -u +%FT%TZ)"
    gone=0; kept=()
    while IFS= read -r id; do
      [ -n "$id" ] || continue
      post "/dns/delete/$zone/$id"
      if [ "$(jq -r '.status // empty' <<<"$body" 2>/dev/null)" = SUCCESS ]; then
        gone=$((gone + 1))
      else
        kept+=("$id"); say "   $id: $status $(cut -c1-200 <<<"$body")"
      fi
      sleep 0.2
    done <"$ids_file"
    say "# $gone deleted, ${#kept[@]} not"
    post "/dns/retrieve/$zone"
    say "# left with the label $plabel: $(jq -r --arg l "$plabel" '[.records[]? | select(.name|contains($l)) | .id] | join(" ")' <<<"$body" 2>/dev/null)"
    [ "${#kept[@]}" = 0 ] && rm -f "$ids_file"
    ;;
  *) echo "page make [N] | page drop [FILE]" >&2; exit 2 ;;
  esac
  ;;
rate)
  max="${2:-300}"; par="${3:-5}"
  say "# P6 porkbun rate, POST /ping, at most $max, $par at a time, $(date -u +%FT%TZ)"
  tmp="$(mktemp -d /var/tmp/zw-probe-rate.XXXXXX)"
  trap 'rm -rf "$tmp"' EXIT
  start="$(date +%s.%N)"; accepted=0; sent=0
  while [ "$sent" -lt "$max" ]; do
    batch=()
    for _ in $(seq 1 "$par"); do
      [ "$sent" -lt "$max" ] || break
      sent=$((sent + 1)); batch+=("$sent")
      ( keys | curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- \
          -D "$tmp/$sent.h" -o "$tmp/$sent.b" -w '%{http_code}' "$api/ping" >"$tmp/$sent.s" 2>&1 ) &
    done
    wait
    for k in "${batch[@]}"; do
      st="$(cat "$tmp/$k.s")"
      if [ "$st" = 200 ] && [ "$(jq -r '.status // empty' "$tmp/$k.b" 2>/dev/null)" = SUCCESS ]; then
        accepted=$((accepted + 1))
      else
        now="$(date +%s.%N)"
        say "# refused: request $k after $accepted accepted, $(awk -v a="$start" -v b="$now" 'BEGIN { printf "%.2f", b - a }') s"
        say "   status $st"
        while IFS= read -r h; do say "   header ${h%$'\r'}"; done <"$tmp/$k.h"
        say "   body $(head -c 600 "$tmp/$k.b")"
        say "# requests sent in all (some in flight with it): $sent; no further call"
        exit 0
      fi
    done
  done
  now="$(date +%s.%N)"
  say "# no refusal: $accepted accepted of $sent in $(awk -v a="$start" -v b="$now" 'BEGIN { printf "%.2f", b - a }') s"
  ;;
zone)
  say "# P4 porkbun zone, $(date -u +%FT%TZ)"
  for d in "$label.invalid" "example.com"; do
    post "/dns/retrieve/$d"
    say "   retrieve of a domain the account does not hold ($d): status $status, $(cut -c1-300 <<<"$body")"
    sleep 1
  done
  # A domain of the account with API access off, if there is one: found through the domain
  # listing, a read only; its name is not printed. Turning access off for a domain to show this
  # would change the account's settings, which this probe never does.
  post "/domain/listAll" '{"start":"0"}'
  say "   listAll: status $status, domains $(jq '.domains|length' <<<"$body" 2>/dev/null), api access off: $(jq '[.domains[]? | select((.apiAccess|tostring) as $a | $a == "0" or $a == "no")]|length' <<<"$body" 2>/dev/null)"
  off="$(jq -r '[.domains[]? | select((.apiAccess|tostring) as $a | $a == "0" or $a == "no") | .domain][0] // empty' <<<"$body" 2>/dev/null)"
  if [ -n "$off" ]; then
    post "/dns/retrieve/$off"
    say "   retrieve of a domain with API access off (name not printed): status $status, $(jq -c '{status, code, message}' <<<"$body" 2>/dev/null | sed "s/$off/<domain>/g" | cut -c1-300)"
  else
    say "   no domain of the account has API access off; it cannot be shown without changing the account's settings"
  fi
  ;;
pace)
  # Which fixed spacing of requests the API sustains: for each interval, slowest first, up to 60
  # pings one at a time, each sent at its slot (start + n x interval), stopped at the first
  # refusal. After a refusal, the recovery is measured with at most three pings (after 30, 90
  # and 210 s in all), and no faster series runs: it would only be refused sooner.
  say "# porkbun pace, POST /ping one at a time, intervals 1000 500 250 ms, $(date -u +%FT%TZ)"
  now_ms() { echo $(( $(date +%s%N) / 1000000 )); }
  secs() { awk -v ms="$1" 'BEGIN { printf "%.2f", ms / 1000 }'; }
  ping1() { # sets $pst and $pbody; true when accepted
    local out
    out="$(keys | curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- \
      -w '\n%{http_code}' "$api/ping" 2>&1)"
    pst="$(tail -n1 <<<"$out")"
    pbody="$(sed '$d' <<<"$out")"
    [ "$pst" = 200 ] && [ "$(jq -r '.status // empty' <<<"$pbody" 2>/dev/null)" = SUCCESS ]
  }
  first=1
  for iv in 1000 500 250; do
    if [ "$first" = 0 ]; then say "# 60 s before the next series"; sleep 60; fi
    first=0
    t0="$(now_ms)"; ok=0; refused=0
    for i in $(seq 1 60); do
      target=$(( t0 + (i - 1) * iv )); n="$(now_ms)"
      if [ "$n" -lt "$target" ]; then sleep "$(secs $(( target - n )))"; fi
      if ping1; then ok=$((ok + 1)); else refused=1; break; fi
    done
    el=$(( $(now_ms) - t0 ))
    if [ "$refused" = 0 ]; then
      say "interval $iv ms: $ok of 60 accepted in $(secs "$el") s, no refusal"
      continue
    fi
    say "interval $iv ms: refused at request $((ok + 1)) after $ok accepted in $(secs "$el") s: status $pst, first body line: $(head -n1 <<<"$pbody" | cut -c1-200)"
    waited=0; recovered=0
    for w in 30 60 120; do
      sleep "$w"; waited=$((waited + w))
      if ping1; then recovered=1; say "   accepted again after $waited s"; break; fi
      say "   still refused after $waited s: status $pst"
    done
    [ "$recovered" = 1 ] || say "   still refused after $waited s; stopping"
    say "# no faster series after a refusal"
    exit 0
  done
  ;;
pace2)
  # K9: the default spacing on the endpoint the client really calls. Zone reads one at a time,
  # each sent at its slot (start + n x interval), first every 1000 ms, then every 500 ms, up to
  # 120 each, stopped at the first refusal; the recovery as in `pace` (at most three reads).
  say "# porkbun pace2, GET /dns/retrieve/<zone> with the key headers, as the client reads, one at a time, 1000 then 500 ms, $(date -u +%FT%TZ)"
  read1() { # sets $pst and $pfirst; true when accepted
    local out
    out="$(jq -rn '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $c
        | "X-API-Key: \($c.api_key)\nX-Secret-API-Key: \($c.secret_api_key)"' \
      | curl -sS --max-time 40 -H @- -w '\n%{http_code}' "$api/dns/retrieve/$zone" 2>&1)"
    pst="$(tail -n1 <<<"$out")"
    pfirst="$(sed '$d' <<<"$out" | head -n1 | cut -c1-200)"
    [ "$pst" = 200 ] && [ "$(sed '$d' <<<"$out" | jq -r '.status // empty' 2>/dev/null)" = SUCCESS ]
  }
  results=()
  first=1
  for iv in 1000 500; do
    if [ "$first" = 0 ]; then say "# 60 s before the next series"; sleep 60; fi
    first=0
    t0="$(now_ms)"; ok=0; refused=0
    for i in $(seq 1 120); do
      target=$(( t0 + (i - 1) * iv )); n="$(now_ms)"
      if [ "$n" -lt "$target" ]; then sleep "$(secs $(( target - n )))"; fi
      if read1; then ok=$((ok + 1)); else refused=1; break; fi
    done
    el=$(( $(now_ms) - t0 ))
    if [ "$refused" = 0 ]; then
      say "interval $iv ms: $ok of 120 accepted in $(secs "$el") s ($(awk -v n="$ok" -v ms="$el" 'BEGIN { printf "%.2f", n * 1000 / ms }') a second), no refusal"
      results+=("$iv ms: 120/120")
      continue
    fi
    say "interval $iv ms: refused at read $((ok + 1)) after $ok accepted in $(secs "$el") s: status $pst, first body line: $pfirst"
    results+=("$iv ms: refused after $ok")
    waited=0; recovered=0
    for w in 30 60 120; do
      sleep "$w"; waited=$((waited + w))
      if read1; then recovered=1; say "   accepted again after $waited s"; break; fi
      say "   still refused after $waited s: status $pst"
    done
    [ "$recovered" = 1 ] || say "   still refused after $waited s; stopping"
    break
  done
  say "summary: pace2 ${results[*]}"
  ;;
deleg)
  # K1, K7: NS sets below the zone as the name servers refer to them; MX and NS content of all
  # digits, with and without a final dot, as stated and served.
  say "# porkbun deleg, zone $zone, label $label, name servers: $(tr '\n' ' ' <<<"$nss"), $(date -u +%FT%TZ)"
  mk "sub.$label" NS "ns1.example.net"
  mk "sub.$label" NS "ns2.example.net"
  mk "nsd.$label" NS "192.0.2.1"
  mk "nsdot.$label" NS "192.0.2.2."
  mk "mxd.$label" MX "192.0.2.1" 10
  mk "mxdot.$label" MX "192.0.2.2." 10
  for id in "${ids[@]}"; do show "$id"; done
  say "# 20 s for the name servers"
  sleep 20
  for q in "sub.$label NS" "x.sub.$label A" "nsd.$label NS" "nsdot.$label NS" "mxd.$label MX" "mxdot.$label MX"; do
    set -- $q
    say "   $1 $2:"
    served_all "$1.$zone" "$2"
  done
  drop_all
  say "summary: deleg: ${#ids[@]} created (sub NS x2, nsd NS, nsdot NS, mxd MX, mxdot MX); referrals and answers above"
  ;;
txt2)
  # K6, K10, K19: TXT content the client refuses or never sends, as raw content: accepted or
  # refused, stated, served (octets as dig spells them).
  say "# porkbun txt2, zone $zone, label $label, name server $ns, $(date -u +%FT%TZ)"
  tab="$(printf 'a\tb')"
  x255="$(printf 'x%.0s' $(seq 1 255))"; x256="${x255}x"
  i=0; made=()
  while IFS= read -r v; do
    i=$((i + 1)); rel="t$i.$label"
    [ "$v" = "<EMPTY>" ] && v=""
    [ "$v" = "<TAB>" ] && v="$tab"
    [ "$v" = "<X255>" ] && v="$x255"
    [ "$v" = "<X256>" ] && v="$x256"
    [ "$v" = "<Q255>" ] && v="\"$x255\""
    [ "$v" = "<Q256>" ] && v="\"$x256\""
    say "sent    t$i $(jq -cn --arg c "$v" '$c' | cut -c1-120)"
    before="${#ids[@]}"
    mk "$rel" TXT "$v"
    if [ "${#ids[@]}" -gt "$before" ]; then show "${ids[-1]}"; made+=("$rel"); fi
  done <<'VALUES'
<EMPTY>
""
"a\001b"
"a\009b"
<TAB>
"\200"
"\255"
a\qb
a\
a\1b
a\999b
"abc
abc"
"a" b "c"
"a\qb"
"a\999b"
"abc\"
<X255>
<X256>
<Q255>
<Q256>
VALUES
  say "# 20 s for the name servers"
  sleep 20
  for rel in "${made[@]}"; do say "   served $rel: $(served_txt "$rel.$zone")"; done
  drop_all
  say "summary: txt2: ${#ids[@]} of $i forms accepted; stated and served above"
  ;;
types)
  # K11 to K14: the types the client does not write, CAA forms it refuses, root and escaped host
  # names, one exchange or target at two priorities and a priority edited alone.
  say "# porkbun types, zone $zone, label $label, name server $ns, $(date -u +%FT%TZ)"
  sha1="0123456789abcdef0123456789abcdef01234567"
  sha256="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  mk "alias.$label" ALIAS "target.example.net"
  mk "sshfp.$label" SSHFP "1 1 $sha1"
  mk "https.$label" HTTPS "1 . alpn=h2"
  mk "svcb.$label" SVCB "1 svc.example.net. port=8443"
  mk "ds.$label" DS "12345 13 2 $sha256"
  mk "caa1.$label" CAA '0 issuemail "ca.example.net"'
  mk "caa2.$label" CAA '0 contactemail "security@example.net"'
  mk "caa3.$label" CAA '0 issue "ca.example.net; account=1"'
  mk "caa4.$label" CAA '0 issue "ca example net"'
  mk "caa5.$label" CAA '0 issue "ca\"example"'
  mk "caa6.$label" CAA '0 issue "ca\\example"'
  mk "nullmx.$label" MX "." 0
  mk "_null._tcp.$label" SRV "0 0 ." 0
  mk "esc.$label" CNAME 'a\.b.example.net'
  mk "twins.$label" MX "mx.example.net" 10
  twin_first="${ids[-1]:-}"
  mk "twins.$label" MX "mx.example.net" 20
  if [ -n "$twin_first" ]; then
    post "/dns/edit/$zone/$twin_first" "$(jq -cn --arg n "twins.$label" '{name:$n, type:"MX", content:"mx.example.net", prio:"30", ttl:"600"}')"
    say "edit    prio 10 -> 30 of $twin_first: $status $(cut -c1-200 <<<"$body")"
  fi
  for id in "${ids[@]}"; do show "$id"; done
  say "# 20 s for the name servers"
  sleep 20
  for q in "alias.$label A" "sshfp.$label SSHFP" "https.$label HTTPS" "svcb.$label SVCB" \
    "ds.$label DS" "caa1.$label CAA" "caa2.$label CAA" "caa3.$label CAA" "caa4.$label CAA" \
    "caa5.$label CAA" "caa6.$label CAA" "nullmx.$label MX" "_null._tcp.$label SRV" \
    "esc.$label CNAME" "twins.$label MX"; do
    set -- $q
    say "   $1 $2: $(served "$1.$zone" "$2" | tr '\n' ';' | cut -c1-400)"
  done
  drop_all
  say "summary: types: ${#ids[@]} of 17 creates accepted; stated and served above"
  ;;
api)
  # K3, K16, K17 (read-only part), K18: `listAll` paging and `notLocal`; request shapes the mock
  # answers by invention; a wrong secret. Writes only under the label, deleted by id.
  say "# porkbun api, zone $zone, label $label, $(date -u +%FT%TZ)"
  for start in 0 2 4 5 6; do
    post "/domain/listAll" "{\"start\":\"$start\"}"
    say "   listAll start=$start: status $status, count $(jq -c '.count // "absent"' <<<"$body" 2>/dev/null), domains $(jq '.domains|length' <<<"$body" 2>/dev/null), apiAccess $(jq -c '[.domains[]?.apiAccess]' <<<"$body" 2>/dev/null), notLocal $(jq -c '[.domains[]?.notLocal]' <<<"$body" 2>/dev/null)"
  done
  out="$(keys | curl -sS --max-time 40 -D - -o /dev/null -H 'Content-Type: application/json' -d @- "$api/ping" 2>&1)"
  say "   ping headers: $(grep -i '^x-ratelimit\|^ratelimit\|^retry-after' <<<"$out" | tr -d '\r' | tr '\n' ';' || true)"
  say "   (no X-RateLimit header above means none was sent)"
  mk "u1.$label" TXT "zw-probe" "" 600
  post "/dns/create/$zone" "$(jq -cn --arg n "u2.$label" '{name:$n, type:"TXT", content:"zw-probe", ttl:600, unknownMember:1}')"
  id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"; [ -n "$id" ] && ids+=("$id")
  say "create with an unknown member: $status $(cut -c1-200 <<<"$body")"
  post "/dns/create/$zone" "$(jq -cn --arg n "u3.$label" '{name:$n, type:"MX", content:"mx.example.net", ttl:600, prio:10}')"
  id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"; [ -n "$id" ] && ids+=("$id")
  say "create with ttl and prio as numbers: $status $(cut -c1-200 <<<"$body")"
  mk "u4.$label" A "not-an-address"
  mk "u5.$label.$zone" A "192.0.2.5"
  mk "U6.$label" A "192.0.2.6"
  for id in "${ids[@]}"; do show "$id"; done
  bad="$(jq -cn '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $c | {apikey:$c.api_key, secretapikey:"sk1_wrong-secret-for-a-probe"}')"
  for path in /ping "/dns/retrieve/$zone"; do
    out="$(curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- -w '\n%{http_code}' "$api$path" <<<"$bad" 2>&1)"
    say "   $path with a wrong secret: status $(tail -n1 <<<"$out"), $(sed '$d' <<<"$out" | jq -c '{status, code, message}' 2>/dev/null | cut -c1-250)"
  done
  drop_all
  say "summary: api: listAll at 5 offsets, ping headers, 6 request shapes, 2 wrong-secret calls; see above"
  ;;
rest)
  # What the client still refuses because it was not tried: TXT with the octet 0, CAA with the
  # tag issuevmc and with UTF-8 in the value, HTTPS in alias mode and with ipv4hint, SVCB with
  # mandatory, DS at a delegation, ALIAS next to an A record. Stated, served, deleted by id.
  say "# porkbun rest, zone $zone, label $label, name server $ns, $(date -u +%FT%TZ)"
  sha256="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  mk "t0.$label" TXT '"a\000b"'
  mk "caa1.$label" CAA '0 issuevmc "ca.example.net"'
  mk "caa2.$label" CAA '0 issue "caf\195\169"'
  mk "caa3.$label" CAA "0 issue \"café\""
  mk "https0.$label" HTTPS "0 svc.example.net."
  mk "https4.$label" HTTPS "1 . ipv4hint=192.0.2.1"
  mk "svcbm.$label" SVCB "1 svc.example.net. mandatory=port port=8443"
  mk "deleg.$label" NS "ns1.example.net"
  mk "deleg.$label" DS "12345 13 2 $sha256"
  mk "both.$label" A "192.0.2.7"
  mk "both.$label" ALIAS "target.example.net"
  for id in "${ids[@]}"; do show "$id"; done
  say "# 20 s for the name servers"
  sleep 20
  for q in "t0.$label TXT" "caa1.$label CAA" "caa2.$label CAA" "caa3.$label CAA" \
    "https0.$label HTTPS" "https4.$label HTTPS" "svcbm.$label SVCB" "deleg.$label DS" \
    "deleg.$label NS" "both.$label A" "both.$label CNAME"; do
    set -- $q
    say "   $1 $2: $(served "$1.$zone" "$2" | tr '\n' ';' | cut -c1-400)"
  done
  drop_all
  say "summary: rest: ${#ids[@]} of 11 creates accepted; stated and served above"
  ;;
ratelast)
  # K8, last of everything: pings five at a time to the first refusal, then nothing for 15
  # minutes and one ping; if still refused, nothing for 30 minutes and one more. At most three
  # requests after the first refusal besides those already in flight.
  say "# porkbun ratelast, POST /ping, $(date -u +%FT%TZ)"
  tmp="$(mktemp -d /var/tmp/zw-probe-rate.XXXXXX)"
  trap 'rm -rf "$tmp"' EXIT
  ping1() { keys | curl -sS --max-time 40 -o "$tmp/last.b" -w '%{http_code}' -H 'Content-Type: application/json' -d @- "$api/ping" 2>&1; }
  sent=0; accepted=0; start="$(now_ms)"; hit=""
  while [ "$sent" -lt 300 ] && [ -z "$hit" ]; do
    for k in 1 2 3 4 5; do
      sent=$((sent + 1))
      ( keys | curl -sS --max-time 40 -o "$tmp/$sent.b" -w '%{http_code}' -H 'Content-Type: application/json' -d @- "$api/ping" >"$tmp/$sent.s" 2>&1 ) &
    done
    wait
    for k in $(seq $((sent - 4)) "$sent"); do
      if [ "$(cat "$tmp/$k.s")" = 200 ]; then accepted=$((accepted + 1)); else hit="$k"; fi
    done
  done
  if [ -z "$hit" ]; then say "summary: ratelast: no refusal in $sent pings"; exit 0; fi
  refused_at="$(now_ms)"
  say "# first refusal: request $hit, status $(cat "$tmp/$hit.s"), after $accepted accepted in $(secs $(( refused_at - start ))) s"
  say "# nothing for 15 minutes"
  sleep 900
  st="$(ping1)"; say "   after 15 min: status $st"
  if [ "$st" != 200 ]; then
    say "# nothing for 30 more minutes"
    sleep 1800
    st="$(ping1)"; say "   after 45 min: status $st"
  fi
  say "summary: ratelast: refused at request $hit after $accepted accepted; after the wait: status $st"
  ;;
*)
  echo "forms | page make [N] | page drop [FILE] | rate [MAX] [PAR] | zone | pace | pace2 | deleg | txt2 | types | api | ratelast" >&2; exit 2 ;;
esac
