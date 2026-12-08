#!/usr/bin/env bash
# Standard probes of DigitalOcean (TESTING_PROVIDERS.md, section 7). Never add
# `set -x`: it would print the token. The token goes to curl as a header on standard input
# (`-H @-`) only, and every line written to the terminal or the log passes `mask`.
#
# Usage:
#   live-probe-std-digitalocean.sh txt     P1, the forms not yet probed: a space at the start,
#                                                 at the end, two spaces in a row, an empty value, a
#                                                 tab: stored, listed, served by each name server
#   live-probe-std-digitalocean.sh forms   P2: raw record objects of A, AAAA, NS, SRV and a
#                                                 wildcard: letter case (sent in upper case), the
#                                                 order of two values, the form of names
#   live-probe-std-digitalocean.sh ttl     P3: the ladder none, 0, 1, 29, 30, 86401,
#                                                 2147483647: stored, listed, served by each server
#   live-probe-std-digitalocean.sh zone    P4: is there a zone identifier besides the name
#   live-probe-std-digitalocean.sh token   one GET /v2/account with a well-formed wrong token
#   live-probe-std-digitalocean.sh ns      an NS set under the label: what each name server
#                                                 answers for it (answer and authority sections)
#   live-probe-std-digitalocean.sh apex    CNAME, MX, NS and SRV whose target is the zone
#                                                 itself (is it ever stated as `@`?); the SOA as listed
#   live-probe-std-digitalocean.sh edits   updates: a record id just deleted and one never
#                                                 given (`404`?); NS, CNAME and CAA edits with the type
#                                                 and `ttl` only
#   live-probe-std-digitalocean.sh refuse  one request per rule the mock or the client assumes:
#                                                 CAA forms, tags and flags, TXT control characters,
#                                                 host names without the final dot, missing or wrong
#                                                 fields, names with a trailing dot, other types,
#                                                 `per_page` and `page` out of range
#   live-probe-std-digitalocean.sh filters the `name` and `type` filters of the record listing
#                                                 (exact, case, trailing dot, relative, prefix, suffix,
#                                                 substring) and `meta.total` and `links` under them
#                                                 at `per_page` 2
#   live-probe-std-digitalocean.sh rate    P6 (run LAST: it may block the account): a burst of
#                                                 reads to the first `429` (at most 300), the wait it
#                                                 states, one read, then 100 reads at one a second
#                                                 (stopped at the first refusal); reads only
#
# Every write is below a random label `zwprobe-<hex>` of ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE, never at
# the zone itself, and is deleted by id (also when the script is interrupted). A name is asked at
# the name servers only after its create: a negative answer is cached for the SOA minimum.
# PROBE_DNS_TIMEOUT (seconds, default 120, the client's default propagation timeout) bounds the
# wait for each name server.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || { echo "env file must be mode 600" >&2; exit 2; }
eval "$(grep -E "^ZONEWRIGHT_LIVE_DIGITALOCEAN_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="${ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE:?ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE is not set}"
zone="${zone%.}"
api="https://api.digitalocean.com/v2"
mode="${1:?txt|forms|ttl|zone|token|ns|apex|edits|refuse|filters|rate|rate2|served}"
dns_timeout="${PROBE_DNS_TIMEOUT:-120}"
mkdir -p "$repo/live-logs"
log="$repo/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-digitalocean-std-$mode.log"
label="zwprobe-$(openssl rand -hex 4)"

# Replaces the token wherever it appears (an answer that echoes it).
mask() {
  jq -Rr '($ENV.ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS|fromjson).api_token as $t
    | if ($t|length) > 0 then split($t) | join("<api_token>") else . end'
}
say() { printf '%s\n' "$*" | mask | tee -a "$log"; }

# The authorization header, on standard output (piped to curl, never printed).
hdr() { jq -rn '"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS|fromjson).api_token'; }

# req <method> <path> [JSON body]: sets $status and $body.
req() {
  local out
  if [ $# -ge 3 ]; then
    out="$(hdr | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X "$1" \
      -d "$3" -w '\n%{http_code}' "$api$2" 2>&1)"
  else
    out="$(hdr | curl -sS --max-time 40 -H @- -X "$1" -w '\n%{http_code}' "$api$2" 2>&1)"
  fi
  status="$(tail -n1 <<<"$out")"
  body="$(sed '$d' <<<"$out")"
  sleep 0.3
}

# The zone's authoritative name servers, from the public NS set.
mapfile -t nss < <(dig +short NS "$zone." @1.1.1.1 | sed 's/\.$//' | sort)

# Records this run created, deleted by id at the end or on interruption.
ids=()
created=0
refused=0
summary="$mode: did not finish"

# create <JSON body>: creates a record; sets $id (empty when refused) and records the id.
create() {
  req POST "/domains/$zone/records" "$1"
  id="$(jq -r '.domain_record.id // empty' <<<"$body" 2>/dev/null)"
  if [ -n "$id" ]; then
    ids+=("$id"); created=$((created + 1))
  else
    refused=$((refused + 1))
  fi
}

# served <fqdn> <type>: asks every name server until its answer section is not empty or the
# timeout has passed, and prints each server's answer, with the time it took.
served() {
  local fqdn="$1" type="$2" ns start ans now
  if [ "${#nss[@]}" = 0 ]; then say "   served: no name server of the zone found"; return; fi
  for ns in "${nss[@]}"; do
    start="$(date +%s)"; ans=""
    while :; do
      ans="$(dig +norec +noall +answer +tries=2 +time=3 "$type" "$fqdn." "@$ns" 2>&1 \
        | tr '\t' ' ' | tr '\n' ';')"
      now="$(date +%s)"
      [ -n "$ans" ] && break
      [ $((now - start)) -ge "$dns_timeout" ] && break
      sleep 5
    done
    if [ -n "$ans" ]; then
      say "   served by $ns after $((now - start)) s: $(cut -c1-600 <<<"$ans")"
    else
      say "   served by $ns: nothing within $dns_timeout s"
    fi
  done
}

# The records of the zone whose name lies under the label, as `id name type data ttl`, every page.
left_under_label() {
  local page=1 out=""
  while :; do
    req GET "/domains/$zone/records?per_page=200&page=$page"
    [ "$status" = 200 ] || { echo "listing page $page: status $status"; return; }
    out+="$(jq -r --arg l "$label" '.domain_records[] | select(.name|test("(^|\\.)" + $l + "$"; "i"))
      | "\(.id) \(.name) \(.type) \(.data|tojson) \(.ttl)"' <<<"$body" 2>/dev/null)"$'\n'
    jq -e '.links.pages.next' <<<"$body" >/dev/null 2>&1 || break
    page=$((page + 1))
  done
  sed '/^$/d' <<<"$out"
}

cleanup() {
  [ "${#ids[@]}" = 0 ] && return
  say "# delete by id"
  local id
  for id in "${ids[@]}"; do
    req DELETE "/domains/$zone/records/$id"
    say "   $id: $status"
  done
  ids=()
  local left
  left="$(left_under_label)"
  say "# left under the label $label: ${left:-nothing}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say "# digitalocean $mode, label $label, ${#nss[@]} name servers, $(date -u +%FT%TZ)"

case "$mode" in
txt)
  say "# P1, the forms not yet probed; TTL 30 (accepted); each record at a name of its own"
  i=0
  # description | data (printf %b escapes: \t is a tab, \x20 a space that an editor cannot strip)
  while IFS='|' read -r what data; do
    [ -n "$what" ] || continue
    i=$((i + 1)); rel="t$i.$label"
    printf -v z255 '%255s' ''; z255="${z255// /z}"
    data="${data//@255@/$z255}"; data="${data//@256@/${z255}y}"
    data="$(printf '%b' "$data")"
    create "$(jq -cn --arg n "$rel" --arg d "$data" '{type:"TXT", name:$n, data:$d, ttl:30}')"
    say "$what: sent $(jq -cn --arg d "$data" '$d')"
    if [ -z "$id" ]; then
      say "   refused $status: $(jq -c '{id, message}' <<<"$body" 2>/dev/null | cut -c1-300)"
      continue
    fi
    say "   stored $status: data $(jq -c '.domain_record.data' <<<"$body") name $(jq -c '.domain_record.name' <<<"$body")"
    req GET "/domains/$zone/records/$id"
    say "   listed $status: data $(jq -c '.domain_record.data' <<<"$body")"
    served "$rel.$zone" TXT
  done <<'FORMS'
a space at the start|\x20zw-probe-lead
a space at the end|zw-probe-trail\x20
two spaces in a row|zw-probe  two
an empty value|
a tab|zw-probe\ttab
a quote at the start only|"zw-probe-open
a quote at the end only|zw-probe-close"
exactly 255 octets|@255@
exactly 256 octets|@256@
a line feed|zw-probe\nlf
a carriage return|zw-probe\rcr
the octet 0x01|zw-probe\x01soh
the octet 0x07|zw-probe\x07bel
the octet 0x7f|zw-probe\x7fdel
FORMS
  summary="txt: $created of $i forms accepted, $refused refused; per form above"
  ;;
forms)
  say "# P2, raw record objects; names and values sent in upper case where they hold letters"
  upper_label="$(tr '[:lower:]' '[:upper:]' <<<"$label")"
  # name relative to the zone | type | data | extra JSON members
  while IFS='|' read -r name type data extra; do
    [ -n "$name" ] || continue
    [ -n "$extra" ] || extra='{}'
    create "$(jq -cn --arg n "$name" --arg t "$type" --arg d "$data" --argjson x "$extra" \
      '{type:$t, name:$n, data:$d, ttl:30} + $x')"
    say "$type at $name, data $data: status $status"
    if [ -z "$id" ]; then
      say "   refused: $(jq -c '{id, message}' <<<"$body" 2>/dev/null | cut -c1-300)"
      continue
    fi
    say "   create answer: $(jq -c '.domain_record' <<<"$body" | cut -c1-400)"
    req GET "/domains/$zone/records/$id"
    say "   read by id:    $(jq -c '.domain_record' <<<"$body" | cut -c1-400)"
  done <<RECORDS
UP.$upper_label|A|192.0.2.2|
UP.$upper_label|A|192.0.2.1|
*.$label|A|192.0.2.3|
v6.$label|AAAA|2001:DB8::AB|
sub.$label|NS|NS1.EXAMPLE.NET.|
_SIP._TCP.$upper_label|SRV|SIP.EXAMPLE.NET.|{"priority":10,"weight":20,"port":5060}
RECORDS
  say "# the filtered listings, values in the order the API states them"
  for q in "A up.$label" "A *.$label" "AAAA v6.$label" "NS sub.$label" "SRV _sip._tcp.$label"; do
    read -r type rel <<<"$q"
    req GET "/domains/$zone/records?type=$type&name=$(jq -rn --arg n "$rel.$zone" '$n|@uri')"
    say "   $type $rel: status $status, total $(jq -c '.meta.total' <<<"$body" 2>/dev/null): $(jq -c '[.domain_records[]? | {id, name, data, priority, port, weight, ttl}]' <<<"$body" 2>/dev/null | cut -c1-600)"
  done
  summary="forms: $created records created, $refused refused; raw objects and listings above"
  ;;
ttl)
  say "# P3, the TTL ladder; one A record per step at a name of its own; asked only after the create"
  steps=0
  for ttl in none 0 1 29 30 86401 2147483647; do
    steps=$((steps + 1)); rel="ttl-$ttl.$label"
    if [ "$ttl" = none ]; then
      create "$(jq -cn --arg n "$rel" '{type:"A", name:$n, data:"192.0.2.30"}')"
    else
      create "$(jq -cn --arg n "$rel" --argjson t "$ttl" '{type:"A", name:$n, data:"192.0.2.30", ttl:$t}')"
    fi
    say "ttl $ttl: status $status"
    if [ -z "$id" ]; then
      say "   refused: $(jq -c '{id, message}' <<<"$body" 2>/dev/null | cut -c1-300)"
      continue
    fi
    say "   stored ttl $(jq -c '.domain_record.ttl' <<<"$body")"
    req GET "/domains/$zone/records/$id"
    say "   listed ttl $(jq -c '.domain_record.ttl' <<<"$body")"
    served "$rel.$zone" A
  done
  summary="ttl: $created of $steps steps accepted, $refused refused; stored and served TTLs above"
  ;;
zone)
  say "# P4: is a zone addressed by anything but its name?"
  # One read of the zone's own object, to show its members; nothing is written.
  req GET "/domains/$zone"
  members="$(jq -c '.domain | keys' <<<"$body" 2>/dev/null)"
  say "   GET /domains/<zone>: status $status, members $members"
  if jq -e '.domain | has("id") or has("uuid") or has("urn")' <<<"$body" >/dev/null 2>&1; then
    say "   the zone object carries an identifier: P4 applies, and this script does not probe it"
    summary="zone: an identifier exists ($members); a probe of a deleted zone's identifier is still to be written"
  else
    say "   NOT APPLICABLE: DigitalOcean addresses a domain by its name only (/v2/domains/{domain_name}, its records under /v2/domains/{domain_name}/records; the client's api.rs), and the domain object has no identifier; a deleted and recreated zone has the same address, so there is no old identifier to ask"
    summary="zone: NOT APPLICABLE (zones are addressed by name only)"
  fi
  ;;
token)
  say "# one GET /v2/account with a well-formed token that is not the account's (never printed)"
  wrong="dop_v1_$(openssl rand -hex 32)"
  out="$(printf 'Authorization: Bearer %s\n' "$wrong" | curl -sS --max-time 40 -H @- \
    -w '\n%{http_code}' "$api/account" 2>&1)"
  unset wrong
  status="$(tail -n1 <<<"$out")"; body="$(sed '$d' <<<"$out")"
  say "   status $status, body $(jq -c '{id, message}' <<<"$body" 2>/dev/null | cut -c1-300)"
  summary="token: a wrong token at /v2/account answered $status"
  ;;
ns)
  say "# an NS set under the label (a delegation to names that serve nothing); asked only after the create"
  for target in ns1.example.net. ns2.example.net.; do
    create "$(jq -cn --arg n "sub.$label" --arg d "$target" '{type:"NS", name:$n, data:$d, ttl:30}')"
    say "NS sub.$label -> $target: status $status ${id:+id kept}"
  done
  for ns in "${nss[@]}"; do
    start="$(date +%s)"; out=""
    while :; do
      out="$(dig +norec +noall +answer +authority +additional +tries=2 +time=3 NS "sub.$label.$zone." "@$ns" 2>&1 | tr '\t' ' ' | tr '\n' ';')"
      now="$(date +%s)"
      [ -n "$out" ] && break
      [ $((now - start)) -ge "$dns_timeout" ] && break
      sleep 5
    done
    flags="$(dig +norec +tries=2 +time=3 NS "sub.$label.$zone." "@$ns" 2>&1 | grep -E '^;; flags|status:' | tr '\n' ' ')"
    say "   $ns after $((now - start)) s: ${out:-nothing}; $flags"
    say "   $ns, A below the cut: $(dig +norec +noall +answer +authority +tries=2 +time=3 A "x.sub.$label.$zone." "@$ns" 2>&1 | tr '\t' ' ' | tr '\n' ';')"
  done
  summary="ns: $created of 2 NS records created; the servers' sections above"
  ;;
apex)
  say "# targets equal to the zone itself, as stated by the API; the SOA as listed (read only)"
  # type | name | data | extra
  while IFS='|' read -r type name data extra; do
    [ -n "$type" ] || continue
    [ -n "$extra" ] || extra='{}'
    create "$(jq -cn --arg t "$type" --arg n "$name" --arg d "$data" --argjson x "$extra" \
      '{type:$t, name:$n, data:$d, ttl:30} + $x')"
    say "$type $name -> $data: status $status, stated data $(jq -c '.domain_record.data // .message' <<<"$body" 2>/dev/null)"
    if [ -n "$id" ]; then
      req GET "/domains/$zone/records/$id"
      say "   read by id: data $(jq -c '.domain_record.data' <<<"$body")"
    fi
  done <<RECORDS
CNAME|alias.$label|$zone.|
MX|mx.$label|$zone.|{"priority":10}
NS|sub.$label|$zone.|
SRV|_x._tcp.$label|$zone.|{"priority":1,"weight":2,"port":3}
RECORDS
  req GET "/domains/$zone/records?type=CNAME&name=$(jq -rn --arg n "alias.$label.$zone" '$n|@uri')"
  say "   listing of the CNAME: $(jq -c '[.domain_records[]? | {name, data}]' <<<"$body" 2>/dev/null)"
  req GET "/domains/$zone/records?type=SOA"
  say "   SOA as listed: status $status $(jq -c '[.domain_records[]? | {name, data, ttl, priority, port, weight, flags, tag}]' <<<"$body" 2>/dev/null)"
  summary="apex: $created of 4 created; stated forms and the SOA above"
  ;;
edits)
  say "# updates of an id just deleted and of an id never given; edits with the type and ttl only"
  create "$(jq -cn --arg n "gone.$label" '{type:"A", name:$n, data:"192.0.2.9", ttl:30}')"
  gone="$id"
  if [ -n "$gone" ]; then
    req DELETE "/domains/$zone/records/$gone"; say "   delete of the new A: $status"
    kept=(); for k in "${ids[@]}"; do [ "$k" = "$gone" ] || kept+=("$k"); done; ids=("${kept[@]}")
    req PATCH "/domains/$zone/records/$gone" '{"type":"A","ttl":60}'
    say "   PATCH of the id just deleted: status $status, body $(jq -c '{id, message}' <<<"$body" 2>/dev/null)"
    req DELETE "/domains/$zone/records/$gone"
    say "   DELETE of it again: status $status, body $(jq -c '{id, message}' <<<"$body" 2>/dev/null)"
  fi
  req PATCH "/domains/$zone/records/1" '{"type":"A","ttl":60}'
  say "   PATCH of the id 1 (never given in this zone): status $status, body $(jq -c '{id, message}' <<<"$body" 2>/dev/null)"
  while IFS='|' read -r type name data extra; do
    [ -n "$type" ] || continue
    [ -n "$extra" ] || extra='{}'
    create "$(jq -cn --arg t "$type" --arg n "$name" --arg d "$data" --argjson x "$extra" \
      '{type:$t, name:$n, data:$d, ttl:30} + $x')"
    if [ -z "$id" ]; then say "$type create refused: $status $(jq -c '.message' <<<"$body" 2>/dev/null)"; continue; fi
    req PATCH "/domains/$zone/records/$id" "$(jq -cn --arg t "$type" '{type:$t, ttl:60}')"
    say "$type edit with type and ttl only: status $status, $(jq -c '.domain_record // {id, message} | {data, ttl, flags, tag, id, message}' <<<"$body" 2>/dev/null)"
  done <<RECORDS
NS|sub.$label|ns1.example.net.|
CNAME|alias.$label|target.example.net.|
CAA|caa.$label|letsencrypt.org.|{"flags":0,"tag":"issue"}
CAA|iodef.$label|mailto:security@example.net|{"flags":0,"tag":"iodef"}
RECORDS
  summary="edits: the answers above"
  ;;
refuse)
  say "# one request per rule; anything created is deleted by id at the end"
  n=0
  # what | type | name (relative, under the label) | data | extra JSON members
  while IFS='|' read -r what type name data extra; do
    [ -n "$what" ] || continue
    n=$((n + 1))
    [ -n "$extra" ] || extra='{}'
    data="$(printf '%b' "$data")"
    payload="$(jq -cn --arg t "$type" --arg n "$name" --arg d "$data" --argjson x "$extra" \
      '{type:$t, name:$n, data:$d, ttl:30} + $x | with_entries(select(.value != "@omit@"))')"
    create "$payload"
    if [ -n "$id" ]; then
      say "$what: ACCEPTED $status: $(jq -c '.domain_record | {name, type, data, priority, port, weight, flags, tag, ttl}' <<<"$body" | cut -c1-300)"
    else
      say "$what: refused $status: $(jq -c '{id, message}' <<<"$body" 2>/dev/null | cut -c1-300)"
    fi
  done <<RECORDS
CAA issue with parameters|CAA|c1.$label|ca.example.net; account=1|{"flags":0,"tag":"issue"}
CAA issue ;|CAA|c2.$label|;|{"flags":0,"tag":"issue"}
CAA issue empty|CAA|c3.$label||{"flags":0,"tag":"issue"}
CAA issue with two final dots|CAA|c4.$label|ca.example.net..|{"flags":0,"tag":"issue"}
CAA issue an address|CAA|c5.$label|192.0.2.1.|{"flags":0,"tag":"issue"}
CAA issue without the final dot|CAA|c6.$label|ca.example.net|{"flags":0,"tag":"issue"}
CAA tag issuemail|CAA|c7.$label|ca.example.net.|{"flags":0,"tag":"issuemail"}
CAA tag contactemail|CAA|c8.$label|security@example.net|{"flags":0,"tag":"contactemail"}
CAA flags 1|CAA|c9.$label|ca.example.net.|{"flags":1,"tag":"issue"}
CAA flags 64|CAA|c10.$label|ca.example.net.|{"flags":64,"tag":"issue"}
CAA flags 255|CAA|c11.$label|ca.example.net.|{"flags":255,"tag":"issue"}
CAA flags 256|CAA|c12.$label|ca.example.net.|{"flags":256,"tag":"issue"}
MX without the final dot|MX|m1.$label|mail.example.net|{"priority":10}
CNAME without the final dot|CNAME|n1.$label|target.example.net|
NS without the final dot|NS|s1.$label|ns1.example.net|
SRV without the final dot|SRV|_a._tcp.$label|sip.example.net|{"priority":1,"weight":2,"port":3}
MX root target|MX|m2.$label|.|{"priority":0}
SRV root target|SRV|_b._tcp.$label|.|{"priority":0,"weight":0,"port":0}
no type|@omit@|f1.$label|192.0.2.1|
a type outside the list|XYZ|f2.$label|192.0.2.1|
TLSA|TLSA|_443._tcp.$label|3 1 1 abab|
DS|DS|f3.$label|12345 13 2 abab|
HTTPS|HTTPS|f4.$label|1 . alpn="h2"|
SSHFP|SSHFP|f5.$label|4 2 abab|
ALIAS|ALIAS|f6.$label|target.example.net.|
SOA below the label|SOA|f7.$label|ns1.example.net. admin.example.net. 1 7200 3600 1209600 300|
A without data|A|f8.$label|@omit@|
A data not an address|A|f9.$label|not-an-address|
AAAA data an IPv4 address|AAAA|f10.$label|192.0.2.1|
SRV priority 70000|SRV|_c._tcp.$label|sip.example.net.|{"priority":70000,"weight":0,"port":1}
SRV port missing|SRV|_d._tcp.$label|sip.example.net.|{"priority":1,"weight":0}
SRV weight 65536|SRV|_e._tcp.$label|sip.example.net.|{"priority":1,"weight":65536,"port":1}
MX priority missing|MX|m3.$label|mail.example.net.|
TTL a string|A|f11.$label|192.0.2.1|{"ttl":"abc"}
TXT without name|TXT|@omit@|zw-probe|
a name with a final dot inside the domain|A|f12.$label.$zone.|192.0.2.1|
a name with a final dot outside the domain|A|f13.$label.example.net.|192.0.2.1|
a name in upper case with spaces around|A| F14.$label |192.0.2.1|
RECORDS
  # Updates the mock refuses: a TTL that is not an integer, a change of the type.
  create "$(jq -cn --arg n "u1.$label" '{type:"A", name:$n, data:"192.0.2.1", ttl:30}')"
  if [ -n "$id" ]; then
    req PATCH "/domains/$zone/records/$id" '{"type":"A","ttl":"abc"}'
    say "update with a TTL that is a string: $status $(jq -c '.domain_record.ttl // {id, message}' <<<"$body" 2>/dev/null)"
    req PATCH "/domains/$zone/records/$id" '{"type":"AAAA","data":"2001:db8::1"}'
    say "update that changes the type: $status $(jq -c '.domain_record | {type, data} // {id, message}' <<<"$body" 2>/dev/null)"
    req PATCH "/domains/$zone/records/$id" '{"type":"A","ttl":29}'
    say "update with a TTL of 29: $status $(jq -c '.domain_record.ttl // {id, message}' <<<"$body" 2>/dev/null)"
  fi
  for q in "per_page=0" "per_page=201" "page=0" "per_page=200&page=999"; do
    req GET "/domains/$zone/records?$q"
    say "listing with $q: status $status, items $(jq -c '.domain_records|length' <<<"$body" 2>/dev/null), meta $(jq -c '.meta' <<<"$body" 2>/dev/null), message $(jq -c '.message' <<<"$body" 2>/dev/null)"
  done
  summary="refuse: $n rules tried, $created accepted (deleted), $refused refused; per rule above"
  ;;
filters)
  say "# the listing filters: names that are prefixes, suffixes and substrings of one another"
  # name | type | data
  while IFS='|' read -r name type data; do
    [ -n "$name" ] || continue
    create "$(jq -cn --arg t "$type" --arg n "$name" --arg d "$data" '{type:$t, name:$n, data:$d, ttl:30}')"
    say "create $type $name: $status"
  done <<RECORDS
pre.$label|A|192.0.2.1
pre.$label|A|192.0.2.2
pre.$label|A|192.0.2.3
pre.$label|TXT|zw-probe-1
pre.$label|TXT|zw-probe-2
pre-x.$label|A|192.0.2.4
x-pre.$label|A|192.0.2.5
a.pre.$label|A|192.0.2.6
pre.a.$label|A|192.0.2.7
prefix.$label|A|192.0.2.8
pr.$label|A|192.0.2.9
$label|A|192.0.2.10
RECORDS
  upper="$(tr '[:lower:]' '[:upper:]' <<<"pre.$label.$zone")"
  for q in "name=pre.$label.$zone" "name=pre.$label.$zone&type=A" "name=pre.$label.$zone&type=TXT" \
    "name=$upper" "name=pre.$label.$zone." "name=pre.$label" "name=pre" "name=$label.$zone" \
    "type=A&name=pr.$label.$zone"; do
    path="/domains/$zone/records?per_page=2&${q//\*/%2A}"
    page=1; names=""
    while :; do
      req GET "$path&page=$page"
      [ "$status" = 200 ] || { say "   $q: page $page status $status $(jq -c '{id, message}' <<<"$body" 2>/dev/null)"; break; }
      names+="$(jq -r '[.domain_records[] | "\(.name)/\(.type)"] | join(",")' <<<"$body" 2>/dev/null) "
      say "   $q page $page: items $(jq '.domain_records|length' <<<"$body"), meta $(jq -c '.meta' <<<"$body"), link keys $(jq -c '.links.pages // {} | keys' <<<"$body")"
      jq -e '.links.pages.next' <<<"$body" >/dev/null 2>&1 || break
      page=$((page + 1))
      [ "$page" -le 10 ] || break
    done
    say "   $q: listed ${names:-nothing}"
  done
  summary="filters: $created records; per filter above"
  ;;
rate)
  say "# P6 (last): reads only, GET /domains/<zone>/records?per_page=1"
  tmp="$(mktemp -d /var/tmp/zw-probe-rate.XXXXXX)"
  trap 'rm -rf "$tmp"; cleanup' EXIT
  one() { # sets $st and the headers in $tmp/h
    st="$(hdr | curl -sS --max-time 40 -H @- -D "$tmp/h" -o "$tmp/b" -w '%{http_code}' \
      "$api/domains/$zone/records?per_page=1" 2>&1)"
  }
  t0="$(date +%s.%N)"; ok=0; wait=""
  for i in $(seq 1 300); do
    one
    if [ "$st" = 200 ]; then ok=$((ok + 1)); continue; fi
    el="$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
    say "burst: refused at request $i after $ok accepted in $el s: status $st"
    while IFS= read -r h; do say "   header ${h%$'\r'}"; done <"$tmp/h"
    say "   body $(head -c 300 "$tmp/b")"
    wait="$(grep -i '^retry-after:' "$tmp/h" | tr -dc '0-9')"
    break
  done
  if [ -z "$wait" ] && [ "$st" = 200 ]; then
    say "burst: no refusal within 300 requests ($ok accepted)"
  fi
  if [ -n "$wait" ]; then
    say "# waiting the stated $wait s, then one read"
    sleep "$wait"; one
    say "after the wait: status $st, $(grep -i '^ratelimit-remaining' "$tmp/h" | tr -d '\r')"
  fi
  say "# sustained: 100 reads at one a second, stopped at the first refusal"
  ok=0; t0="$(date +%s.%N)"
  for i in $(seq 1 100); do
    one
    if [ "$st" != 200 ]; then
      say "sustained: refused at request $i after $ok: status $st, $(grep -i '^retry-after' "$tmp/h" | tr -d '\r')"
      break
    fi
    ok=$((ok + 1)); sleep 1
  done
  el="$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
  say "sustained: $ok accepted in $el s"
  summary="rate: burst refused ${wait:+after the stated wait $wait s }and sustained $ok of 100 accepted"
  ;;
served)
  say "# the forms the refuse mode saw accepted that the client refuses or never sent: what the name servers serve"
  while IFS='|' read -r what type name data extra; do
    [ -n "$what" ] || continue
    [ -n "$extra" ] || extra='{}'
    create "$(jq -cn --arg t "$type" --arg n "$name" --arg d "$data" --argjson x "$extra" \
      '{type:$t, name:$n, data:$d, ttl:30} + $x')"
    if [ -z "$id" ]; then say "$what: refused $status $(jq -c '.message' <<<"$body" 2>/dev/null)"; continue; fi
    say "$what: status $status, stated data $(jq -c '.domain_record.data' <<<"$body")"
    served "$name.$zone" "$type"
  done <<RECORDS
CAA issue ;|CAA|c2.$label|;|{"flags":0,"tag":"issue"}
CAA issuewild ;|CAA|c3.$label|;|{"flags":0,"tag":"issuewild"}
CAA issue an address|CAA|c5.$label|192.0.2.1.|{"flags":0,"tag":"issue"}
CAA flags 1|CAA|c9.$label|ca.example.net.|{"flags":1,"tag":"issue"}
CAA flags 255|CAA|c11.$label|ca.example.net.|{"flags":255,"tag":"issue"}
SRV root target|SRV|_b._tcp.$label|.|{"priority":0,"weight":0,"port":0}
RECORDS
  summary="served: the answers above"
  ;;
rate2)
  say "# P6 (last), the read after the stated wait: reads only, 16 at a time to the first 429"
  tmp="$(mktemp -d /var/tmp/zw-probe-rate2.XXXXXX)"
  trap 'rm -rf "$tmp"; cleanup' EXIT
  t0="$(date +%s.%N)"; sent=0; refused=""
  while [ "$sent" -lt 400 ] && [ -z "$refused" ]; do
    for k in $(seq 1 16); do
      n=$((sent + k))
      ( hdr | curl -sS --max-time 40 -H @- -D "$tmp/$n.h" -o "$tmp/$n.b" -w '%{http_code}' \
          "$api/domains/$zone/records?per_page=1" >"$tmp/$n.s" 2>&1 ) &
    done
    wait
    for k in $(seq 1 16); do
      n=$((sent + k))
      if [ "$(cat "$tmp/$n.s")" = 429 ] && [ -z "$refused" ]; then refused="$n"; fi
    done
    sent=$((sent + 16))
  done
  el="$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
  if [ -z "$refused" ]; then
    say "burst: no refusal within $sent requests in $el s"
    summary="rate2: no refusal within $sent requests"
  else
    say "burst: first 429 at request $refused of $sent sent in $el s"
    while IFS= read -r h; do say "   header ${h%$'\r'}"; done <"$tmp/$refused.h"
    say "   body $(head -c 300 "$tmp/$refused.b")"
    wait_s="$(grep -i '^retry-after:' "$tmp/$refused.h" | tr -dc '0-9')"
    say "# waiting the stated ${wait_s:-?} s, then one read"
    sleep "${wait_s:-60}"
    st="$(hdr | curl -sS --max-time 40 -H @- -D "$tmp/after.h" -o /dev/null -w '%{http_code}' \
      "$api/domains/$zone/records?per_page=1" 2>&1)"
    say "after the wait: status $st, $(grep -i '^ratelimit-remaining' "$tmp/after.h" | tr -d '\r')"
    summary="rate2: 429 at request $refused, retry-after ${wait_s:-none}, then $st"
  fi
  ;;
*)
  echo "txt | forms | ttl | zone | token | ns | apex | edits | refuse | filters | rate | rate2 | served" >&2; exit 2 ;;
esac

cleanup
say "summary: $summary"
