#!/usr/bin/env bash
# Standard probes of Cloudflare (TESTING_PROVIDERS.md, section 7). Never add
# `set -x`: it would print the token. The token goes to curl as a header on standard input
# (`-H @-`) only, and every line written to the terminal or the log passes `mask`.
#
# The zone is a production domain with real records: every write is below a random label
# `zwprobe-<hex>`, never at the zone itself, no record outside the label is touched, and there is
# no zone or paging mode (P4 and P5 were done on 2026-12-06 and the code they exercise did not
# change). The rate modes (P6) read only; the maintainer permitted them on this zone on 2026-12-08.
#
# Usage:
#   live-probe-std-cloudflare.sh txt     P1, the forms not yet probed: a space at the start
#                                               and at the end (quoted and unquoted), two spaces in
#                                               a row (quoted and unquoted), an empty value (bare
#                                               and quoted), more than 255 octets in one quoted
#                                               string: stored, listed, served by each name server
#   live-probe-std-cloudflare.sh forms   P2: raw objects of A, AAAA, CNAME, MX, NS, PTR, SRV,
#                                               CAA and TLSA at a name below the label and at a
#                                               wildcard below it: letter case (sent in upper
#                                               case), the order of two values, the form of names;
#                                               `proxied` is never sent
#   live-probe-std-cloudflare.sh ttl     P3: the ladder none, 0, 1, 59, 60, 86400, 86401: stored,
#                                               listed and, when accepted, served by each server
#   live-probe-std-cloudflare.sh same    F4: the same TXT record and the same A record created
#                                               twice: the answer to a create of an identical record
#   live-probe-std-cloudflare.sh txt2    F9-F12: TXT content forms the client refuses or that
#                                               were not tried (control octets, octets that are not
#                                               UTF-8, UTF-8 text beyond 255 octets, a tab, unquoted
#                                               backslash sequences, malformed quoted content, a quote
#                                               at one end, 255 and 256 octets): stored, listed,
#                                               served by each name server, or the refusal
#   live-probe-std-cloudflare.sh types   F13-F15: SSHFP, HTTPS, SVCB, DS, URI, NAPTR, CERT, LOC,
#                                               OPENPGPKEY, SMIMEA, DNSKEY by `data`; a null MX, an SRV
#                                               "no service", a CNAME target with an escape, CAA
#                                               values outside printable ASCII
#   live-probe-std-cloudflare.sh errors  F8, F16, F18, F19: a wrong token on the read-only token
#                                               check (never printed), zone paths that are no zone,
#                                               a delete and an update of an unknown record, the
#                                               refused creates and updates the mock invents
#   live-probe-std-cloudflare.sh ns      F1, F2: an NS set below the label asked at each name
#                                               server (the referral's authority section); the zone's
#                                               own NS set at each server (read only)
#   live-probe-std-cloudflare.sh proxied make|check|drop
#                                               F5, F21: proxied records with a comment and tags under
#                                               a label (make), for `live_cloudflare_foreign_attributes`;
#                                               their raw state after it (check); their removal (drop)
#   live-probe-std-cloudflare.sh rate    P6 burst: reads only (the record listing, one record a
#                                               page), back to back, to the first refusal or the cap;
#                                               the refusal's status, code, headers and body; then the
#                                               stated wait and one read. Run it LAST, after the tests:
#                                               a refusal blocks the account's whole API (dashboard
#                                               included) for the stated time; DNS serving is not
#                                               affected
#   live-probe-std-cloudflare.sh sustained
#                                               P6 sustained: 100 reads at one a second, stopped at the
#                                               first refusal; run after `rate` has recovered
#
#
# Every record is deleted by id at the end (also when the script is interrupted), and what is
# left under the label is printed. A name is asked at the name servers only after its create.
# PROBE_DNS_TIMEOUT (seconds, default 120, the client's default propagation timeout) bounds the
# wait for each name server.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || { echo "env file must be mode 600" >&2; exit 2; }
eval "$(grep -E "^ZONEWRIGHT_LIVE_CLOUDFLARE_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="${ZONEWRIGHT_LIVE_CLOUDFLARE_ZONE:?ZONEWRIGHT_LIVE_CLOUDFLARE_ZONE is not set}"
zone="${zone%.}"
api="https://api.cloudflare.com/client/v4"
modes="txt|forms|ttl|same|txt2|types|errors|ns|proxied make|proxied check|proxied drop|rate|sustained"
mode="${1:?$modes}"
case "$mode" in
txt | forms | ttl | same | txt2 | types | errors | ns | proxied | rate | sustained) ;;
*) echo "$modes" >&2; exit 2 ;;
esac
sub="${2:-}"
if [ "$mode" = proxied ]; then
  case "$sub" in make | check | drop) ;; *) echo "proxied make|check|drop" >&2; exit 2 ;; esac
fi
dns_timeout="${PROBE_DNS_TIMEOUT:-120}"
mkdir -p "$repo/live-logs"
log="$repo/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-cloudflare-std-$mode${sub:+-$sub}.log"
label="zwprobe-$(openssl rand -hex 4)"
# The label of `proxied make`, which `proxied check` and `proxied drop` take up again, and which
# `live_cloudflare_foreign_attributes` reads from ZONEWRIGHT_LIVE_CLOUDFLARE_FOREIGN.
state="$repo/live-logs/cloudflare-proxied.label"
if [ "$mode" = proxied ] && [ "$sub" != make ]; then
  label="$(cat "$state" 2>/dev/null)" || true
  [ -n "$label" ] || { echo "no label from proxied make in $state" >&2; exit 1; }
fi
# The TTL of every write but the ladder: the smallest an ordinary plan takes.
ttl_ok=60

# Replaces the token wherever it appears (an answer that echoes it).
mask() {
  jq -Rr '($ENV.ZONEWRIGHT_LIVE_CLOUDFLARE_CREDENTIALS|fromjson).api_token as $t
    | if ($t|length) > 0 then split($t) | join("<api_token>") else . end'
}
say() { printf '%s\n' "$*" | mask | tee -a "$log"; }

# The authorization header, on standard output (piped to curl, never printed).
hdr() { jq -rn '"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_CLOUDFLARE_CREDENTIALS|fromjson).api_token'; }

# req <method> <path> [JSON body]: sets $status and $body.
req() {
  local out
  if [ $# -ge 3 ]; then
    out="$(hdr | curl -sS --max-time 60 -H @- -H 'Content-Type: application/json' -X "$1" \
      -d "$3" -w '\n%{http_code}' "$api$2" 2>&1)"
  else
    out="$(hdr | curl -sS --max-time 60 -H @- -X "$1" -w '\n%{http_code}' "$api$2" 2>&1)"
  fi
  status="$(tail -n1 <<<"$out")"
  body="$(sed '$d' <<<"$out")"
  sleep 0.3
}

# The zone's identifier, by its exact name, of the one active zone.
req GET "/zones?name=$(jq -rn --arg n "$zone" '$n|@uri')"
zid="$(jq -r --arg z "$zone" '[.result[]? | select(.name == $z and .status == "active") | .id]
  | if length == 1 then .[0] else empty end' <<<"$body" 2>/dev/null)"
[ -n "$zid" ] || { echo "no single active zone of that name: status $status" >&2; exit 1; }

# The zone's authoritative name servers, from a public resolver (a local resolver may still hold
# an earlier delegation).
mapfile -t nss < <(dig +short NS "$zone." @1.1.1.1 | sed 's/\.$//' | sort)

ids=()
created=0
refused=0
summary="$mode: did not finish"

# create <JSON body>: creates a record; sets $id (empty when refused) and records the id.
create() {
  req POST "/zones/$zid/dns_records" "$1"
  id="$(jq -r 'if .success == true then .result.id // empty else empty end' <<<"$body" 2>/dev/null)"
  if [ -n "$id" ]; then
    ids+=("$id"); created=$((created + 1))
  else
    refused=$((refused + 1))
  fi
}

# The fields of a record object worth recording.
fields='{id, name, type, content, data, priority, ttl, proxied, proxiable}'

# served <fqdn> <type>: asks every name server until its answer section is not empty or the
# timeout has passed, and prints each server's answer (spaces as they are), with the time it took.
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
      say "   served by $ns after $((now - start)) s: $(cut -c1-700 <<<"$ans")"
    else
      say "   served by $ns: nothing within $dns_timeout s"
    fi
  done
}

# The records of the zone whose name lies under the label, every page; nothing else is printed.
left_under_label() {
  local page=1 pages out=""
  while :; do
    req GET "/zones/$zid/dns_records?per_page=100&page=$page"
    [ "$status" = 200 ] || { echo "listing page $page: status $status"; return; }
    out+="$(jq -r --arg l "$label" '.result[] | select(.name|test("(^|\\.)" + $l + "\\."; "i"))
      | "\(.id) \(.name) \(.type) \(.content|tojson)"' <<<"$body" 2>/dev/null)"$'\n'
    pages="$(jq -r '.result_info.total_pages // 1' <<<"$body" 2>/dev/null)"
    [ "$page" -lt "${pages:-1}" ] || break
    page=$((page + 1))
  done
  sed '/^$/d' <<<"$out"
}

cleanup() {
  [ "${#ids[@]}" = 0 ] && return
  say "# delete by id"
  local id
  for id in "${ids[@]}"; do
    req DELETE "/zones/$zid/dns_records/$id"
    say "   $id: $status"
  done
  ids=()
  local left
  left="$(left_under_label)"
  say "# left under the label $label: ${left:-nothing}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say "# cloudflare $mode, label $label, ${#nss[@]} name servers, $(date -u +%FT%TZ)"

case "$mode" in
txt)
  say "# P1, the forms not yet probed; TTL $ttl_ok; each record at a name of its own"
  printf -v long '%300s' ''
  long="${long// /x}"
  i=0
  # description | content (printf %b escapes: \x20 is a space an editor cannot strip)
  while IFS='|' read -r what content; do
    [ -n "$what" ] || continue
    i=$((i + 1)); name="t$i.$label.$zone"
    content="$(printf '%b' "${content//@LONG@/$long}")"
    create "$(jq -cn --arg n "$name" --arg c "$content" --argjson t "$ttl_ok" \
      '{type:"TXT", name:$n, content:$c, ttl:$t}')"
    say "$what: sent content $(jq -cn --arg c "$content" '$c' | cut -c1-120)"
    if [ -z "$id" ]; then
      say "   refused $status: $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
      continue
    fi
    say "   stored $status: content $(jq -c '.result.content' <<<"$body" | cut -c1-400)"
    req GET "/zones/$zid/dns_records/$id"
    say "   listed $status: content $(jq -c '.result.content' <<<"$body" | cut -c1-400)"
    served "$name" TXT
  done <<'FORMS'
a space at the start, quoted|"\x20zw-probe-lead"
a space at the start, unquoted|\x20zw-probe-lead
a space at the end, quoted|"zw-probe-trail\x20"
a space at the end, unquoted|zw-probe-trail\x20
two spaces in a row, quoted|"zw-probe\x20\x20two"
two spaces in a row, unquoted|zw-probe\x20\x20two
an empty value, bare|
an empty value, quoted|""
300 octets in one quoted string|"@LONG@"
FORMS
  summary="txt: $created of $i forms accepted, $refused refused; per form above"
  ;;
forms)
  say "# P2, raw record objects; names and values in upper case where they hold letters; no proxied"
  upper="$(tr '[:lower:]' '[:upper:]' <<<"$label")"
  n=0
  # type | owner (relative to the zone) | JSON members besides type, name, ttl
  while IFS='|' read -r type owner members; do
    [ -n "$type" ] || continue
    n=$((n + 1))
    create "$(jq -cn --arg t "$type" --arg n "$owner.$zone" --argjson m "$members" \
      --argjson ttl "$ttl_ok" '{type:$t, name:$n, ttl:$ttl} + $m')"
    say "$type at $owner, $members: status $status"
    if [ -z "$id" ]; then
      say "   refused: $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
      continue
    fi
    say "   create answer: $(jq -c ".result | $fields" <<<"$body" | cut -c1-500)"
    req GET "/zones/$zid/dns_records/$id"
    say "   read by id:    $(jq -c ".result | $fields" <<<"$body" | cut -c1-500)"
  done <<RECORDS
A|UP-A.$upper|{"content":"192.0.2.2"}
A|UP-A.$upper|{"content":"192.0.2.1"}
A|*.WILD-A.$upper|{"content":"192.0.2.3"}
AAAA|UP-AAAA.$upper|{"content":"2001:DB8::B"}
AAAA|UP-AAAA.$upper|{"content":"2001:DB8::A"}
AAAA|*.WILD-AAAA.$upper|{"content":"2001:DB8::C"}
CNAME|UP-CNAME.$upper|{"content":"TARGET.EXAMPLE.NET"}
CNAME|*.WILD-CNAME.$upper|{"content":"TARGET.EXAMPLE.NET."}
MX|UP-MX.$upper|{"content":"MAIL2.EXAMPLE.NET","priority":20}
MX|UP-MX.$upper|{"content":"MAIL1.EXAMPLE.NET.","priority":10}
MX|*.WILD-MX.$upper|{"content":"MAIL.EXAMPLE.NET","priority":10}
NS|UP-NS.$upper|{"content":"NS2.EXAMPLE.NET"}
NS|UP-NS.$upper|{"content":"NS1.EXAMPLE.NET."}
NS|*.WILD-NS.$upper|{"content":"NS.EXAMPLE.NET"}
PTR|UP-PTR.$upper|{"content":"PTR2.EXAMPLE.NET"}
PTR|UP-PTR.$upper|{"content":"PTR1.EXAMPLE.NET."}
PTR|*.WILD-PTR.$upper|{"content":"PTR.EXAMPLE.NET"}
SRV|_SIP._TCP.UP-SRV.$upper|{"data":{"priority":20,"weight":0,"port":5061,"target":"SIP2.EXAMPLE.NET"}}
SRV|_SIP._TCP.UP-SRV.$upper|{"data":{"priority":10,"weight":5,"port":5060,"target":"SIP1.EXAMPLE.NET."}}
SRV|*.WILD-SRV.$upper|{"data":{"priority":10,"weight":5,"port":5060,"target":"SIP.EXAMPLE.NET"}}
CAA|UP-CAA.$upper|{"data":{"flags":0,"tag":"issuewild","value":"CA.EXAMPLE.NET"}}
CAA|UP-CAA.$upper|{"data":{"flags":128,"tag":"issue","value":"LETSENCRYPT.ORG"}}
CAA|*.WILD-CAA.$upper|{"data":{"flags":0,"tag":"issue","value":"LETSENCRYPT.ORG"}}
TLSA|_443._TCP.UP-TLSA.$upper|{"data":{"usage":3,"selector":1,"matching_type":1,"certificate":"CDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCD"}}
TLSA|_443._TCP.UP-TLSA.$upper|{"data":{"usage":2,"selector":0,"matching_type":1,"certificate":"ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"}}
TLSA|*.WILD-TLSA.$upper|{"data":{"usage":3,"selector":1,"matching_type":1,"certificate":"EFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEF"}}
RECORDS
  say "# the listings filtered by name and type, in the order the API states them"
  lower="$label"
  for q in "A up-a" "A *.wild-a" "AAAA up-aaaa" "AAAA *.wild-aaaa" "CNAME up-cname" \
    "CNAME *.wild-cname" "MX up-mx" "MX *.wild-mx" "NS up-ns" "NS *.wild-ns" "PTR up-ptr" \
    "PTR *.wild-ptr" "SRV _sip._tcp.up-srv" "SRV *.wild-srv" "CAA up-caa" "CAA *.wild-caa" \
    "TLSA _443._tcp.up-tlsa" "TLSA *.wild-tlsa"; do
    read -r type rel <<<"$q"
    req GET "/zones/$zid/dns_records?type=$type&name=$(jq -rn --arg n "$rel.$lower.$zone" '$n|@uri')"
    say "   $type $rel: status $status, $(jq -c "[.result[]? | $fields]" <<<"$body" 2>/dev/null | cut -c1-900)"
  done
  summary="forms: $created of $n records created, $refused refused; raw objects and listings above"
  ;;
ttl)
  say "# P3, the TTL ladder; one A record per step at a name of its own; asked only after the create"
  steps=0
  for ttl in none 0 1 59 60 86400 86401; do
    steps=$((steps + 1)); name="ttl-$ttl.$label.$zone"
    if [ "$ttl" = none ]; then
      create "$(jq -cn --arg n "$name" '{type:"A", name:$n, content:"192.0.2.30"}')"
    else
      create "$(jq -cn --arg n "$name" --argjson t "$ttl" '{type:"A", name:$n, content:"192.0.2.30", ttl:$t}')"
    fi
    say "ttl $ttl: status $status"
    if [ -z "$id" ]; then
      say "   refused: $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
      continue
    fi
    say "   stored ttl $(jq -c '.result.ttl' <<<"$body"), proxied $(jq -c '.result.proxied' <<<"$body")"
    req GET "/zones/$zid/dns_records/$id"
    say "   listed ttl $(jq -c '.result.ttl' <<<"$body")"
    served "$name" A
  done
  summary="ttl: $created of $steps steps accepted, $refused refused; stored and served TTLs above"
  ;;
same)
  say "# F4, the answer to a create of an identical record; TTL $ttl_ok"
  for kind in TXT A; do
    name="same-$kind.$label.$zone"
    if [ "$kind" = TXT ]; then
      body_json="$(jq -cn --arg n "$name" --argjson t "$ttl_ok" '{type:"TXT", name:$n, content:"\"zw-probe-same\"", ttl:$t}')"
    else
      body_json="$(jq -cn --arg n "$name" --argjson t "$ttl_ok" '{type:"A", name:$n, content:"192.0.2.60", ttl:$t}')"
    fi
    for try in first second; do
      create "$body_json"
      say "$kind, $try create: status $status, errors $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300), id ${id:+given}"
    done
    req GET "/zones/$zid/dns_records?type=$kind&name=$(jq -rn --arg n "$name" '$n|@uri')"
    say "   records of $kind at the name now: $(jq '.result|length' <<<"$body" 2>/dev/null)"
  done
  summary="same: $created creates accepted, $refused refused; per kind above"
  ;;
txt2)
  say "# F9-F12, TXT forms; TTL $ttl_ok; each record at a name of its own"
  printf -v x255 '%255s' ''; x255="${x255// /x}"
  printf -v x256 '%256s' ''; x256="${x256// /x}"
  e150=""; for _ in $(seq 1 150); do e150+="é"; done
  e127=""; for _ in $(seq 1 127); do e127+="é"; done
  e23=""; for _ in $(seq 1 23); do e23+="é"; done
  i=0
  # description | lit (sent as written) or esc (printf %b first) | content
  while IFS='|' read -r what how content; do
    [ -n "$what" ] || continue
    i=$((i + 1)); name="u$i.$label.$zone"
    content="${content//@X255@/$x255}"; content="${content//@X256@/$x256}"
    content="${content//@E150@/$e150}"; content="${content//@E127@/$e127}"; content="${content//@E23@/$e23}"
    [ "$how" = esc ] && content="$(printf '%b' "$content")"
    create "$(jq -cn --arg n "$name" --arg c "$content" --argjson t "$ttl_ok" \
      '{type:"TXT", name:$n, content:$c, ttl:$t}')"
    say "$what: sent content $(jq -cn --arg c "$content" '$c' | cut -c1-160)"
    if [ -z "$id" ]; then
      say "   refused $status: $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-300)"
      continue
    fi
    say "   stored $status: content $(jq -c '.result.content' <<<"$body" | cut -c1-600)"
    req GET "/zones/$zid/dns_records/$id"
    say "   listed $status: content $(jq -c '.result.content' <<<"$body" | cut -c1-600)"
    served "$name" TXT
  done <<'FORMS'
F9 a control octet as \001 in quotes|lit|"zw\001ctl"
F9 a control octet raw in quotes|esc|"zw\x01ctl"
F9 a tab as \009 in quotes|lit|"zw\009tab"
F9/F12 a tab raw in quotes|esc|"zw\ttab"
F12 a tab raw, unquoted|esc|zw\ttab
F9 the octet 0x80 as \128 in quotes|lit|"zw\128x"
F9 the octet 0xff as \255 in quotes|lit|"zw\255x"
F9 UTF-8 text of 300 octets in one quoted string|lit|"@E150@"
F9 UTF-8 text of 300 octets in two quoted strings (254 and 46)|lit|"@E127@" "@E23@"
F10 unquoted a\\b|lit|a\\b
F10 unquoted a\"b|lit|a\"b
F10 unquoted a\065|lit|a\065
F10 unquoted, a backslash at the end|lit|zw-end\
F10 unquoted \b at the start|lit|\bzw
F11 an open quote|lit|"open
F11 a quoted string and an unquoted word|lit|"a" b
F11 an unknown escape \q|lit|"a\qb"
F11 an escape above 255|lit|"\999"
F12 a quote at the end only|lit|zw-end"
F12 exactly 255 octets in one quoted string|lit|"@X255@"
F12 256 octets in one quoted string|lit|"@X256@"
F9 a zero octet as \000 in quotes|lit|"zw\000nul"
FORMS
  summary="txt2: $created of $i forms accepted, $refused refused; per form above"
  ;;
types)
  say "# F13-F15, types by data and values the client does not send; TTL $ttl_ok"
  hex32="$(printf 'ab%.0s' $(seq 1 32))"
  n=0
  # what | type | owner (relative to the label) | JSON members besides type, name, ttl | type to ask
  while IFS='|' read -r what type owner members ask; do
    [ -n "$what" ] || continue
    n=$((n + 1))
    members="${members//@HEX32@/$hex32}"
    name="$owner.$label.$zone"
    create "$(jq -cn --arg t "$type" --arg n "$name" --argjson m "$members" --argjson ttl "$ttl_ok" \
      '{type:$t, name:$n, ttl:$ttl} + $m')"
    say "$what ($type at $owner): status $status"
    if [ -z "$id" ]; then
      say "   refused: $(jq -c '.errors' <<<"$body" 2>/dev/null | cut -c1-400)"
      continue
    fi
    say "   stored: $(jq -c ".result | $fields" <<<"$body" | cut -c1-600)"
    req GET "/zones/$zid/dns_records/$id"
    say "   read by id: $(jq -c ".result | $fields" <<<"$body" | cut -c1-600)"
    [ -n "$ask" ] && served "$name" "$ask"
  done <<'RECORDS'
F13 SSHFP|SSHFP|sshfp|{"data":{"algorithm":4,"type":2,"fingerprint":"@HEX32@"}}|SSHFP
F13 HTTPS to the owner|HTTPS|https|{"data":{"priority":1,"target":".","value":"alpn=\"h2\""}}|HTTPS
F13 HTTPS to another name|HTTPS|https2|{"data":{"priority":1,"target":"svc.example.net","value":"alpn=\"h2,h3\" port=\"8443\""}}|HTTPS
F13 SVCB|SVCB|_svc.svcb|{"data":{"priority":1,"target":"svc.example.net","value":"port=\"8443\""}}|SVCB
F13 DS|DS|ds|{"data":{"key_tag":12345,"algorithm":13,"digest_type":2,"digest":"@HEX32@"}}|DS
F13 URI|URI|_http._tcp.uri|{"priority":10,"data":{"weight":1,"target":"https://example.net/"}}|URI
F13 NAPTR|NAPTR|naptr|{"data":{"order":100,"preference":10,"flags":"S","service":"SIP+D2U","regex":"","replacement":"_sip._udp.example.net"}}|NAPTR
F13 CERT|CERT|cert|{"data":{"type":1,"key_tag":12345,"algorithm":8,"certificate":"MTIzNA=="}}|CERT
F13 LOC|LOC|loc|{"data":{"lat_degrees":52,"lat_minutes":22,"lat_seconds":23,"lat_direction":"N","long_degrees":4,"long_minutes":53,"long_seconds":32,"long_direction":"E","altitude":-2,"size":1,"precision_horz":10000,"precision_vert":10}}|LOC
F13 OPENPGPKEY|OPENPGPKEY|openpgpkey|{"content":"bXFxCg=="}|OPENPGPKEY
F13 SMIMEA|SMIMEA|smimea|{"data":{"usage":3,"selector":1,"matching_type":1,"certificate":"@HEX32@"}}|SMIMEA
F13 DNSKEY|DNSKEY|dnskey|{"data":{"flags":257,"protocol":3,"algorithm":13,"public_key":"bXFxCg=="}}|DNSKEY
F14 a null MX|MX|mx-null|{"content":".","priority":0}|MX
F14 an SRV "no service"|SRV|_none._tcp.srv|{"data":{"priority":0,"weight":0,"port":0,"target":"."}}|SRV
F14 a CNAME target with an escaped dot|CNAME|cname-escape|{"content":"a\\046b.example.net"}|CNAME
F15 a CAA value with a character outside ASCII|CAA|caa-utf8|{"data":{"flags":0,"tag":"issue","value":"é.example.net"}}|CAA
F15 a CAA value with a backslash|CAA|caa-backslash|{"data":{"flags":0,"tag":"issue","value":"a\\b.example.net"}}|CAA
F13 HTTPS with ipv4hint and ipv6hint|HTTPS|https3|{"data":{"priority":1,"target":".","value":"alpn=\"h2\" ipv4hint=\"192.0.2.1\" ipv6hint=\"2001:db8::1\""}}|HTTPS
F13 HTTPS with no-default-alpn and mandatory|HTTPS|https4|{"data":{"priority":1,"target":".","value":"mandatory=\"alpn\" alpn=\"h2\" no-default-alpn"}}|HTTPS
F15 a CAA value with a tab|CAA|caa-tab|{"data":{"flags":0,"tag":"issue","value":"a\tb.example.net"}}|CAA
RECORDS
  summary="types: $created of $n records created, $refused refused; per record above"
  ;;
errors)
  say "# F8, F16, F18, F19: refusals; read-only where it can be"
  # F8: a token of the right shape that is no token, and one that is garbage, on the read-only
  # token check. Neither is printed; only the status and the error codes are.
  fake="$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9_-' | head -c 40)"
  for which in "a wrong token of 40 characters" "a garbage token"; do
    tok="$fake"; [ "$which" = "a garbage token" ] && tok="x"
    out="$(printf 'Authorization: Bearer %s\n' "$tok" | curl -sS --max-time 60 -H @- \
      -w '\n%{http_code}' "$api/user/tokens/verify" 2>&1)"
    say "F8 $which on GET /user/tokens/verify: status $(tail -n1 <<<"$out"), errors $(sed '$d' <<<"$out" | jq -c '[.errors[]? | {code, message}]' 2>/dev/null | cut -c1-300)"
  done
  unset fake tok out
  # F16: zone paths that are no zone.
  other="$(openssl rand -hex 16)"
  for path in "/zones/zz-not-hex/dns_records" "/zones/$other/dns_records"; do
    req GET "$path"
    say "F16 GET ${path/$other/<32 random hex>}: status $status, errors $(jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-300)"
  done
  # F18: a delete and an update of a record identifier that does not exist in the zone.
  req DELETE "/zones/$zid/dns_records/$other"
  say "F18 DELETE of an unknown record: status $status, errors $(jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-300)"
  req PATCH "/zones/$zid/dns_records/$other" '{"type":"A","ttl":120}'
  say "F18 PATCH of an unknown record (an update answered 404?): status $status, errors $(jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-300)"
  # F19: the creates and updates the mock refuses on rules of its own.
  n=0
  attempt() { # <what> <JSON body>
    n=$((n + 1))
    create "$2"
    say "F19 $1: status $status, errors $(jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-300)${id:+, created: $(jq -c '.result | {name, type, content, ttl, proxied}' <<<"$body")}"
  }
  attempt "a name outside the zone" "$(jq -cn '{type:"A", name:"zwprobe-outside.invalid", content:"192.0.2.1", ttl:60}')"
  attempt "an A without content" "$(jq -cn --arg n "nocontent.$label.$zone" '{type:"A", name:$n, ttl:60}')"
  attempt "a CAA with content and no data" "$(jq -cn --arg n "caa-content.$label.$zone" '{type:"CAA", name:$n, content:"0 issue \"letsencrypt.org\"", ttl:60}')"
  attempt "a type outside the list" "$(jq -cn --arg n "bogus.$label.$zone" '{type:"BOGUS", name:$n, content:"x", ttl:60}')"
  attempt "proxied on an MX" "$(jq -cn --arg n "mx-proxied.$label.$zone" '{type:"MX", name:$n, content:"mail.example.net", priority:10, proxied:true, ttl:1}')"
  attempt "proxied on an A with TTL 120" "$(jq -cn --arg n "a-proxied-ttl.$label.$zone" '{type:"A", name:$n, content:"192.0.2.1", proxied:true, ttl:120}')"
  attempt "an MX without priority" "$(jq -cn --arg n "mx-noprio.$label.$zone" '{type:"MX", name:$n, content:"mail.example.net", ttl:60}')"
  attempt "a CNAME target with a space" "$(jq -cn --arg n "cname-space.$label.$zone" '{type:"CNAME", name:$n, content:"a b.example.net", ttl:60}')"
  attempt "a first CNAME" "$(jq -cn --arg n "two-cname.$label.$zone" '{type:"CNAME", name:$n, content:"one.example.net", ttl:60}')"
  attempt "a second CNAME at that name" "$(jq -cn --arg n "two-cname.$label.$zone" '{type:"CNAME", name:$n, content:"two.example.net", ttl:60}')"
  attempt "an A at a name" "$(jq -cn --arg n "a-then-cname.$label.$zone" '{type:"A", name:$n, content:"192.0.2.1", ttl:60}')"
  attempt "a CNAME at the name of that A" "$(jq -cn --arg n "a-then-cname.$label.$zone" '{type:"CNAME", name:$n, content:"one.example.net", ttl:60}')"
  attempt "an A for the updates below" "$(jq -cn --arg n "patch.$label.$zone" '{type:"A", name:$n, content:"192.0.2.1", ttl:60}')"
  if [ -n "$id" ]; then
    req PATCH "/zones/$zid/dns_records/$id" '{"type":"AAAA","content":"2001:db8::1"}'
    say "F19 a PATCH naming another type: status $status, errors $(jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-300), result $(jq -c '.result | {name, type, content}' <<<"$body" 2>/dev/null)"
    req PATCH "/zones/$zid/dns_records/$id" "$(jq -cn --arg n "renamed.$label.$zone" '{name:$n}')"
    say "F19 a PATCH naming another name: status $status, errors $(jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-300), result $(jq -c '.result | {name, type, content}' <<<"$body" 2>/dev/null)"
  fi
  for per_page in 0 5000001; do
    req GET "/zones/$zid/dns_records?per_page=$per_page&name=$(jq -rn --arg n "patch.$label.$zone" '$n|@uri')"
    say "F19 a listing with per_page $per_page: status $status, errors $(jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-300), result_info $(jq -c '.result_info' <<<"$body" 2>/dev/null)"
  done
  summary="errors: F8 two token checks, F16 two zone paths, F18 a delete and an update, F19 $n creates ($created accepted, $refused refused) and two updates and two listings; per line above"
  ;;
ns)
  say "# F1, F2: delegations at the name servers; TTL $ttl_ok"
  name="sub.$label.$zone"
  for target in ns1.example.net ns2.example.net; do
    create "$(jq -cn --arg n "$name" --arg c "$target" --argjson t "$ttl_ok" '{type:"NS", name:$n, content:$c, ttl:$t}')"
    say "NS $target at sub.<label>: status $status"
  done
  for ns in "${nss[@]}"; do
    start="$(date +%s)"; ans=""
    while :; do
      ans="$(dig +norec +noall +answer +authority +tries=2 +time=3 NS "$name." "@$ns" 2>&1 \
        | tr '\t' ' ' | tr '\n' ';')"
      now="$(date +%s)"
      # Wait for the delegation itself: an SOA in the authority section (the name not yet
      # known) is not the answer this asks about.
      grep -q " NS " <<<"$ans" && break
      [ $((now - start)) -ge "$dns_timeout" ] && break
      sleep 5
    done
    say "F1 $ns, NS sub.<label>, after $((now - start)) s: $(cut -c1-600 <<<"${ans:-nothing}")"
    flags="$(dig +norec +tries=2 +time=3 NS "$name." "@$ns" 2>&1 | grep -E '^;; flags:' | head -n1)"
    say "   header: $flags"
    say "F2 $ns, NS of the zone itself: $(dig +norec +noall +answer +tries=2 +time=3 NS "$zone." "@$ns" 2>&1 | tr '\t' ' ' | tr '\n' ';' | sed "s/$zone/<zone>/g" | cut -c1-400)"
  done
  summary="ns: $created NS records created; the referral and the zone's own NS set at ${#nss[@]} servers above"
  ;;
proxied)
  case "$sub" in
  make)
    say "# F5, F21: proxied records with a comment and tags under the label; TTL automatic (1)"
    mk() { # <what> <JSON body>
      create "$2"
      say "$1: status $status, errors $(jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-300)${id:+, created: $(jq -c '.result | {name, type, content, ttl, proxied, comment, tags}' <<<"$body")}"
    }
    mk "px A 192.0.2.50, proxied, comment and tags" "$(jq -cn --arg n "px.$label.$zone" '{type:"A", name:$n, content:"192.0.2.50", ttl:1, proxied:true, comment:"zw-probe comment", tags:["zw:probe"]}')"
    if [ -z "$id" ]; then
      mk "px A 192.0.2.50, proxied, comment, no tags" "$(jq -cn --arg n "px.$label.$zone" '{type:"A", name:$n, content:"192.0.2.50", ttl:1, proxied:true, comment:"zw-probe comment"}')"
    fi
    mk "px A 192.0.2.51, proxied" "$(jq -cn --arg n "px.$label.$zone" '{type:"A", name:$n, content:"192.0.2.51", ttl:1, proxied:true}')"
    mk "mix A 192.0.2.60, proxied" "$(jq -cn --arg n "mix.$label.$zone" '{type:"A", name:$n, content:"192.0.2.60", ttl:1, proxied:true}')"
    mk "mix A 192.0.2.61, not proxied" "$(jq -cn --arg n "mix.$label.$zone" '{type:"A", name:$n, content:"192.0.2.61", ttl:60, proxied:false, comment:"zw-probe unproxied"}')"
    mk "pxc CNAME, proxied, comment" "$(jq -cn --arg n "pxc.$label.$zone" '{type:"CNAME", name:$n, content:"target.example.net", ttl:1, proxied:true, comment:"zw-probe cname"}')"
    say "# F21: what the name servers serve for the proxied A (expected: the provider's addresses)"
    served "px.$label.$zone" A
    served "mix.$label.$zone" A
    printf '%s\n' "$label" >"$state"
    say "# kept for the live test; run it with ZONEWRIGHT_LIVE_CLOUDFLARE_FOREIGN=$label, then: $0 proxied check; $0 proxied drop"
    # These records stay until `proxied drop`.
    ids=()
    summary="proxied make: $created records created, $refused refused under $label"
    ;;
  check)
    say "# F5: the raw records under $label after the live test"
    req GET "/zones/$zid/dns_records?per_page=100&name.contains=$label"
    jq -c --arg l "$label" '.result[]? | select(.name|test("(^|\\.)" + $l + "\\."; "i"))
      | {name, type, content, ttl, proxied, comment, tags, settings}' <<<"$body" 2>/dev/null \
      | sed "s/$zone/<zone>/g" | while IFS= read -r r; do say "   $r"; done
    summary="proxied check: $(jq --arg l "$label" '[.result[]? | select(.name|test("(^|\\.)" + $l + "\\."; "i"))]|length' <<<"$body" 2>/dev/null) records under $label"
    ;;
  drop)
    say "# F5: delete every record under $label"
    req GET "/zones/$zid/dns_records?per_page=100&name.contains=$label"
    mapfile -t ids < <(jq -r --arg l "$label" '.result[]? | select(.name|test("(^|\\.)" + $l + "\\."; "i")) | .id' <<<"$body" 2>/dev/null)
    summary="proxied drop: ${#ids[@]} records deleted under $label"
    rm -f "$state"
    ;;
  esac
  ;;
rate | sustained)
  # P6, reads only: `GET /zones/<id>/dns_records?per_page=1`, the record listing the client uses.
  # The documented limit (<https://developers.cloudflare.com/fundamentals/api/reference/limits/>):
  # "The global rate limit for the Cloudflare API is 1,200 requests per five minute period per
  # user", and "If you exceed this limit, all API calls for the next five minutes will be
  # blocked, receiving a HTTP 429 response". The cap is that limit plus a margin of 300; on
  # 2026-12-06, 1375 listings were answered before the first 429. A refusal blocks every API call
  # of the account (the dashboard's too) for the stated time; the name servers keep serving.
  cap=1500
  tmp="$(mktemp -d /var/tmp/zw-probe-cf-rate.XXXXXX)"
  trap 'rm -rf "$tmp"; cleanup' EXIT
  # one: one read; sets $st, the headers in $tmp/h, the body in $tmp/b, and $ms (milliseconds).
  one() {
    local out
    out="$(hdr | curl -sS --max-time 40 -H @- -D "$tmp/h" -o "$tmp/b" \
      -w '%{http_code} %{time_total}' "$api/zones/$zid/dns_records?per_page=1" 2>&1)"
    st="${out%% *}"
    ms="$(awk -v t="${out##* }" 'BEGIN { printf "%d", t * 1000 }' 2>/dev/null)"
  }
  # The headers worth recording: the status line, Retry-After and the rate-limit headers.
  heads() {
    grep -iE '^(HTTP/|retry-after:|x-ratelimit|ratelimit)' "$tmp/h" | tr -d '\r' \
      | while IFS= read -r h; do say "   header $h"; done
  }
  refusal() {
    say "   code and message $(jq -c '[.errors[]? | {code, message}]' "$tmp/b" 2>/dev/null)"
    say "   body $(head -c 300 "$tmp/b" | tr -d '\n')"
  }
  if [ "$mode" = rate ]; then
    say "# P6 burst: reads back to back, to the first refusal or $cap requests"
    t0="$(date +%s.%N)"; ok=0; total_ms=0; wait_s=""; st=200
    for i in $(seq 1 "$cap"); do
      one
      if [ "$st" = 200 ]; then ok=$((ok + 1)); total_ms=$((total_ms + ${ms:-0})); continue; fi
      el="$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
      say "burst: refused at request $i after $ok accepted in $el s (mean latency $((total_ms / (ok > 0 ? ok : 1))) ms): status $st"
      heads; refusal
      wait_s="$(grep -i '^retry-after:' "$tmp/h" | tr -dc '0-9')"
      break
    done
    if [ "$st" = 200 ]; then
      el="$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
      say "burst: no refusal within $cap requests in $el s (mean latency $((total_ms / (ok > 0 ? ok : 1))) ms)"
      say "   the last answer's rate-limit headers:"; heads
      summary="rate: NOT COVERED, no refusal within $cap requests"
    else
      # No stated wait: 15 minutes, as the standard asks.
      say "# waiting ${wait_s:-900} s (${wait_s:+the stated wait}${wait_s:-none stated: 15 min}), then one read"
      sleep "${wait_s:-900}"
      one
      say "after the wait: status $st"; heads
      [ "$st" = 200 ] || refusal
      summary="rate: refused at request $i (status $st after the wait), retry-after ${wait_s:-none}"
    fi
  else
    say "# P6 sustained: 100 reads at one a second, stopped at the first refusal"
    t0="$(date +%s.%N)"; ok=0; total_ms=0
    for i in $(seq 1 100); do
      one
      if [ "$st" != 200 ]; then
        say "sustained: refused at request $i after $ok: status $st"; heads; refusal
        break
      fi
      ok=$((ok + 1)); total_ms=$((total_ms + ${ms:-0})); sleep 1
    done
    el="$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')"
    say "sustained: $ok of 100 accepted in $el s (mean latency $((total_ms / (ok > 0 ? ok : 1))) ms)"
    say "   the last answer's rate-limit headers:"; heads
    summary="sustained: $ok of 100 accepted at one a second"
  fi
  ;;
esac

cleanup
say "summary: $summary"
