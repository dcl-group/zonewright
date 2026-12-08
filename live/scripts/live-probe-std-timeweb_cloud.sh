#!/usr/bin/env bash
# Standard probes of Timeweb Cloud (TESTING_PROVIDERS.md, section 6), for what the probes
# of live-probe.sh left open. Run by the maintainer only. Never add `set -x`:
# it would print the token. The token goes to curl through a config on standard input only.
#
# Usage:
#   live-probe-std-timeweb_cloud.sh txt              P1: two spaces in a row, a tab, a
#                                                          control character, long values (about 20 min)
#   live-probe-std-timeweb_cloud.sh forms            P2: targets inside the zone, the zone
#                                                          itself, relative, with a dot, upper case (about 20 min)
#   live-probe-std-timeweb_cloud.sh ttl              P3: A records with no TTL, 0, 1, 59, 60,
#                                                          86400, 86401, 604800, 2147483648 (about 20 min)
#   live-probe-std-timeweb_cloud.sh zone             P4: a domain not held, a name with
#                                                          nothing, a record and a subdomain that are gone
#   live-probe-std-timeweb_cloud.sh page make [N]    P5: N TXT records (default 105) at names of
#                                                          their own; then run live_timeweb_cloud_read_only
#   live-probe-std-timeweb_cloud.sh page drop [FILE] P5: delete them by id (the newest id file)
#   live-probe-std-timeweb_cloud.sh rate [MAX] [PAR] P6: reads, PAR at a time (default 600, 8), then one read after 15 and 45 min (W3)
#   live-probe-std-timeweb_cloud.sh sustain [N]      P6, sustained: N reads (default 100), one a second,
#                                                          to the first refusal (after the burst's wait)
#   live-probe-std-timeweb_cloud.sh tails            W4, W6, W12, W15, W16, W18, W19, W20, W25 of the
#                                                          tails list, a checkpoint after each form (about
#                                                          5 min each, 45 to 60 min in all; stops on a stall)
#   live-probe-std-timeweb_cloud.sh cnametxt         W5: a CNAME next to the provider's TXT record at
#                                                          the name servers (about 20 min)
#   live-probe-std-timeweb_cloud.sh apex             W27, W2, W1 (the maintainer's permission of
#                                                          2026-12-08): a TXT record and an SRV record
#                                                          `_zwprobe._tcp` at the zone itself, each
#                                                          deleted at once after its checkpoint (about
#                                                          30 min); ZW_APEX_MX=1 adds an MX record there
#   live-probe-std-timeweb_cloud.sh state            the zone through the API, each name server's serial,
#                                                          every test-labelled name at each server
#   live-probe-std-timeweb_cloud.sh cleanup          delete ONLY test-labelled records and subdomains
#                                                          (ZW_CLEAN_NAMES adds hidden names), then the counts
#   live-probe-std-timeweb_cloud.sh clean LOG        delete the empty subdomains a live test
#                                                          printed as `SUBDOMAIN LEFT` in LOG
#
# Every write is below a random label `zwprobe-<8 hex>` of ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE, never
# at the zone itself (but in `apex`, which writes only the records listed above). No SRV record is ever written below a name that begins with an underscore (it
# stops the publication of the whole zone), and no A or AAAA record at such a name (never served).
# What a mode creates it deletes by id, the subdomains it added last; then it prints what is left
# under its label. Run `rate` last of everything, and wait between modes.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
die() { echo "probe: $*" >&2; exit 2; }
[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines
# The settings may point the client at a test server; the probe talks to the provider only.
settings="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_SETTINGS:-}"
[ -n "$settings" ] || settings='{}'
jq -e '(.base_url // "https://api.timeweb.cloud/api") == "https://api.timeweb.cloud/api"' \
  <<<"$settings" >/dev/null \
  || die "the settings override base_url; the probe sends the token only to the provider's own API"
zone="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE%.}"
base="https://api.timeweb.cloud"
mode="${1:?txt|forms|ttl|zone|tails|apex|apexmx|cnametxt|page make [N]|page drop [FILE]|rate [MAX] [PAR]|sustain [N]|state|cleanup|clean LOG}"
mkdir -p "$logdir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
log="$logdir/$stamp-probe-timeweb_cloud-std-$mode${2:+-$(basename -- "$2")}.log"
L="zwprobe-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
set -f # names may hold `*`: no file name expansion

say() { printf '%s\n' "$*" | tee -a "$log"; }

# The curl config line with the Authorization header, on standard output (piped, never printed).
auth() { jq -rn '"header = \"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS|fromjson).token + "\""'; }

# req <METHOD> <path> [json body]: one request; sets $status and $body and logs both. Answers hold
# no credential; the token is in the curl config read from standard input.
req() {
  local method="$1" path="$2" data="${3:-}" out
  local args=(-sS --max-time 40 -K - -X "$method" -w '\n%{http_code}')
  [ -z "$data" ] || args+=(-H 'Content-Type: application/json' --data-binary "$data")
  out="$(auth | curl "${args[@]}" "$base$path" 2>&1)"
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
  [ "$status" = "$out" ] && body=""
  say "   $method $path${data:+ $data} -> $status $( { jq -c . <<<"$body" 2>/dev/null || echo "$body"; } | cut -c1-3000)"
  sleep "${pause:-0.4}"
}

# Writes refuse anything at the zone itself or outside the probe's label.
mine() { # <fqdn>
  case "$1" in
    *"$L.$zone") return 0 ;;
    *) die "refusing to write at $1: not below $L.$zone" ;;
  esac
}
no_hidden_srv() { # <fqdn of the path> : an SRV record below an underscore name stops the zone
  [ "${1#_}" = "$1" ] || die "refusing an SRV record whose service belongs to $1"
}

created=() # "<fqdn of the path> <id>" of every record created, for the cleanup
subs=()    # subdomains added, relative to the zone, deepest first at the cleanup

create() { # <fqdn> <json>: POST /api/v2/domains/<fqdn>/dns-records
  mine "$1"
  req POST "/api/v2/domains/$1/dns-records" "$2"
  local id service protocol
  id="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
  [ -n "$id" ] || return 0
  # An SRV record is deleted through the path of its owner name: the only path that took the
  # delete of one made with the service `sip` (observed 2026-12-08).
  service="$(jq -r '.dns_record.data.service // empty' <<<"$body" 2>/dev/null)"
  protocol="$(jq -r '.dns_record.data.protocol // empty' <<<"$body" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
  if [ -n "$service" ] && [ -n "$protocol" ]; then
    created+=("$service.$protocol.$1 $id")
  else
    created+=("$1 $id")
  fi
  return 0
}

# Deletes the record <id> created through <fqdn> at once and drops it from the cleanup list: for a
# form the client refuses that the API accepted anyway. Stops the probe if it cannot be deleted.
drop_now() { # <fqdn of the delete path> <id>
  local entry kept=()
  req DELETE "/api/v2/domains/$1/dns-records/$2"
  [ "$status" = 204 ] || [ "$status" = 404 ] || die "the record $2 at $1 could not be deleted: $status"
  if [ "$status" = 404 ]; then
    req DELETE "/api/v2/domains/$zone/dns-records/$2"
    [ "$status" = 204 ] || die "the record $2 at $1 could not be deleted by any path: delete it by hand"
  fi
  for entry in "${created[@]:-}"; do
    [ -n "$entry" ] && [ "${entry#* }" != "$2" ] && kept+=("$entry")
  done
  created=("${kept[@]:-}")
}

# A canary TXT record after each write form: waits until every name server serves it (at most 15
# minutes) and prints the serials, so a stall of the zone's publication is attributed to the form
# written just before it. On a stall the probe stops; the EXIT trap deletes what it wrote.
cp_n=0
checkpoint() { # <the form just written>
  local name start ns all
  cp_n=$((cp_n + 1))
  name="_cp$cp_n.$L.$zone"
  create "$name" '{"type":"TXT","value":"zw-probe-checkpoint","ttl":60}'
  [ "$status" = 201 ] || die "the checkpoint after $1 could not be written: $status"
  start=$(date +%s)
  while :; do
    all=1
    for ns in $(servers); do
      [ -n "$(dig +norecurse +short +tries=2 TXT "$name." "@$ns")" ] || all=""
    done
    if [ -n "$all" ]; then
      say "   CHECKPOINT after $1: published in $(($(date +%s) - start)) s; serials $(for ns in $(servers); do dig +norecurse +short SOA "$zone." "@$ns" | awk '{printf "%s ", $3}'; done)"
      return 0
    fi
    if [ $(($(date +%s) - start)) -ge 900 ]; then
      say "   STALL after $1: the checkpoint was not served within 900 s; serials $(for ns in $(servers); do dig +norecurse +short SOA "$zone." "@$ns" | awk '{printf "%s ", $3}'; done)"
      say "summary: STALL after $1; results so far: $(printf '%s; ' "${results[@]:-}")"
      exit 3
    fi
    sleep 30
  done
}

# Adds the subdomain <fqdn> and deletes the TXT record the provider puts at a new one (the
# subdomain is deleted at the cleanup, which would delete that record with it anyway).
subdomain() { # <fqdn> [keep]: with `keep`, the provider's TXT record stays
  mine "$1"
  local rel="${1%."$zone"}" id
  req POST "/api/v1/domains/$zone/subdomains/$rel"
  [ "$status" = 201 ] || return 0
  subs+=("$rel")
  [ "${2:-}" = keep ] && return 0
  req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
  for id in $(jq -r --arg s "$rel" '.dns_records[]? | select(.type=="TXT" and .data.subdomain==$s and (.data.value|startswith("v=spf1 "))) | .id' <<<"$body" 2>/dev/null); do
    req DELETE "/api/v2/domains/$1/dns-records/$id"
  done
}

cleanup() {
  say ""
  say "# cleanup"
  local entry i
  for entry in "${created[@]:-}"; do
    [ -n "$entry" ] || continue
    req DELETE "/api/v2/domains/${entry% *}/dns-records/${entry#* }"
    [ "$status" = 404 ] && req DELETE "/api/v2/domains/$zone/dns-records/${entry#* }"
  done
  for ((i = ${#subs[@]} - 1; i >= 0; i--)); do
    req DELETE "/api/v1/domains/$zone/subdomains/${subs[$i]}"
  done
  left
}

# What is left under the probe's label: subdomains, and TXT records in the zone's listing. Records
# of other types at names that are no subdomain are in no listing; the created list covers them.
left() {
  say ""
  say "# left under $L"
  req GET "/api/v1/domains/$zone"
  say "   subdomains: $(jq -r --arg l "$L" '[.domain.subdomains[]?.fqdn | select(contains($l))] | join(" ")' <<<"$body" 2>/dev/null)"
  req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
  say "   TXT records: $(jq -c --arg l "$L" '[.dns_records[]? | select((.data.subdomain // "") | contains($l)) | {id, s: .data.subdomain}]' <<<"$body" 2>/dev/null)"
}

servers() { dig +short NS "$zone." | sort; }

ask_dns() { # <fqdn> <type>: every name server's answer
  local ns
  for ns in $(servers); do
    say "   $ns $2 $1: $(dig +norecurse +noall +answer +comments +tries=2 "$2" "$1." "@$ns" | grep -E 'status:|IN' | tr '\t' ' ' | tr -s ' ' | tr '\n' ' ' | cut -c1-1500)"
  done
}

# Waits until every name server answers <type> at <fqdn> with data (the last write of a mode),
# at most 20 minutes, and prints how long it took. A change reaches them for the whole zone.
settle() { # <fqdn> <type>
  local start ns all
  start=$(date +%s)
  say ""
  say "# waiting for the name servers (up to 20 minutes) to serve $2 at $1"
  while :; do
    all=1
    for ns in $(servers); do
      [ -n "$(dig +norecurse +short +tries=2 "$2" "$1." "@$ns")" ] || all=""
    done
    [ -n "$all" ] && { say "   served at every name server after $(($(date +%s) - start)) s"; return; }
    [ $(($(date +%s) - start)) -ge 1200 ] && { say "   NOT served at every name server within 1200 s"; return; }
    sleep 30
  done
}
serials() { local ns; for ns in $(servers); do say "   $ns serial $(dig +norecurse +short SOA "$zone." "@$ns" | awk '{print $3}')"; done; }

case "$mode" in
txt)
  # P1, what earlier probes left open: two spaces in a row (accepted and listed as sent on
  # 2026-12-06, never seen served because the zone's publication had stopped), more spaces, a
  # tab, another control character, and lengths beyond the 300 octets observed. Each value is a
  # TXT record at a name of its own that begins with an underscore (no subdomain needed; TXT
  # records there are served).
  trap cleanup EXIT
  say "# P1 timeweb_cloud txt, zone $zone, label $L, $(date -u +%FT%TZ)"
  i=0
  last=""
  while IFS= read -r spec; do
    i=$((i + 1))
    value="$(printf '%b' "$spec")"
    name="_t$i.$L.$zone"
    say ""
    say "# value $i: $(jq -cn --arg v "$value" '$v | if length > 80 then .[0:40] + "...(\(length) octets)" else . end')"
    create "$name" "$(jq -cn --arg v "$value" '{type:"TXT",value:$v,ttl:60}')"
    if [ "$status" = 201 ]; then
      say "   stored as sent: $(jq -r --arg v "$value" '.dns_record.data.value == $v' <<<"$body" 2>/dev/null)"
      last="$name"
    fi
  done <<'VALUES'
two  spaces
three   spaces
a  b  c  d
tab\there
bell\0001here
delete\0177here
VALUES
  # Long values, built here: 255, 256, 512, 1024, 2048 and 4096 octets.
  for n in 255 256 512 1024 2048 4096; do
    i=$((i + 1))
    name="_t$i.$L.$zone"
    say ""
    say "# value $i: $n octets"
    create "$name" "$(jq -cn --argjson n "$n" '{type:"TXT",value:([range(0;$n)] | map("x") | join("")),ttl:60}')"
    if [ "$status" = 201 ]; then
      say "   stored length: $(jq -r '.dns_record.data.value | length' <<<"$body" 2>/dev/null)"
      last="$name"
    fi
  done
  say ""
  say "# the zone's listing of the probe's TXT records"
  req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
  say "   $(jq -c --arg l "$L" '[.dns_records[]? | select((.data.subdomain // "") | contains($l)) | {s: .data.subdomain, len: (.data.value | length), v: (.data.value | .[0:60])}]' <<<"$body" 2>/dev/null)"
  [ -n "$last" ] && settle "$last" TXT
  serials
  for ((j = 1; j <= i; j++)); do ask_dns "_t$j.$L.$zone" TXT; done
  ;;

forms)
  # P2, what earlier probes left open: CNAME, MX and SRV targets inside the zone, at the zone
  # itself, without a trailing dot inside the zone, with a trailing dot, in upper case, and a
  # relative name; the raw listings; what the name servers serve. CNAME and MX at names that
  # begin with an underscore (served there, no subdomain needed); SRV below the label, which is
  # made a subdomain (its service belongs to the label, not to an underscore name).
  trap cleanup EXIT
  say "# P2 timeweb_cloud forms, zone $zone, label $L, $(date -u +%FT%TZ)"
  subdomain "$L.$zone"
  create "$L.$zone" '{"type":"A","value":"192.0.2.1","ttl":60}'
  while IFS='|' read -r rel type value; do
    [ -n "$rel" ] || continue
    say ""
    create "$rel.$L.$zone" "$(jq -cn --arg t "$type" --arg v "$value" '{type:$t,value:$v,ttl:60} + (if $t == "MX" then {priority:10} else {} end)')"
  done <<FORMS
_c-in|CNAME|$L.$zone
_c-apex|CNAME|$zone
_c-dot|CNAME|target.example.net.
_c-upper|CNAME|Target.Example.NET
_c-rel|CNAME|relative-zwprobe
_mx-in|MX|$L.$zone
_mx-apex|MX|$zone
_mx-dot|MX|mx.example.net.
FORMS
  no_hidden_srv "$L.$zone"
  for host in "$L.$zone" "$zone" "sip.example.net." "Sip.Example.NET"; do
    say ""
    create "$L.$zone" "$(jq -cn --arg h "$host" '{type:"SRV",service:"_sip",protocol:"_tcp",priority:10,port:5060,host:$h,ttl:60}')"
  done
  say ""
  say "# the raw listings"
  req GET "/api/v1/domains/$L.$zone/dns-records?limit=100&offset=0"
  req GET "/api/v1/domains/_sip._tcp.$L.$zone/dns-records?limit=100&offset=0"
  for rel in _c-in _c-apex _c-dot _c-upper _c-rel _mx-in _mx-apex _mx-dot; do
    req GET "/api/v1/domains/$rel.$L.$zone/dns-records?limit=100&offset=0"
  done
  settle "_mx-apex.$L.$zone" MX
  serials
  for rel in _c-in _c-apex _c-dot _c-upper _c-rel; do ask_dns "$rel.$L.$zone" CNAME; done
  for rel in _mx-in _mx-apex _mx-dot; do ask_dns "$rel.$L.$zone" MX; done
  ask_dns "_sip._tcp.$L.$zone" SRV
  ;;

ttl)
  # P3: one A record each, at a name of its own (each a subdomain: an A record at a name that
  # begins with an underscore is never served), with no TTL and with TTLs around and beyond the
  # client's range of 60 to 86400. Also a PATCH to a TTL outside the range.
  trap cleanup EXIT
  say "# P3 timeweb_cloud ttl, zone $zone, label $L, $(date -u +%FT%TZ)"
  subdomain "$L.$zone"
  last=""
  n=0
  for ttl in none 0 1 59 60 86400 86401 604800 2147483648; do
    n=$((n + 1))
    name="ttl-$ttl.$L.$zone"
    say ""
    say "# TTL $ttl"
    subdomain "$name"
    if [ "$ttl" = none ]; then
      create "$name" "{\"type\":\"A\",\"value\":\"192.0.2.$n\"}"
    else
      create "$name" "{\"type\":\"A\",\"value\":\"192.0.2.$n\",\"ttl\":$ttl}"
    fi
    if [ "$status" = 201 ]; then
      say "   stored TTL: $(jq -r '.dns_record.ttl' <<<"$body" 2>/dev/null)"
      last="$name"
    fi
  done
  say ""
  say "# a PATCH of the record with TTL 60 to TTL 30 and to TTL 100000"
  for entry in "${created[@]:-}"; do
    case "$entry" in
      "ttl-60.$L.$zone "*)
        req PATCH "/api/v2/domains/${entry% *}/dns-records/${entry#* }" '{"type":"A","value":"192.0.2.5","ttl":30}'
        req PATCH "/api/v2/domains/${entry% *}/dns-records/${entry#* }" '{"type":"A","value":"192.0.2.5","ttl":100000}'
        req GET "/api/v1/domains/${entry% *}/dns-records?limit=100&offset=0"
        ;;
    esac
  done
  [ -n "$last" ] && settle "$last" A
  serials
  for ttl in none 0 1 59 60 86400 86401 604800 2147483648; do ask_dns "ttl-$ttl.$L.$zone" A; done
  ;;

zone)
  # P4: the answers the client reads as "no such domain" or "no such record".
  trap cleanup EXIT
  say "# P4 timeweb_cloud zone, zone $zone, label $L, $(date -u +%FT%TZ)"
  missing="$L.invalid"
  say ""
  say "# a domain the account does not hold"
  req GET "/api/v1/domains/$missing"
  req GET "/api/v1/domains/$missing/dns-records?limit=1&offset=0"
  req POST "/api/v2/domains/x.$missing/dns-records" '{"type":"TXT","value":"zw-probe"}'
  say ""
  say "# names of the zone that hold nothing, and a subdomain that does not exist"
  req GET "/api/v1/domains/nothing.$L.$zone/dns-records?limit=1&offset=0"
  req GET "/api/v1/domains/_nothing.$L.$zone/dns-records?limit=1&offset=0"
  req DELETE "/api/v1/domains/$zone/subdomains/nothing.$L"
  say ""
  say "# a record that is gone: created, deleted, then deleted and changed again"
  create "_z.$L.$zone" '{"type":"TXT","value":"zw-probe-gone","ttl":60}'
  id="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
  if [ -n "$id" ]; then
    req DELETE "/api/v2/domains/_z.$L.$zone/dns-records/$id"
    req DELETE "/api/v2/domains/_z.$L.$zone/dns-records/$id"
    req PATCH "/api/v2/domains/_z.$L.$zone/dns-records/$id" '{"type":"TXT","value":"zw-probe-gone","ttl":60}'
    # The id of a record of this zone, through the path of a name of the zone it is not at.
    create "_z2.$L.$zone" '{"type":"TXT","value":"zw-probe-elsewhere","ttl":60}'
    id2="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
    # Through the path of a name it is not at: does the path matter, or only the id?
    [ -n "$id2" ] && req DELETE "/api/v2/domains/_z3.$L.$zone/dns-records/$id2"
  fi
  ;;

page)
  sub="${2:-make}"
  if [ "$sub" = make ]; then
    # P5: N TXT records at names of their own that begin with an underscore (no subdomains), all
    # in the zone's listing, which the client reads with pages of 100.
    count="${3:-105}"
    case "$count" in '' | *[!0-9]*) die "N must be a number" ;; esac
    [ "$count" -le 600 ] || die "N above 600 is not needed"
    ids="$logdir/$stamp-timeweb_cloud-page-ids"
    say "# P5 timeweb_cloud page make, zone $zone, label $L, $count records, $(date -u +%FT%TZ)"
    : >"$ids"
    for ((i = 1; i <= count; i++)); do
      pause=0.2 create "_p$i.$L.$zone" "{\"type\":\"TXT\",\"value\":\"zw-probe-page-$i\",\"ttl\":60}"
      id="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
      [ -n "$id" ] && echo "_p$i.$L.$zone $id" >>"$ids"
    done
    created=()
    say "created $(wc -l <"$ids") records; ids in $ids"
    for offset in 0 100 200 300 400 500 600 700; do
      req GET "/api/v1/domains/$zone/dns-records?limit=100&offset=$offset"
      say "   page at offset $offset: meta.total $(jq -r '.meta.total' <<<"$body" 2>/dev/null), items $(jq -r '.dns_records | length' <<<"$body" 2>/dev/null)"
      [ "$(jq -r '.dns_records | length' <<<"$body" 2>/dev/null)" = 100 ] || break
    done
    say "now run live_timeweb_cloud_read_only and count the TXT rrsets below $L in its log; then: $0 page drop $ids"
  else
    ids="${3:-$(ls -1t "$logdir"/*-timeweb_cloud-page-ids 2>/dev/null | head -n1)}"
    [ -f "$ids" ] || die "no id file"
    say "# P5 timeweb_cloud page drop, zone $zone, ids from $ids, $(date -u +%FT%TZ)"
    while read -r name id; do
      case "$name" in _p*.zwprobe-*."$zone") ;; *) die "unexpected name $name in $ids" ;; esac
      pause=0.2 req DELETE "/api/v2/domains/$name/dns-records/$id"
    done <"$ids"
    L="$(head -n1 "$ids" | awk '{print $1}' | cut -d. -f2)"
    left
  fi
  ;;

rate)
  # P6: reads only, PAR at a time, stopped at the first answer that is not 200; then the
  # refusal's status, headers and body, and no further request. Run last of everything.
  max="${2:-600}"
  par="${3:-8}"
  say "# P6 timeweb_cloud rate, zone $zone, up to $max reads, $par at a time, $(date -u +%FT%TZ)"
  tmpd="$(mktemp -d /var/tmp/zwprobe-rate.XXXXXX)"
  chmod 700 "$tmpd"
  (umask 077 && auth >"$tmpd/k")
  url="$base/api/v1/domains/$zone/dns-records?limit=1&offset=0"
  start=$(date +%s)
  n=0
  : >"$tmpd/codes"
  while [ "$n" -lt "$max" ] && [ ! -f "$tmpd/hit.h" ]; do
    seq 1 "$par" | xargs -P "$par" -I{} sh -c '
      d="$1"; u="$2"; t="$d/r.$$.{}"
      c="$(curl -sS --max-time 30 -K "$d/k" -D "$t.h" -o "$t.b" -w "%{http_code}" "$u" 2>/dev/null)"
      echo "${c:-000}" >>"$d/codes"
      if [ "$c" != 200 ]; then
        cp "$t.h" "$d/hit.h" 2>/dev/null || echo "no answer (curl status ${c:-000})" >"$d/hit.h"
        cp "$t.b" "$d/hit.b" 2>/dev/null || : >"$d/hit.b"
      fi
      rm -f "$t.h" "$t.b"' _ "$tmpd" "$url"
    n=$((n + par))
  done
  rm -f "$tmpd/k"
  say "requests sent: $n in $(($(date +%s) - start)) s; statuses: $(sort "$tmpd/codes" | uniq -c | tr '\n' ' ')"
  if [ -f "$tmpd/hit.h" ]; then
    say "refusal: $(head -n1 "$tmpd/hit.h" | tr -d '\r')"
    say "refusal headers: $(grep -viE '^(set-cookie|date|server|connection|strict-transport|x-request-id|cf-ray):' "$tmpd/hit.h" | tr -d '\r' | tr '\n' '|')"
    say "refusal body: $(cut -c1-600 "$tmpd/hit.b")"
    # How long the refusal lasts (P6 "one read after the stated wait"; none is stated): nothing
    # for 15 minutes, one read; if refused, nothing for 30 minutes more, one read.
    verdict="refused, still refused after 45 min"
    for wait in 900 1800; do
      say "nothing sent for $wait s, then one read"
      sleep "$wait"
      (umask 077 && auth >"$tmpd/k")
      c="$(curl -sS --max-time 30 -K "$tmpd/k" -o /dev/null -w '%{http_code}' "$url" 2>/dev/null)"
      rm -f "$tmpd/k"
      say "   one read after the wait: ${c:-000}"
      if [ "$c" = 200 ]; then
        verdict="refused after $n requests in under $(($(date +%s) - start)) s; accepted again after a wait of $wait s"
        break
      fi
    done
    say "summary: rate: $verdict"
  else
    say "no refusal within $n requests"
    say "summary: rate: no refusal within $n requests"
  fi
  rm -rf "$tmpd"
  ;;

sustain)
  # P6, the sustained part: reads one after another, one a second (the client's pace without
  # pacing), stopped at the first answer that is not 200; then that answer's status, headers and
  # body, and no further request. Run it after the burst and its wait (15 minutes, none stated).
  count="${2:-100}"
  case "$count" in '' | *[!0-9]*) die "N must be a number" ;; esac
  say "# P6 timeweb_cloud sustain, zone $zone, $count reads at one a second, $(date -u +%FT%TZ)"
  tmpd="$(mktemp -d /var/tmp/zwprobe-rate.XXXXXX)"
  (umask 077 && auth >"$tmpd/k")
  url="$base/api/v1/domains/$zone/dns-records?limit=1&offset=0"
  start=$(date +%s)
  n=0
  total_ms=0
  while [ "$n" -lt "$count" ]; do
    n=$((n + 1))
    out="$(curl -sS --max-time 30 -K "$tmpd/k" -D "$tmpd/h" -o "$tmpd/b" -w '%{http_code} %{time_total}' "$url" 2>/dev/null)"
    code="${out%% *}"
    ms="$(awk -v t="${out#* }" 'BEGIN { printf "%d", t * 1000 }')"
    total_ms=$((total_ms + ms))
    if [ "$code" != 200 ]; then
      say "refusal at request $n after $(($(date +%s) - start)) s: $(head -n1 "$tmpd/h" 2>/dev/null | tr -d '\r') (curl ${code:-000})"
      say "refusal headers: $(grep -viE '^(set-cookie|date|server|connection|strict-transport|x-request-id|cf-ray):' "$tmpd/h" 2>/dev/null | tr -d '\r' | tr '\n' '|')"
      say "refusal body: $(cut -c1-600 "$tmpd/b" 2>/dev/null)"
      break
    fi
    sleep 1
  done
  rm -f "$tmpd/k"
  say "requests sent: $n in $(($(date +%s) - start)) s; mean latency $((total_ms / n)) ms"
  [ "${code:-}" = 200 ] && say "no refusal within $n requests at one a second"
  rm -rf "$tmpd"
  ;;

tails)
  # The open items of the Timeweb Cloud tails list, by plain requests, in one run with one wait
  # at the name servers at the end: W4 (a token that is not a token), W6 (TXT of 2100 to 4095
  # octets), W12 (SRV service and protocol forms), W15 (a null MX and a one-label exchange), W16
  # (NS and CAA through the create), W18 (an SRV record changed and deleted through the path of
  # its owner name), W19 (a record changed and deleted through the path of another name), W20
  # (bodies and parameters the mock refuses by invention), W25 (the `v2` listings, which the
  # description says hold the records of the whole zone). Never at the apex, never an SRV below
  # an underscore name, never an A or AAAA there. After each form a checkpoint (a canary TXT
  # record every name server must serve within 15 minutes) attributes a stall of the zone's
  # publication to that form, and stops the probe. A form the client refuses that the API
  # accepts (the SRV service `sip`, which stalled the zone on 2026-12-07; a record changed into
  # an A record at an underscore name) is deleted at once, before its checkpoint.
  trap cleanup EXIT
  say "# tails timeweb_cloud, zone $zone, label $L, $(date -u +%FT%TZ)"
  say "   delegation at 1.1.1.1: $(dig +short NS "$zone." @1.1.1.1 | sort | tr '\n' ' ')"
  results=()
  note_result() { results+=("$1"); say "   => $1"; }

  say ""
  say "# W4: a token that is not a token"
  out="$(curl -sS --max-time 30 -H 'Authorization: Bearer zw-probe-not-a-token' -w '\n%{http_code}' "$base/api/v1/domains?limit=1&offset=0" 2>&1)"
  say "   GET /api/v1/domains -> ${out##*$'\n'} $(head -c 400 <<<"${out%$'\n'*}")"
  note_result "W4 garbage token: ${out##*$'\n'} $(jq -r '.error_code // empty' <<<"${out%$'\n'*}" 2>/dev/null)"

  say ""
  say "# W25: the v2 listings of the zone and of a subdomain"
  subdomain "$L.$zone"
  create "$L.$zone" '{"type":"A","value":"192.0.2.1","ttl":60}'
  req GET "/api/v2/domains/$zone/dns-records?limit=100&offset=0"
  say "   zone v2: status $status, total $(jq -r '.meta.total // empty' <<<"$body" 2>/dev/null), types $(jq -c '[.dns_records[]?.type] | group_by(.) | map({(.[0]): length}) | add' <<<"$body" 2>/dev/null), the label's A listed: $(jq -r --arg l "$L" '[.dns_records[]? | select(.type == "A" and (((.data.subdomain // "") | contains($l)) or ((.fqdn // "") | contains($l))))] | length' <<<"$body" 2>/dev/null)"
  zone_v2="$status"
  req GET "/api/v2/domains/$L.$zone/dns-records?limit=100&offset=0"
  note_result "W25 v2 listing: zone $zone_v2, subdomain $status (see the lines above for what they hold)"
  checkpoint "W25 (an A record at a new subdomain: the zone publishes at the start)"

  say ""
  say "# W6: TXT values of 2100, 3000, 4000 and 4095 octets"
  last=""
  for n in 2100 3000 4000 4095; do
    create "_l$n.$L.$zone" "$(jq -cn --argjson n "$n" '{type:"TXT",value:([range(0;$n)] | map("x") | join("")),ttl:60}')"
    [ "$status" = 201 ] && last="_l$n.$L.$zone"
    note_result "W6 $n octets: $status $(jq -r '.error_code // empty' <<<"$body" 2>/dev/null)"
  done
  checkpoint "W6"

  say ""
  say "# W12: SRV service and protocol forms, through the path of the label (a subdomain)"
  for sp in "sip _tcp" "_SIP _tcp" "_sip _xyz" "_$(printf 'a%.0s' $(seq 1 62)) _tcp"; do
    set -- $sp
    create "$L.$zone" "$(jq -cn --arg s "$1" --arg p "$2" '{type:"SRV",service:$s,protocol:$p,priority:10,port:5060,host:"sip.example.net",ttl:60}')"
    note_result "W12 service $(cut -c1-12 <<<"$1") protocol $2: $status $(jq -r '.error_code // empty' <<<"$body" 2>/dev/null)"
    id="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
    # Every one of these forms is one the client refuses: deleted at once if it was taken.
    [ -n "$id" ] && drop_now "$1.$(tr '[:upper:]' '[:lower:]' <<<"$2").$L.$zone" "$id"
  done
  checkpoint "W12"

  say ""
  say "# W15: a null MX and an exchange of one label, at an underscore name"
  for v in "." "mx"; do
    create "_mx.$L.$zone" "$(jq -cn --arg v "$v" '{type:"MX",value:$v,priority:0,ttl:60}')"
    note_result "W15 MX value '$v': $status $(jq -r '.error_code // empty' <<<"$body" 2>/dev/null) stored $(jq -c '.dns_record.data.value // empty' <<<"$body" 2>/dev/null)"
  done
  checkpoint "W15"

  say ""
  say "# W16: NS and CAA through the create, each at a subdomain of its own"
  subdomain "ns.$L.$zone"
  create "ns.$L.$zone" '{"type":"NS","value":"ns.example.net","ttl":60}'
  note_result "W16 NS: $status $(jq -r '.error_code // empty' <<<"$body" 2>/dev/null) $(jq -c '.message // empty' <<<"$body" 2>/dev/null | cut -c1-120)"
  subdomain "caa.$L.$zone"
  create "caa.$L.$zone" '{"type":"CAA","value":"0 issue \"ca.example.net\"","ttl":60}'
  note_result "W16 CAA: $status $(jq -r '.error_code // empty' <<<"$body" 2>/dev/null) $(jq -c '.message // empty' <<<"$body" 2>/dev/null | cut -c1-120)"
  checkpoint "W16 (NS, CAA)"

  say ""
  say "# W18: an SRV record changed and deleted through the path of its owner name"
  create "$L.$zone" '{"type":"SRV","service":"_zwsrv","protocol":"_tcp","priority":10,"port":5060,"host":"sip.example.net","ttl":60}'
  srv="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
  if [ -n "$srv" ]; then
    req PATCH "/api/v2/domains/_zwsrv._tcp.$L.$zone/dns-records/$srv" '{"type":"SRV","service":"_zwsrv","protocol":"_tcp","priority":10,"port":5061,"host":"sip.example.net","ttl":120}'
    patch_status="$status"
    req DELETE "/api/v2/domains/_zwsrv._tcp.$L.$zone/dns-records/$srv"
    note_result "W18 SRV through its owner's path: PATCH $patch_status, DELETE $status (the wildcard kind is the same call with a * label; the underscore kind is never written)"
  fi
  checkpoint "W18"

  say ""
  say "# W19: a record changed and deleted through the path of another name of the zone"
  create "_t1.$L.$zone" '{"type":"TXT","value":"zw-probe-one","ttl":60}'
  one="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
  create "_t2.$L.$zone" '{"type":"TXT","value":"zw-probe-two","ttl":60}'
  if [ -n "$one" ]; then
    req PATCH "/api/v2/domains/_t2.$L.$zone/dns-records/$one" '{"type":"TXT","value":"zw-probe-one-changed","ttl":60}'
    p1="$status"
    req PATCH "/api/v2/domains/$L.$zone/dns-records/$one" '{"type":"TXT","value":"zw-probe-one-changed","ttl":60}'
    p2="$status"
    req DELETE "/api/v2/domains/_t2.$L.$zone/dns-records/$one"
    d1="$status"
    req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
    say "   _t1 now: $(jq -c --arg s "_t1.$L" '[.dns_records[]? | select(.data.subdomain == $s) | .data.value]' <<<"$body" 2>/dev/null)"
    note_result "W19 another name's path: PATCH via an underscore name $p1, via a subdomain $p2, DELETE via an underscore name $d1"
  fi
  checkpoint "W19"

  say ""
  say "# W20: bodies and parameters"
  create "_b.$L.$zone" '{"type":"TXT","value":"zw-probe-b","ttl":60,"foo":1}'
  w20="unknown key $status"
  create "_b.$L.$zone" '{"type":"TXT","value":"zw-probe-b2","ttl":"abc"}'
  w20="$w20, ttl text $status"
  create "_mx2.$L.$zone" '{"type":"MX","value":"mx.example.net","priority":70000,"ttl":60}'
  w20="$w20, priority 70000 $status"
  create "$L.$zone" '{"type":"SRV","service":"_zwp","protocol":"_tcp","priority":10,"port":70000,"host":"sip.example.net","ttl":60}'
  w20="$w20, port 70000 $status"
  if [ -n "${one:-}" ]; then
    req PATCH "/api/v2/domains/_t1.$L.$zone/dns-records/$one" '{"type":"A","value":"192.0.2.9","ttl":60}'
    w20="$w20, update with another type $status"
    # Now an A record at an underscore name, a form the client refuses: deleted at once.
    [ "$status" = 200 ] && drop_now "_t1.$L.$zone" "$one"
  fi
  for q in "limit=0&offset=0" "limit=1&offset=-1" "limit=abc&offset=0"; do
    req GET "/api/v1/domains/$zone/dns-records?$q"
    w20="$w20, $q $status"
  done
  note_result "W20: $w20"
  checkpoint "W20"

  serials
  for n in 2100 3000 4000 4095; do ask_dns "_l$n.$L.$zone" TXT; done
  ask_dns "_mx.$L.$zone" MX
  ask_dns "ns.$L.$zone" NS
  ask_dns "caa.$L.$zone" CAA
  say ""
  say "summary: $(printf '%s; ' "${results[@]}")"
  ;;

apex | apexmx)
  # apexmx: W1 alone, an MX record at the zone created, listed and deleted within seconds (so that
  # it most likely never reaches the name servers), then one checkpoint.
  # W27: what the name servers serve as TXT at the zone itself, before, with and after a TXT record
  # there (the provider's SPF text was served while no listing held it). W2 and W1: an SRV record
  # whose service belongs to the zone (`_zwprobe._tcp.<zone>`, created through the zone's path),
  # and in which listings it and its identifier are. With ZW_APEX_MX=1, an MX record at the zone
  # (`mx.example.net`, priority 65535; it redirects the zone's mail while it exists, so it is off
  # by default). Each record is deleted right after its checkpoint; the EXIT trap deletes what is
  # left. Nothing at the zone is touched but what this mode created.
  trap cleanup EXIT
  results=()
  note_result() { results+=("$1"); say "   => $1"; }
  apex_create() { # <fqdn: the zone or _zwprobe._tcp.<zone>> <json>
    case "$1" in "$zone" | "_zwprobe._tcp.$zone") ;; *) die "apex mode writes only at $zone" ;; esac
    req POST "/api/v2/domains/$1/dns-records" "$2"
    local id
    id="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
    [ -n "$id" ] && created+=("$1 $id")
    return 0
  }
  apex_listings() { # <what>
    req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
    say "   v1 zone listing, $1: $(jq -c '[.dns_records[]? | select((.data.subdomain // null) == null or ((.data.subdomain // "") | startswith("_zwprobe"))) | {id, type, s: .data.subdomain, service: .data.service}]' <<<"$body" 2>/dev/null)"
    req GET "/api/v2/domains/$zone/dns-records?limit=100&offset=0"
    say "   v2 zone listing, $1: $(jq -c '[.dns_records[]? | select((.data.subdomain // null) == null or ((.data.subdomain // "") | startswith("_zwprobe"))) | {id, type, s: .data.subdomain, service: .data.service, fqdn}]' <<<"$body" 2>/dev/null)"
  }
  say "# apex timeweb_cloud, zone $zone, label $L, $(date -u +%FT%TZ)"
  say "   delegation at 1.1.1.1: $(dig +short NS "$zone." @1.1.1.1 | sort | tr '\n' ' ')"
  serials
  subdomain "$L.$zone"
  [ "$mode" = apex ] && checkpoint "the start (the zone publishes)"
  if [ "$mode" = apex ]; then
  say ""
  say "# W27: TXT at the zone itself"
  ask_dns "$zone" TXT
  apex_listings "before"
  apex_create "$zone" "{\"type\":\"TXT\",\"value\":\"zw-probe-apex-$L\",\"ttl\":60}"
  txt="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
  note_result "W27 TXT at the zone: $status"
  apex_listings "with the TXT record"
  checkpoint "W27 TXT at the zone"
  ask_dns "$zone" TXT
  if [ -n "$txt" ]; then
    req DELETE "/api/v2/domains/$zone/dns-records/$txt"
    note_result "W27 delete: $status"
    [ "$status" = 204 ] && created=("${created[@]/"$zone $txt"/}")
  fi
  checkpoint "W27 the TXT record deleted"
  ask_dns "$zone" TXT
  apex_listings "after"

  say ""
  say "# W2: an SRV record whose service belongs to the zone"
  apex_create "$zone" '{"type":"SRV","service":"_zwprobe","protocol":"_tcp","priority":10,"port":5060,"host":"sip.example.net","ttl":60}'
  srv="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
  note_result "W2 SRV through the zone's path: $status $(jq -c '.dns_record.data // empty' <<<"$body" 2>/dev/null)"
  apex_listings "with the SRV record"
  req GET "/api/v1/domains/_zwprobe._tcp.$zone/dns-records?limit=100&offset=0"
  note_result "W2 listing of _zwprobe._tcp.<zone>: $status, ids $(jq -c '[.dns_records[]?.id]' <<<"$body" 2>/dev/null)"
  checkpoint "W2 SRV at the zone"
  ask_dns "_zwprobe._tcp.$zone" SRV
  if [ -n "$srv" ]; then
    req DELETE "/api/v2/domains/$zone/dns-records/$srv"
    d1="$status"
    [ "$status" = 404 ] && req DELETE "/api/v2/domains/_zwprobe._tcp.$zone/dns-records/$srv"
    note_result "W2 delete through the zone's path $d1, then through the owner's ${status}"
    [ "$status" = 204 ] && created=("${created[@]/"$zone $srv"/}")
  fi
  checkpoint "W2 the SRV record deleted"
  fi

  if [ "${ZW_APEX_MX:-}" = 1 ] || [ "$mode" = apexmx ]; then
    say ""
    say "# W1: an MX record at the zone"
    apex_create "$zone" '{"type":"MX","value":"mx.example.net","priority":65535,"ttl":60}'
    mx="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"
    note_result "W1 MX at the zone: $status $(jq -c '.dns_record // empty' <<<"$body" 2>/dev/null | cut -c1-200)"
    apex_listings "with the MX record"
    req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
    note_result "W1 v1 zone listing holds the MX: $(jq -r --arg i "$mx" '[.dns_records[]? | select((.id|tostring) == $i)] | length' <<<"$body" 2>/dev/null)"
    if [ -n "$mx" ]; then
      req DELETE "/api/v2/domains/$zone/dns-records/$mx"
      note_result "W1 MX delete: $status"
      [ "$status" = 204 ] && created=("${created[@]/"$zone $mx"/}")
    fi
    checkpoint "W1 the MX record deleted"
  fi
  serials
  say ""
  say "summary: $(printf '%s; ' "${results[@]}")"
  ;;

cnametxt)
  # W5: what the name servers serve for a name that holds a CNAME next to the provider's TXT
  # record, as a CNAME at a name that needs a new subdomain leaves it; and whether such a pair
  # holds up the publication of the zone (the SOA serials, and an ordinary record written next).
  trap cleanup EXIT
  say "# W5 timeweb_cloud cnametxt, zone $zone, label $L, $(date -u +%FT%TZ)"
  say "   delegation at 1.1.1.1: $(dig +short NS "$zone." @1.1.1.1 | sort | tr '\n' ' ')"
  serials
  subdomain "c.$L.$zone" keep
  create "c.$L.$zone" '{"type":"CNAME","value":"target.example.net","ttl":60}'
  req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
  say "   TXT at c.$L: $(jq -c --arg s "c.$L" '[.dns_records[]? | select(.data.subdomain == $s) | .data.value]' <<<"$body" 2>/dev/null)"
  # An ordinary record written after the pair: is it published?
  create "_after.$L.$zone" '{"type":"TXT","value":"zw-probe-after","ttl":60}'
  settle "_after.$L.$zone" TXT
  serials
  ask_dns "c.$L.$zone" CNAME
  ask_dns "c.$L.$zone" TXT
  ask_dns "c.$L.$zone" A
  ask_dns "_after.$L.$zone" TXT
  ns1="$(servers | head -n1)"
  say ""
  say "summary: cnametxt: CNAME query $(dig +norecurse +short CNAME "c.$L.$zone." "@$ns1" | tr '\n' ' '); TXT query $(dig +norecurse +noall +answer TXT "c.$L.$zone." "@$ns1" | tr '\t\n' '  ' | cut -c1-200); the record written after it $( [ -n "$(dig +norecurse +short TXT "_after.$L.$zone." "@$ns1")" ] && echo served || echo NOT served)"
  ;;

state | cleanup)
  # state: what the zone holds and what its name servers serve. The `v2` listing of the zone
  # (observed on 2026-12-07 to hold the records of the whole zone, not only TXT), the domain's
  # subdomains, each name server's SOA serial, and every test-labelled name asked at each server.
  # cleanup: deletes ONLY records and subdomains whose name holds a test label (zw-live-<16 hex>,
  # _zw-live-<16 hex>, <prefix>-<16 hex>, zwprobe-<8 to 16 hex>) and nothing else, then shows the
  # zone's counts against the baseline shape (15 A, 13 AAAA, 1 TXT at the apex). Names that no
  # listing shows can be added with ZW_CLEAN_NAMES="<name> ..." (each must hold a test label).
  prefix="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_PREFIX:-zwlive}"
  # A label anywhere in the relative name (the `subdomain` field): zw-live-<hex>, _zw-live-<hex>,
  # zwlive-<hex>, <prefix>-<hex> or zwprobe-<hex>, 8 to 16 hex digits.
  pat="(^|[.])_?(zw-live|zwlive|${prefix}|zwprobe)-[0-9a-f]{8,16}([.]|\$)"
  say "# timeweb_cloud $mode, zone $zone, $(date -u +%FT%TZ)"
  say "   delegation at 1.1.1.1: $(dig +short NS "$zone." @1.1.1.1 | sort | tr '\n' ' ')"
  all_records() { # every record of the v2 listing of the zone, as JSON lines, into $records
    local offset=0 total=1 page
    records=""
    while [ "$offset" -lt "$total" ] && [ "$offset" -lt 20000 ]; do
      pause=0.2 req GET "/api/v2/domains/$zone/dns-records?limit=100&offset=$offset" >/dev/null
      [ "$status" = 200 ] || { say "   the v2 listing failed: $status"; return 1; }
      total="$(jq -r '.meta.total // 0' <<<"$body")"
      page="$(jq -c '.dns_records[]?' <<<"$body")"
      [ -n "$page" ] || break
      records="$records$page"$'\n'
      offset=$((offset + 100))
    done
  }
  counts() {
    all_records || return
    say "   records: $(grep -c . <<<"$records") $(jq -sc 'map(.type) | group_by(.) | map({(.[0]): length}) | add' <<<"$records") (baseline 29: A 15, AAAA 13, TXT 1 at the apex)"
  }
  serials() { local ns; for ns in $(servers); do say "   $ns serial $(dig +norecurse +short SOA "$zone." "@$ns" | awk '{print $3}')"; done; }
  tested() { # test-labelled records: "<id> <type> <relative name> <service> <protocol>"
    jq -r --arg p "$pat" 'select((.data.subdomain // "") | test($p)) | [.id, .type, .data.subdomain, (.data.service // "-"), (.data.protocol // "-")] | @tsv' <<<"$records"
  }
  all_records || exit 1
  if [ "$mode" = state ]; then
    say ""
    say "# every record of the zone (v2 listing): id type name value ttl"
    jq -r '[.id, .type, (.data.subdomain // "@"), ((.data.value // .data.host // "") | tostring | .[0:80]), .ttl] | @tsv' <<<"$records" | sed 's/^/   /' | tee -a "$log"
    req GET "/api/v1/domains/$zone"
    say "   subdomains: $(jq -r '[.domain.subdomains[]?.fqdn] | join(" ")' <<<"$body")"
    say ""
    say "# the name servers"
    serials
    for line in $(tested | awk '{print $3 "|" $2}' | sort -u) ${ZW_CLEAN_NAMES:-}; do
      n="${line%%|*}"; t="${line#*|}"; [ "$t" = "$line" ] && t=ANY
      ask_dns "${n%."$zone"}.$zone" "$t"
    done
    say ""
    say "summary: state: $(grep -c . <<<"$records") records $(jq -sc 'map(.type) | group_by(.) | map({(.[0]): length}) | add' <<<"$records"), $(tested | grep -c .) test-labelled; serials $(for ns in $(servers); do dig +norecurse +short SOA "$zone." "@$ns" | awk '{printf "%s ", $3}'; done)"
  else
    say ""
    say "# deleting the test-labelled records"
    while IFS=$'\t' read -r id type rel service protocol; do
      [ -n "$id" ] || continue
      grep -qE "$pat" <<<"$rel" || { say "   skipped $id $type $rel: no test label"; continue; }
      say "   matched $(jq -c --argjson i "$id" 'select(.id == $i)' <<<"$records")"
      req DELETE "/api/v2/domains/$rel.$zone/dns-records/$id"
      # An SRV record is deleted through its owner's path (observed 2026-12-07, W18); a record whose
      # subdomain is gone (the `sip` SRV of 2026-12-07 outlived its subdomain) is tried at the
      # zone's path, by v2 and then by the v1 call of the API description.
      if [ "$status" = 404 ] && [ "$type" = SRV ] && [ "$service" != - ]; then
        req DELETE "/api/v2/domains/$service.$(tr 'A-Z' 'a-z' <<<"$protocol").$rel.$zone/dns-records/$id"
      fi
      [ "$status" = 404 ] && req DELETE "/api/v2/domains/$zone/dns-records/$id"
      [ "$status" = 404 ] && req DELETE "/api/v1/domains/$zone/dns-records/$id"
      [ "$status" = 404 ] && say "   NOT DELETED $id: every path answered 404"
    done <<<"$(tested)"
    for n in ${ZW_CLEAN_NAMES:-}; do
      n="${n%.}"; n="${n%."$zone"}"
      grep -qE "$pat" <<<"$n" || { say "   skipped $n: no test label"; continue; }
      req GET "/api/v1/domains/$n.$zone/dns-records?limit=100&offset=0"
      for id in $(jq -r '.dns_records[]?.id // empty' <<<"$body" 2>/dev/null); do
        req DELETE "/api/v2/domains/$n.$zone/dns-records/$id"
      done
    done
    say ""
    say "# deleting the test-labelled subdomains"
    req GET "/api/v1/domains/$zone"
    for f in $(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" | sed "s/[.]$zone\$//" | grep -E "$pat" | awk -F. '{print NF, $0}' | sort -rn | cut -d' ' -f2); do
      f="$f.$zone"
      say "   matched subdomain $f"
      req DELETE "/api/v1/domains/$zone/subdomains/${f%."$zone"}"
    done
    say ""
    counts
    say "summary: cleanup: $(grep -c . <<<"$records") records left $(jq -sc 'map(.type) | group_by(.) | map({(.[0]): length}) | add' <<<"$records"), $(tested | grep -c .) test-labelled"
  fi
  ;;

clean)
  # The subdomains a live test printed as `SUBDOMAIN LEFT: <name>` or announced as `writes at
  # <name>` in its log: each is deleted when its own listing holds no record and the zone's
  # listing holds no TXT record there but the provider's own `v=spf1 include:_spf.timeweb.ru ~all`
  # (deleting a subdomain deletes its records). Nothing else is touched.
  src="${2:?the log of a live test}"
  [ -f "$src" ] || die "no file $src"
  say "# timeweb_cloud clean, zone $zone, names from $src, $(date -u +%FT%TZ)"
  req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
  zonelist="$body"
  for name in $(grep -oE '(SUBDOMAIN LEFT|writes at):? [^ ]+' "$src" | awk '{print $NF}' | sed 's/\.$//' | sort -u); do
    case "$name" in
      *zwlive-[0-9a-f]*."$zone" | *zw-live-[0-9a-f]*."$zone") ;;
      *) say "   skipped $name: no test label, or not in $zone"; continue ;;
    esac
    rel="${name%."$zone"}"
    req GET "/api/v1/domains/$name/dns-records?limit=100&offset=0"
    own="$(jq -r '.dns_records | length' <<<"$body" 2>/dev/null)"
    txt="$(jq -r --arg s "$rel" '[.dns_records[]? | select(.data.subdomain == $s and .data.value != "v=spf1 include:_spf.timeweb.ru ~all")] | length' <<<"$zonelist" 2>/dev/null)"
    if [ "$status" = 200 ] && [ "$own" = 0 ] && [ "$txt" = 0 ]; then
      req DELETE "/api/v1/domains/$zone/subdomains/$rel"
    else
      say "   kept $name: status $status, $own records in its listing, $txt TXT records other than the provider's in the zone's"
    fi
  done
  req GET "/api/v1/domains/$zone"
  say "   test subdomains left in the zone: $(jq -r '[.domain.subdomains[]?.fqdn | select(test("zw-?live-|zwprobe-"))] | join(" ")' <<<"$body" 2>/dev/null)"
  ;;

*)
  die "unknown mode $mode"
  ;;
esac
