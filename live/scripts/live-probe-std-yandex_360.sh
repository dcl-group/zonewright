#!/usr/bin/env bash
# The standard probes of TESTING_PROVIDERS.md (section 6) for Yandex 360 that plain requests can
# show and that are still open for it . Never add `set -x`: it would print the OAuth token.
#
#   live/scripts/live-probe-std-yandex_360.sh caa     CAA, one class of value per record: the tags issuewild, iodef and an
#                                                unknown one, the flags 1 and 128, `;` alone, `;` with `=`, `;` with a
#                                                space, a space alone, `=` alone, a value between quotes, an upper-case
#                                                tag, the value refused on 2026-12-06; an edit of a CAA record; listed,
#                                                then served (about 8 minutes)
#   live/scripts/live-probe-std-yandex_360.sh ttl     P3: TTLs above the largest accepted (2147483648, 4294967295), -1, a
#                                                string, a fraction; what the name servers serve for 0, 1, 59, 60, 300
#                                                and 2147483647 (about 7 minutes)
#   live/scripts/live-probe-std-yandex_360.sh forms   P2: targets inside the zone and the zone itself (CNAME, MX, NS, SRV),
#                                                `@` as a target, letter case of names and targets, the order of the
#                                                values of a set, the raw form of a wildcard and of `_svc._tcp`; listed,
#                                                then served (about 8 minutes)
#   live/scripts/live-probe-std-yandex_360.sh zone    P4: read-only questions about the domain's own name: a trailing dot,
#                                                upper case, a name the organization lacks, the domain listing's view
#                                                of the zone (about 10 s)
#   live/scripts/live-probe-std-yandex_360.sh tails-txt     P1 forms still open: empty, only spaces, a tab inside and
#                                                at either end, a newline, U+0001, 256, 257, 270, 299 ASCII octets,
#                                                128 two-octet characters (256 octets), 127 of them and one ASCII (255),
#                                                `a""`, `a\`, `a;`, a quote at the start only, wrapped in quotes; listed
#                                                raw, then asked at both servers until served or 25 minutes
#   live/scripts/live-probe-std-yandex_360.sh tails-values  CAA flags 2, 64, 127, 129, 255, 256; CAA values with `\`,
#                                                with `a\"b`, with `é`; an MX exchange `.`, an SRV target `.` and one
#                                                without its dot, a CNAME `.`, an NS target without its dot; the
#                                                referral the servers give for a delegated name (authority section);
#                                                listed raw, then asked until served or 25 minutes
#   live/scripts/live-probe-std-yandex_360.sh tails-api     read and write answers the client does not see: an invalid
#                                                token, `Bearer` in place of `OAuth`, an edit of an unknown id and of a
#                                                deleted record, a duplicate A with another TTL, an MX preference and
#                                                an SRV port of 65536, `"ttl":"abc"`, an A address `::1`, an AAAA
#                                                address `192.0.2.1`, the listing with `name=` and `type=`, the domain
#                                                listing without `perPage`, DELETE of `abc`, the DNS listing of an
#                                                undelegated domain of the organization if there is one (about 1 min)
#   live/scripts/live-probe-std-yandex_360.sh tails-page make     1001 A records under one label, 5 a second at most,
#                                                stopped at the first refusal; the listing with perPage=1000, pages 1
#                                                and 2; the label is KEPT for `live_yandex_360_read_only` (about 5 min)
#   live/scripts/live-probe-std-yandex_360.sh tails-page drop <label>   deletes every record of `make` under <label>
#                                                by id, 5 a second at most, stopped at the first refusal (about 5 min)
#   live/scripts/live-probe-std-yandex_360.sh apex     one TXT record at the domain itself (`@`) with a value of its
#                                                own, created by this mode and deleted by its id; the existing apex
#                                                records are not touched; listed raw; asked at both servers until
#                                                served and, after the delete, until gone (up to 25 minutes each);
#                                                also an NS record with the target `.` below the label
#   live/scripts/live-probe-std-yandex_360.sh rate-write [N]   writes, 8 at a time: N creates of A records under one
#                                                label (default 2000), each deleted by id; stopped at the first
#                                                answer that is not 200, with its status, headers and body; after a
#                                                refusal no further call: remove the rest with `tails-page drop
#                                                <label>` once the refusal has ended
#   live/scripts/live-probe-std-yandex_360.sh rate [N] P6, LAST of everything: listing reads of one record, 8 at a time,
#                                                until the first answer that is not 200 (at most N reads, default
#                                                1600); then the refusal's status, headers and body, and exit without
#                                                another call
#
# Variables: the ZONEWRIGHT_LIVE_YANDEX_360_* lines of $ZW_LIVE_ENV (default ~/.env, mode 600),
# loaded with eval and never printed: the OAuth token from the credentials JSON, the organization
# id from the settings JSON. Every write is below a random label `zwprobe-<16 hex digits>` of the
# zone, never at the zone itself; a mode deletes what it created by record id, also when it ends
# early, and prints what is left under its label. The organization id is replaced by <org> in
# everything printed. The log goes to live-logs/.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
die() { echo "probe: $*" >&2; exit 2; }
[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_YANDEX_360_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_YANDEX_360_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines
S="$ZONEWRIGHT_LIVE_YANDEX_360_SETTINGS"
jq -e '[keys[]|select(test("_url$"))]|length==0' <<<"$S" >/dev/null \
  || die "the settings override an endpoint URL; the probe sends the token only to the provider's own endpoint"
org="$(jq -r '.org_id' <<<"$S")"
[ -n "$org" ] && [ "$org" != null ] || die "the settings hold no org_id"
zone="${ZONEWRIGHT_LIVE_YANDEX_360_ZONE%.}"
base="https://api360.yandex.net"
dns="/directory/v1/org/$org/domains/$zone/dns"
mode="${1:-}"
mkdir -p "$repo/live-logs"
log="$repo/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-std-yandex_360-${mode:-none}.log"
say() { echo "$*" | tee -a "$log"; }
hide() { sed "s/$org/<org>/g"; }
L="zwprobe-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"

# The Authorization header as a curl configuration line, on curl's standard input only.
# AUTH_AS=bearer sends the token with `Bearer`, AUTH_AS=invalid a token that is not one.
authconf() {
  AUTH_AS="${AUTH_AS:-oauth}" jq -rn '($ENV.ZONEWRIGHT_LIVE_YANDEX_360_CREDENTIALS|fromjson).oauth_token as $t
    | if $ENV.AUTH_AS == "bearer" then "Bearer " + $t elif $ENV.AUTH_AS == "invalid" then "OAuth zw-not-a-token" else "OAuth " + $t end
    | "header = \"Authorization: " + . + "\""'
}

# req <METHOD> <path> [json body]: one request; sets $status and $body and logs both.
req() {
  local method="$1" path="$2" data="${3:-}" out
  say ""
  say "## $method $(hide <<<"$path")"
  [ -z "$data" ] || say "   body: $data"
  local args=(-sS --max-time 40 -K - -X "$method" -w '\n%{http_code}')
  [ -z "$data" ] || args+=(-H 'Content-Type: application/json' --data-binary "$data")
  out="$(authconf | curl "${args[@]}" "$base$path" 2>&1)"
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
  [ "$status" = "$out" ] && body=""
  say "   status: $status"
  if [ -n "$body" ]; then
    { jq -c . <<<"$body" 2>/dev/null || echo "$body"; } | hide | cut -c1-3000 | sed 's/^/   /' | tee -a "$log"
  fi
  sleep 0.4
}

# The ids of the records this run created, deleted by `cleanup` on exit.
ids=()
add() { # <json body>: a create; the id of an accepted record is kept
  req POST "$dns" "$1"
  local id
  id="$(jq -r '.recordId // empty' <<<"$body" 2>/dev/null)"
  [ -n "$id" ] && ids+=("$id")
  last="$id"
}
all() { # every record, all pages of 100, into $records (JSON array)
  local page=1 pages=1
  records='[]'
  while [ "$page" -le "$pages" ] && [ "$page" -le 40 ]; do
    req GET "$dns?page=$page&perPage=100"
    records="$(jq -c --argjson a "$records" '$a + (.records // [])' <<<"$body" 2>/dev/null || echo "$records")"
    pages="$(jq -r '.pages // 1' <<<"$body" 2>/dev/null)"
    page=$((page + 1))
  done
}
listed() { # print every record under the label as the listing states it
  all
  jq -c --arg l "$L" '.[] | select((.name // "") | ascii_downcase | contains($l))' <<<"$records" 2>/dev/null \
    | cut -c1-400 | sed 's/^/   LISTED /' | tee -a "$log"
}
servers() { dig +short NS "$zone." | sort; }
ask_dns() { # <name> <type>: each name server's answer, without recursion
  local ns
  for ns in $(servers); do
    say "   $ns $2 $1: $(dig +norecurse +noall +answer +comments "$2" "$1." "@$ns" | grep -E 'status:|IN' | tr '\n' ' ' | cut -c1-900)"
  done
}
# The delegation of the zone as a public resolver sees it.
delegation() { say "delegation (@1.1.1.1): $(dig +short NS "$zone." @1.1.1.1 | sort | tr '\n' ' ')"; }
# poll_dns <type> <name>...: asks every name server for each name every 30 s, until each server
# answers each name with records or 25 minutes have passed; prints the first look that did and
# the last answers. Patient on purpose: the servers took up to 14 minutes on 2026-12-07.
poll_dns() {
  local type="$1" start now n ns left
  shift
  [ "$#" -gt 0 ] || return 0
  start=$(date +%s)
  declare -A seen=()
  while :; do
    left=0
    for n in "$@"; do
      for ns in $(servers); do
        [ -n "${seen[$n@$ns]:-}" ] && continue
        if dig +norecurse +noall +answer "$type" "$n." "@$ns" | grep -q "IN"; then
          seen[$n@$ns]=$(($(date +%s) - start))
        else
          left=$((left + 1))
        fi
      done
    done
    now=$(($(date +%s) - start))
    [ "$left" -eq 0 ] || [ "$now" -ge 1500 ] && break
    sleep 30
  done
  for n in "$@"; do
    for ns in $(servers); do
      say "   $ns $type $n: first served after ${seen[$n@$ns]:-never} s; now: $(dig +norecurse +noall +answer +comments "$type" "$n." "@$ns" | grep -E 'status:|IN' | tr '\n' ' ' | cut -c1-700)"
    done
  done
}
# try <what> <json body>: a create, its answer in one line, the name kept for poll_dns when taken.
taken=()
try() {
  add "$2"
  local msg
  msg="$(jq -c '{code,message}' <<<"$body" 2>/dev/null | cut -c1-200)"
  if [ -n "$last" ]; then
    say "   -> $1: TAKEN ($status), stored $(jq -c 'del(.recordId)' <<<"$body" 2>/dev/null | cut -c1-300)"
    taken+=("$(jq -r '.name' <<<"$2").$zone")
    accepted=$((accepted + 1))
  else
    say "   -> $1: REFUSED ($status) $msg"
    refused=$((refused + 1))
  fi
}
accepted=0
refused=0
cleanup() {
  [ "${#ids[@]}" -gt 0 ] || return 0
  say ""
  say "# cleanup: the ${#ids[@]} records this run created, by id"
  for id in "${ids[@]}"; do req DELETE "$dns/$id"; done
  all
  say "   left under $L: $(jq -r --arg l "$L" '[.[] | select((.name // "") | ascii_downcase | contains($l)) | "\(.name)/\(.type)/\(.recordId)"] | join(" ")' <<<"$records" 2>/dev/null)"
}

[ -n "$mode" ] || die "a mode: caa | ttl | forms | zone | tails-txt | tails-values | tails-api | tails-page | rate"
say "# yandex_360 standard probe $mode, zone $zone, label $L, $(date -u +%FT%TZ)"

case "$mode" in
  caa)
    trap cleanup EXIT
    say ""
    say "# 1. one CAA record per class of value"
    i=0
    while IFS='|' read -r what flag tag value; do
      [ -n "$what" ] || continue
      i=$((i + 1))
      say ""
      say "### class $i: $what"
      add "$(jq -cn --arg n "c$i.$L" --argjson f "$flag" --arg t "$tag" --arg v "$value" '{type:"CAA",name:$n,flag:$f,tag:$t,value:$v,ttl:300}')"
      say "   -> class $i ($what): $status $(jq -c '{code,message}' <<<"$body" 2>/dev/null | cut -c1-200)"
    done <<'CLASSES'
plain, the shape accepted on 2026-12-06|0|issue|letsencrypt.org
the tag issuewild|0|issuewild|ca.example.net
the tag iodef|0|iodef|mailto:security@example.net
an unknown tag|0|tbs|zwprobe
the tag in upper case|0|ISSUE|ca.example.net
the flag 1|1|issue|ca.example.net
the flag 128|128|issue|ca.example.net
`;` alone|0|issue|;
`=` alone|0|issue|ca.example.net=zwprobe
`;` and `=`, no space|0|issue|ca.example.net;account=zwprobe
`;`, a space and `=`|0|issue|ca.example.net; account=zwprobe
a space, no `;`|0|issue|ca.example.net zwprobe
the value between double quotes, as the pages describe it|0|issue|"ca.example.net"
the value refused on 2026-12-06|128|issuewild|ca.example.net; account=zw-live
CLASSES
    say ""
    say "# 2. an edit of a CAA record (the edit page documents no CAA fields; none was sent so far)"
    add "$(jq -cn --arg n "edit.$L" '{type:"CAA",name:$n,flag:0,tag:"issue",value:"letsencrypt.org",ttl:300}')"
    if [ -n "$last" ]; then
      edit="$last"
      say "   the TTL alone, with the CAA fields restated:"
      req POST "$dns/$edit" "$(jq -cn --arg n "edit.$L" '{type:"CAA",name:$n,flag:0,tag:"issue",value:"letsencrypt.org",ttl:600}')"
      say "   the TTL alone, without the CAA fields:"
      req POST "$dns/$edit" "$(jq -cn --arg n "edit.$L" '{type:"CAA",name:$n,ttl:900}')"
      say "   another value:"
      req POST "$dns/$edit" "$(jq -cn --arg n "edit.$L" '{type:"CAA",name:$n,flag:0,tag:"issue",value:"pki.example.net",ttl:900}')"
    fi
    say ""
    say "# 3. everything the probe wrote, as the listing states it"
    listed
    say ""
    say "# 4. what the name servers serve, about 7 minutes after the last write"
    sleep 420
    for n in $(seq 1 "$i"); do ask_dns "c$n.$L.$zone" CAA; done
    ask_dns "edit.$L.$zone" CAA
    ;;

  ttl)
    trap cleanup EXIT
    say ""
    say "# 1. TTLs the API is not known to take"
    k=0
    for t in 2147483648 4294967295 -1 '"300"' 1.5; do
      k=$((k + 1))
      add "$(jq -cn --arg n "bad-ttl-$k.$L" --argjson t "$t" '{type:"A",name:$n,address:"192.0.2.70",ttl:$t}')"
      say "   -> ttl $t: $status $(jq -c '{code,message}' <<<"$body" 2>/dev/null | cut -c1-200)"
    done
    say ""
    say "# 2. TTLs the API takes, for the name servers (P3 saw the served TTL of TXT records only)"
    for t in 0 1 59 60 300 2147483647; do
      add "$(jq -cn --arg n "ttl-$t.$L" --argjson t "$t" '{type:"A",name:$n,address:"192.0.2.71",ttl:$t}')"
    done
    add "$(jq -cn --arg n "txt-ttl-60.$L" '{type:"TXT",name:$n,text:"zwprobe",ttl:60}')"
    listed
    say ""
    say "# 3. the TTL each name server serves, about 6 minutes after the last write"
    sleep 360
    for k in 1 2 3 4 5; do ask_dns "bad-ttl-$k.$L.$zone" A; done
    for t in 0 1 59 60 300 2147483647; do ask_dns "ttl-$t.$L.$zone" A; done
    ask_dns "txt-ttl-60.$L.$zone" TXT
    ;;

  forms)
    trap cleanup EXIT
    host="host.$L.$zone"
    say ""
    say "# 1. the address the targets inside the zone point at; values in the order .3, .1, .2"
    for a in 192.0.2.3 192.0.2.1 192.0.2.2; do
      add "$(jq -cn --arg n "host.$L" --arg a "$a" '{type:"A",name:$n,address:$a,ttl:300}')"
    done
    say ""
    say "# 2. targets inside the zone, the zone itself, and @"
    add "$(jq -cn --arg n "c-in.$L" --arg t "$host." '{type:"CNAME",name:$n,target:$t,ttl:300}')"
    add "$(jq -cn --arg n "c-apex.$L" --arg t "$zone." '{type:"CNAME",name:$n,target:$t,ttl:300}')"
    add "$(jq -cn --arg n "c-at.$L" '{type:"CNAME",name:$n,target:"@",ttl:300}')"
    add "$(jq -cn --arg n "c-case.$L" '{type:"CNAME",name:$n,target:"Target.Example.NET.",ttl:300}')"
    add "$(jq -cn --arg n "m-in.$L" --arg t "$host." '{type:"MX",name:$n,exchange:$t,preference:10,ttl:300}')"
    add "$(jq -cn --arg n "m-apex.$L" --arg t "$zone." '{type:"MX",name:$n,exchange:$t,preference:10,ttl:300}')"
    add "$(jq -cn --arg n "m-at.$L" '{type:"MX",name:$n,exchange:"@",preference:10,ttl:300}')"
    add "$(jq -cn --arg n "ns-in.$L" --arg t "$host." '{type:"NS",name:$n,target:$t,ttl:300}')"
    add "$(jq -cn --arg n "ns-apex.$L" --arg t "$zone." '{type:"NS",name:$n,target:$t,ttl:300}')"
    add "$(jq -cn --arg n "_in._tcp.$L" --arg t "$host." '{type:"SRV",name:$n,target:$t,port:5060,priority:10,weight:20,ttl:300}')"
    add "$(jq -cn --arg n "_apex._tcp.$L" --arg t "$zone." '{type:"SRV",name:$n,target:$t,port:5060,priority:10,weight:20,ttl:300}')"
    say ""
    say "# 3. owner names: a wildcard, \`_svc._tcp\`, upper case, a deeper name"
    add "$(jq -cn --arg n "*.w.$L" '{type:"TXT",name:$n,text:"zwprobe-wildcard",ttl:300}')"
    add "$(jq -cn --arg n "_svc._tcp.$L" '{type:"SRV",name:$n,target:"sip.example.net.",port:5061,priority:20,weight:0,ttl:300}')"
    add "$(jq -cn --arg n "Upper.Case.$L" '{type:"AAAA",name:$n,address:"2001:DB8::A",ttl:300}')"
    add "$(jq -cn --arg n "a.b.c.$L" '{type:"A",name:$n,address:"192.0.2.9",ttl:300}')"
    say ""
    say "# 4. everything the probe wrote, as the listing states it (order, case, names, targets)"
    listed
    say ""
    say "# 5. what the name servers serve, about 7 minutes after the last write"
    sleep 420
    ask_dns "$host" A
    for n in c-in c-apex c-at c-case; do ask_dns "$n.$L.$zone" CNAME; done
    for n in m-in m-apex m-at; do ask_dns "$n.$L.$zone" MX; done
    for n in ns-in ns-apex; do ask_dns "$n.$L.$zone" NS; done
    for n in _in._tcp _apex._tcp _svc._tcp; do ask_dns "$n.$L.$zone" SRV; done
    ask_dns "x.w.$L.$zone" TXT
    ask_dns "*.w.$L.$zone" TXT
    ask_dns "upper.case.$L.$zone" AAAA
    ask_dns "a.b.c.$L.$zone" A
    ;;

  zone)
    # Reads only.
    req GET "/directory/v1/org/$org/domains/$zone./dns?page=1&perPage=1"
    say "   -> the domain with a trailing dot: $status"
    req GET "/directory/v1/org/$org/domains/${zone^^}/dns?page=1&perPage=1"
    say "   -> the domain in upper case: $status"
    req GET "/directory/v1/org/$org/domains/$L.$zone/dns?page=1&perPage=1"
    say "   -> a name below the domain, as if it were a domain: $status"
    req GET "/directory/v1/org/$org/domains/$L.invalid/dns?page=1&perPage=1"
    say "   -> a domain the organization lacks: $status"
    req GET "/directory/v1/org/$org/domains/$zone"
    say "   -> the domain itself: $status"
    page=1
    pages=1
    while [ "$page" -le "$pages" ] && [ "$page" -le 20 ]; do
      req GET "/directory/v1/org/$org/domains?page=$page&perPage=10"
      say "   -> domains page $page: $status, the zone: $(jq -c --arg z "$zone" '.domains[]? | select(.name == $z)' <<<"$body" 2>/dev/null | hide | cut -c1-400)"
      pages="$(jq -r '.pages // 1' <<<"$body" 2>/dev/null)"
      page=$((page + 1))
    done
    say "   (a domain created for the probe and deleted again is not tried: it would change the organization)"
    ;;

  tails-txt)
    # TAILS_A X11, X12, X13, X20.
    trap cleanup EXIT
    delegation
    t() { try "$1" "$(jq -cn --arg n "$2.$L" --arg v "$3" '{type:"TXT",name:$n,text:$v,ttl:300}')"; }
    t "empty" e ""
    t "only spaces" s "   "
    t "a tab inside" tab-in "$(printf 'zw\tprobe')"
    t "a tab at the start" tab-start "$(printf '\tzwprobe')"
    t "a tab at the end" tab-end "$(printf 'zwprobe\t')"
    t "a newline inside" nl "$(printf 'zw\nprobe')"
    t "U+0001 inside" ctl "$(printf 'zw\001probe')"
    for k in 256 257 270 299; do t "$k ASCII octets" "len$k" "$(head -c "$k" /dev/zero | tr '\0' 'a')"; done
    t "128 two-octet characters (256 octets)" two256 "$(for _ in $(seq 128); do printf 'é'; done)"
    t "127 two-octet characters and one ASCII (255 octets)" two255 "$(for _ in $(seq 127); do printf 'é'; done)a"
    t "two quotes at the end" qq 'zwprobe""'
    t "a backslash at the end" bs 'zwprobe\'
    t "a semicolon at the end" semi 'zwprobe;'
    t "a quote at the start only" qstart '"zwprobe'
    t "wrapped in quotes" wrapped '"zwprobe"'
    listed
    say ""
    say "# the name servers, asked until each serves each taken record or 25 minutes have passed"
    poll_dns TXT "${taken[@]}"
    say "summary: tails-txt: $accepted taken, $refused refused; listed and served forms above"
    ;;

  tails-values)
    # TAILS_A X1, X9, X10, X14, X15.
    trap cleanup EXIT
    delegation
    for f in 2 64 127 129 255 256; do
      try "CAA flag $f" "$(jq -cn --arg n "caa-f$f.$L" --argjson f "$f" '{type:"CAA",name:$n,flag:$f,tag:"issue",value:"ca.example.net",ttl:300}')"
    done
    try "CAA value with a backslash" "$(jq -cn --arg n "caa-bs.$L" '{type:"CAA",name:$n,flag:0,tag:"issue",value:"ca\\zwprobe",ttl:300}')"
    try "CAA value with a quote inside" "$(jq -cn --arg n "caa-q.$L" '{type:"CAA",name:$n,flag:0,tag:"issue",value:"ca\"zwprobe",ttl:300}')"
    try "CAA value outside ASCII" "$(jq -cn --arg n "caa-u.$L" '{type:"CAA",name:$n,flag:0,tag:"issue",value:"cé.example.net",ttl:300}')"
    caas=("${taken[@]}")
    taken=()
    try "MX exchange ." "$(jq -cn --arg n "mx-root.$L" '{type:"MX",name:$n,exchange:".",preference:0,ttl:300}')"
    mxs=("${taken[@]}")
    taken=()
    try "SRV target ." "$(jq -cn --arg n "_root._tcp.$L" '{type:"SRV",name:$n,target:".",port:0,priority:0,weight:0,ttl:300}')"
    try "SRV target without its dot" "$(jq -cn --arg n "_nodot._tcp.$L" '{type:"SRV",name:$n,target:"sip.example.net",port:5060,priority:10,weight:20,ttl:300}')"
    srvs=("${taken[@]}")
    taken=()
    try "CNAME target ." "$(jq -cn --arg n "c-root.$L" '{type:"CNAME",name:$n,target:".",ttl:300}')"
    cnames=("${taken[@]}")
    taken=()
    try "NS target without its dot" "$(jq -cn --arg n "ns-nodot.$L" '{type:"NS",name:$n,target:"ns.example.net",ttl:300}')"
    try "NS target with its dot (a delegation)" "$(jq -cn --arg n "ns-deleg.$L" '{type:"NS",name:$n,target:"ns.zw-live.example.net.",ttl:300}')"
    listed
    say ""
    say "# the name servers, asked until each serves each taken record or 25 minutes have passed"
    poll_dns CAA "${caas[@]}"
    poll_dns MX "${mxs[@]}"
    poll_dns SRV "${srvs[@]}"
    poll_dns CNAME "${cnames[@]}"
    say ""
    say "# the referral for the delegated names (authority section), at each server"
    for n in "ns-nodot.$L.$zone" "ns-deleg.$L.$zone" "x.ns-deleg.$L.$zone"; do
      for ns in $(servers); do
        say "   $ns NS $n: $(dig +norecurse +noall +comments +answer +authority NS "$n." "@$ns" | grep -E 'status:|flags:|IN' | tr '\n' ' ' | cut -c1-900)"
      done
    done
    say "summary: tails-values: $accepted taken, $refused refused; served forms and the referral above"
    ;;

  tails-api)
    # TAILS_A X4, X8, X16, X17.
    trap cleanup EXIT
    delegation
    AUTH_AS=invalid req GET "/directory/v1/org/$org/domains?page=1&perPage=1"
    say "   -> an invalid token: $status $(jq -c '{code,message}' <<<"$body" 2>/dev/null)"
    AUTH_AS=bearer req GET "/directory/v1/org/$org/domains?page=1&perPage=1"
    say "   -> the token with Bearer: $status $(jq -c '{code,message}' <<<"$body" 2>/dev/null)"
    a='{"type":"A","name":"edit.'"$L"'","address":"192.0.2.80","ttl":300}'
    req POST "$dns/1" "$a"
    say "   -> an edit of the unknown record id 1: $status $(jq -c '{code,message}' <<<"$body" 2>/dev/null)"
    add "$a"
    if [ -n "$last" ]; then
      gone="$last"
      req DELETE "$dns/$gone"
      req POST "$dns/$gone" "$a"
      say "   -> an edit of a deleted record: $status $(jq -c '{code,message}' <<<"$body" 2>/dev/null)"
      [ "$status" = 200 ] && ids+=("$gone")
    fi
    try "an A record" "$(jq -cn --arg n "dup.$L" '{type:"A",name:$n,address:"192.0.2.81",ttl:300}')"
    try "the same A record with another TTL" "$(jq -cn --arg n "dup.$L" '{type:"A",name:$n,address:"192.0.2.81",ttl:600}')"
    try "an MX preference of 65536" "$(jq -cn --arg n "mx-big.$L" '{type:"MX",name:$n,exchange:"mx.example.net.",preference:65536,ttl:300}')"
    try "an SRV port of 65536" "$(jq -cn --arg n "_big._tcp.$L" '{type:"SRV",name:$n,target:"sip.example.net.",port:65536,priority:0,weight:0,ttl:300}')"
    try "a ttl of \"abc\"" "$(jq -cn --arg n "ttl-abc.$L" '{type:"A",name:$n,address:"192.0.2.82",ttl:"abc"}')"
    try "an A address ::1" "$(jq -cn --arg n "a6.$L" '{type:"A",name:$n,address:"::1",ttl:300}')"
    try "an AAAA address 192.0.2.1" "$(jq -cn --arg n "aaaa4.$L" '{type:"AAAA",name:$n,address:"192.0.2.1",ttl:300}')"
    req GET "$dns?page=1&perPage=1"
    total="$(jq -r '.total // "-"' <<<"$body" 2>/dev/null)"
    req GET "$dns?page=1&perPage=1&name=dup.$L&type=A"
    say "   -> the listing with name= and type=: total $(jq -r '.total // "-"' <<<"$body" 2>/dev/null) (without them: $total)"
    req GET "/directory/v1/org/$org/domains"
    say "   -> the domain listing without perPage: perPage $(jq -r '.perPage // "-"' <<<"$body" 2>/dev/null), pages $(jq -r '.pages // "-"' <<<"$body" 2>/dev/null)"
    other="$(jq -r '[.domains[]? | select(.delegated == false) | .name][0] // empty' <<<"$body" 2>/dev/null)"
    req DELETE "$dns/abc"
    say "   -> DELETE of the id abc: $status $(jq -c '{code,message}' <<<"$body" 2>/dev/null)"
    if [ -n "$other" ]; then
      req GET "/directory/v1/org/$org/domains/$other/dns?page=1&perPage=1"
      say "   -> the DNS listing of an undelegated domain of the organization: $status $(jq -c '{code,message,total}' <<<"$body" 2>/dev/null)"
    else
      say "   -> the organization holds no undelegated domain (the first page of the domain listing)"
    fi
    say "summary: tails-api: $accepted taken, $refused refused; the statuses above"
    ;;

  tails-page)
    # TAILS_A X6. Creates are paced at 5 a second at most and stop at the first refusal.
    sub="${2:-}"
    case "$sub" in
      make)
        delegation
        made=0
        stop=""
        for i in $(seq 1 1001); do
          req POST "$dns" "$(jq -cn --arg n "p$i.$L" --arg a "192.0.2.$((i % 250 + 1))" '{type:"A",name:$n,address:$a,ttl:300}')" >/dev/null
          if [ "$status" != 200 ]; then stop="$status"; break; fi
          made=$((made + 1))
          sleep 0.2
        done
        req GET "$dns?page=1&perPage=1000"
        say "   -> page 1 of 1000: $status items $(jq -r '.records | length' <<<"$body" 2>/dev/null) pages $(jq -r '.pages' <<<"$body" 2>/dev/null) total $(jq -r '.total' <<<"$body" 2>/dev/null)"
        req GET "$dns?page=2&perPage=1000"
        say "   -> page 2 of 1000: $status items $(jq -r '.records | length' <<<"$body" 2>/dev/null)"
        say "summary: tails-page make: $made created${stop:+, stopped at status $stop}; label KEPT: $L (run live_yandex_360_read_only, then: $0 tails-page drop $L)"
        ;;
      drop)
        [ -n "${3:-}" ] || die "tails-page drop <label>"
        L="$3"
        all
        gone=0
        stop=""
        for id in $(jq -r --arg l ".$L" '.[] | select((.name // "") | endswith($l)) | select(.name | startswith("p")) | .recordId' <<<"$records" 2>/dev/null); do
          req DELETE "$dns/$id" >/dev/null
          if [ "$status" != 200 ]; then stop="$status"; break; fi
          gone=$((gone + 1))
          sleep 0.2
        done
        all
        say "summary: tails-page drop: $gone deleted${stop:+, stopped at status $stop}; left under $L: $(jq -r --arg l ".$L" '[.[] | select((.name // "") | endswith($l))] | length' <<<"$records" 2>/dev/null)"
        ;;
      *) die "tails-page make | tails-page drop <label>" ;;
    esac
    ;;

  apex)
    # TAILS_A X5. One record at the domain itself, made and removed by this mode only.
    trap cleanup EXIT
    delegation
    value="zwprobe-apex-${L#zwprobe-}"
    all
    say "   apex records before: $(jq -c '[.[] | select(.name == "@") | {type, ttl}]' <<<"$records" 2>/dev/null)"
    try "NS target ." "$(jq -cn --arg n "ns-root.$L" '{type:"NS",name:$n,target:".",ttl:300}')"
    try "TXT at @" "$(jq -cn --arg v "$value" '{type:"TXT",name:"@",text:$v,ttl:300}')"
    apex_id="$last"
    all
    say "   listed: $(jq -c --arg v "$value" '[.[] | select(.text == $v)]' <<<"$records" 2>/dev/null)"
    if [ -n "$apex_id" ]; then
      start=$(date +%s)
      declare -A apex_seen=()
      while :; do
        left=0
        for ns in $(servers); do
          [ -n "${apex_seen[$ns]:-}" ] && continue
          if dig +norecurse +short TXT "$zone." "@$ns" | grep -qF "\"$value\""; then
            apex_seen[$ns]=$(($(date +%s) - start))
          else
            left=$((left + 1))
          fi
        done
        [ "$left" -eq 0 ] || [ $(($(date +%s) - start)) -ge 1500 ] && break
        sleep 30
      done
      for ns in $(servers); do say "   $ns TXT @: the value served after ${apex_seen[$ns]:-never} s"; done
      req DELETE "$dns/$apex_id"
      say "   -> delete of the apex record: $status"
      if [ "$status" = 200 ]; then
        kept=()
        for id in "${ids[@]}"; do [ "$id" = "$apex_id" ] || kept+=("$id"); done
        ids=("${kept[@]}")
      fi
      start=$(date +%s)
      declare -A apex_gone=()
      while :; do
        left=0
        for ns in $(servers); do
          [ -n "${apex_gone[$ns]:-}" ] && continue
          if dig +norecurse +short TXT "$zone." "@$ns" | grep -qF "\"$value\""; then
            left=$((left + 1))
          elif dig +norecurse "$zone." TXT "@$ns" | grep -q "status: NOERROR"; then
            apex_gone[$ns]=$(($(date +%s) - start))
          else
            left=$((left + 1))
          fi
        done
        [ "$left" -eq 0 ] || [ $(($(date +%s) - start)) -ge 1500 ] && break
        sleep 30
      done
      for ns in $(servers); do say "   $ns TXT @: the value gone after ${apex_gone[$ns]:-never} s; the apex TXT now: $(dig +norecurse +short TXT "$zone." "@$ns" | tr '\n' ' ' | cut -c1-300)"; done
    fi
    all
    say "   apex records after: $(jq -c '[.[] | select(.name == "@") | {type, ttl}]' <<<"$records" 2>/dev/null)"
    for ns in $(servers); do say "   $ns NS ns-root.$L: $(dig +norecurse +noall +comments +answer +authority NS "ns-root.$L.$zone." "@$ns" | grep -E 'status:|flags:|IN' | tr '\n' ' ' | cut -c1-400)"; done
    say "summary: apex: TXT at @ $( [ -n "$apex_id" ] && echo "taken, served and deleted (times above)" || echo "refused: $status" )"
    ;;

  rate-write)
    # TAILS_A X3, writes. Creates 8 at a time and deletes each by id; stops at the first answer
    # that is not 200 and then sends nothing more.
    tmpd="$(mktemp -d /var/tmp/zwprobe-ratew.XXXXXX)"
    chmod 700 "$tmpd"
    authconf >"$tmpd/auth"
    chmod 600 "$tmpd/auth"
    cap="${2:-2000}"
    start=$(date +%s)
    n=0
    while [ "$n" -lt "$cap" ] && [ ! -f "$tmpd/hit.h" ]; do
      for k in 1 2 3 4 5 6 7 8; do
        (
          i=$((n + k))
          body="$(jq -cn --arg n "p$i.$L" '{type:"A",name:$n,address:"192.0.2.90",ttl:300}')"
          rm -f "$tmpd/h.$k" "$tmpd/b.$k"
          code="$(curl -sS --max-time 30 -K "$tmpd/auth" -H 'Content-Type: application/json' -X POST --data-binary "$body" -D "$tmpd/h.$k" -o "$tmpd/b.$k" -w '%{http_code}' "$base$dns" 2>/dev/null)"
          echo "POST $code" >>"$tmpd/codes"
          if [ "$code" = 000 ]; then
            # No answer: a transport failure, not the API's; the record may exist.
            echo "p$i" >>"$tmpd/unknown"
            exit 0
          fi
          if [ "$code" != 200 ]; then
            [ -f "$tmpd/hit.h" ] || { cp "$tmpd/h.$k" "$tmpd/hit.h"; cp "$tmpd/b.$k" "$tmpd/hit.b"; echo "POST $code" >"$tmpd/hit.code"; }
            echo "p$i" >>"$tmpd/unknown"
            exit 0
          fi
          id="$(jq -r '.recordId // empty' "$tmpd/b.$k")"
          # What this round created is deleted even after another request's refusal.
          rm -f "$tmpd/h.$k" "$tmpd/b.$k"
          code="$(curl -sS --max-time 30 -K "$tmpd/auth" -X DELETE -D "$tmpd/h.$k" -o "$tmpd/b.$k" -w '%{http_code}' "$base$dns/$id" 2>/dev/null)"
          echo "DELETE $code" >>"$tmpd/codes"
          if [ "$code" != 200 ]; then
            echo "p$i" >>"$tmpd/unknown"
            if [ "$code" != 000 ] && [ ! -f "$tmpd/hit.h" ]; then
              cp "$tmpd/h.$k" "$tmpd/hit.h"; cp "$tmpd/b.$k" "$tmpd/hit.b"; echo "DELETE $code" >"$tmpd/hit.code"
            fi
          fi
        ) &
      done
      wait
      n=$((n + 8))
    done
    elapsed=$(($(date +%s) - start))
    rm -f "$tmpd/auth"
    say "writes sent: $(wc -l <"$tmpd/codes") in $elapsed s; statuses: $(sort "$tmpd/codes" | uniq -c | tr '\n' ' ')"
    say "transport failures (no HTTP answer, status 000): $(grep -c ' 000$' "$tmpd/codes")"
    [ -f "$tmpd/unknown" ] && say "records that may be left (a create or delete without a 200): $(sort -u "$tmpd/unknown" | tr '\n' ' '); remove with: $0 tails-page drop $L"
    if [ -f "$tmpd/hit.h" ]; then
      case "$(cut -d' ' -f2 <"$tmpd/hit.code")" in
        429) kind="a rate refusal" ;;
        5*) kind="a server error (not a rate refusal: no 429)" ;;
        *) kind="a refusal" ;;
      esac
      say "first HTTP answer that is not 200: $(cat "$tmpd/hit.code"), $kind"
      say "refusal headers: $(tr -d '\r' <"$tmpd/hit.h" | grep -v '^$' | hide | tr '\n' '|')"
      say "refusal body: $(hide <"$tmpd/hit.b" | cut -c1-600)"
      say "no further call is made; once the refusal has ended: $0 tails-page drop $L"
    else
      say "no refusal within $n creates and their deletes"
    fi
    rm -rf "$tmpd"
    say "summary: rate-write: $n creates attempted in $elapsed s under $L"
    ;;

  rate)
    # Reads only, 8 at a time, stopped at the first answer that is not 200. No cleanup: nothing is
    # written, and no call follows a refusal.
    tmpd="$(mktemp -d /var/tmp/zwprobe-rate.XXXXXX)"
    chmod 700 "$tmpd"
    authconf >"$tmpd/auth"
    chmod 600 "$tmpd/auth"
    url="$base$dns?page=1&perPage=1"
    start=$(date +%s)
    n=0
    cap="${2:-1600}"
    while [ "$n" -lt "$cap" ] && [ ! -f "$tmpd/hit.h" ]; do
      for k in 1 2 3 4 5 6 7 8; do
        (
          rm -f "$tmpd/h.$k" "$tmpd/b.$k"
          code="$(curl -sS --max-time 30 -K "$tmpd/auth" -D "$tmpd/h.$k" -o "$tmpd/b.$k" -w '%{http_code}' "$url" 2>/dev/null)"
          echo "$code" >>"$tmpd/codes"
          # 000: curl got no HTTP answer (a transport failure), not a refusal by the API.
          if [ "$code" != 200 ] && [ "$code" != 000 ] && [ ! -f "$tmpd/hit.h" ]; then
            cp "$tmpd/h.$k" "$tmpd/hit.h"
            cp "$tmpd/b.$k" "$tmpd/hit.b"
            echo "$code" >"$tmpd/hit.code"
          fi
        ) &
      done
      wait
      n=$((n + 8))
    done
    elapsed=$(($(date +%s) - start))
    rm -f "$tmpd/auth"
    accepted="$(grep -c '^200$' "$tmpd/codes")"
    say "reads sent: $n in $elapsed s; accepted (200): $accepted; statuses: $(sort "$tmpd/codes" | uniq -c | tr '\n' ' ')"
    say "transport failures (no HTTP answer, status 000; not refusals, the run went on): $(grep -c '^000$' "$tmpd/codes")"
    if [ -f "$tmpd/hit.h" ]; then
      say "first refusal (an HTTP answer that is not 200): status $(cat "$tmpd/hit.code")"
      say "refusal headers: $(tr -d '\r' <"$tmpd/hit.h" | grep -v '^$' | hide | tr '\n' '|')"
      say "refusal body: $(hide <"$tmpd/hit.b" | cut -c1-600)"
      say "no further call is made; wait for the time the headers or the body state before any other run"
    else
      say "no refusal within $n reads"
    fi
    rm -rf "$tmpd"
    say "summary: rate: $n reads in $elapsed s, $accepted accepted${cap:+ (cap $cap)}"
    ;;

  *) die "unknown mode $mode (caa | ttl | forms | zone | tails-txt | tails-values | tails-api | tails-page | apex | rate-write | rate)" ;;
esac
