#!/usr/bin/env bash
# The standard probes of TESTING_PROVIDERS.md (section 6) for Gcore that plain
# requests can show. Never add `set -x`.
#
# Usage: live-probe-std-gcore.sh MODE
# Modes (each writes only under its own random `zwprobe-<hex>` label, never at the apex, and
# deletes what it created by name and type):
#   forms  P2: one rrset per record type the client writes (A, AAAA, CAA, CNAME, MX, NS, SRV,
#          TXT), a wildcard and a set written without a TTL, under a random `zwprobe-<hex>` label
#          with TTL 120; prints the raw GET answer of each and the listing entries under the
#          label, then deletes them.
#   ttl    P3: an A rrset each with no TTL, 0, 1, 119, 120, 121, 2147483647, 2147483648 and
#          4294967296; prints what was refused (status, text), what a GET states and what the
#          zone's name server serves, then deletes.
#   zone   P4: reads of a zone the account does not hold (`zwprobe-<hex>.invalid`): the zone, an
#          rrset in it, its listing; statuses and bodies.
#   all    the three, in this order.
#   foreign  rrsets the client does not write: pickers with record `meta`, rrset `meta`, a
#          `filter_set_id`, a disabled record next to an enabled one, record `meta` without
#          pickers. Prints each raw, runs the ignored client test `live_gcore_foreign_sets` on
#          them (cargo, from dev/), prints each raw again with whether what the client does not
#          model is unchanged, and asks the name servers. Rows G1, G2, G16.
#   txt2   TXT strings not yet probed: empty, `\000`, `\001`, `\031`, `\127`, a raw tab, a quote
#          at one end only, a `\` at the end, `\` before `é`, `\12`, `\1234`, 1000 and 4096
#          octets: listed and served. Rows G8 to G11.
#   types  PTR, HTTPS, SVCB and DS in plausible content forms: accepted or refused, listed,
#          served. Row G6.
#   caa    CAA values with `"`, `\` and `é`, CNAME targets with an escaped octet. Row G7.
#   auth   reads with a key that is no key. Row G13.
#   invented  the answers the mock invents: a PUT of a missing rrset, names in the path with a
#          trailing dot, in upper case, outside the zone, a body with an `id`, an empty
#          `resource_records`, `MX [10]`, a listing `limit` of 1000 and an `offset` past the end.
#          Row G14.
#   referral  an NS rrset below the zone asked at every name server without recursion: answer
#          and authority sections. Row G18.
#   zones  a throwaway zone (`zwprobe-<hex>.example`, a reserved name; if the API refuses it,
#          `zwprobe-<hex>.<zone>`, a child of the test zone): created, an A rrset written, asked
#          at the provider's name servers; disabled (never the test zone), read, asked, the
#          client test `live_gcore_zone_states` run in the state `disabled`; enabled, deleted,
#          read, the client test in the state `deleted`; then a secondary zone created by
#          `POST /v2/secondary-zones`, read, the client test in the state `secondary`, deleted.
#          Every zone it created is deleted also on failure. Row G3.
#   wrate  LAST but one: writes at one name under the label, a create and a delete of one A rrset
#          in turn without a pause, up to 300 requests, stopped at the first answer other than
#          `200` (status, headers, body); the rrset is deleted at the end. Row G5 (writes).
#   remove NAME TYPE [NAME TYPE ...]  deletes the named rrsets of the test zone (a NAME without the
#          zone gets it appended), each a name with a
#          label that begins with `zwprobe-` or `zwlive-` (a leftover of a run), and prints what
#          the listing holds under those labels and in all afterwards.
#   rate   LAST, reads only: up to 300 reads of an absent name without a pause, stopped at the
#          first refusal (status, headers, body), then 100 reads at one a second. Row G5.
# Writes only below the random label (never at the apex), deletes what it created and prints
# what is left under the label at the end. Credentials are read from ~/.env (mode 600) by `eval`
# of the ZONEWRIGHT_LIVE_GCORE_* lines and never printed; the token goes to curl on stdin.
set -uo pipefail
# Names hold `*`: no globbing anywhere.
set -f
mode="${1:?forms|ttl|zone|all|foreign|txt2|types|caa|auth|invented|referral|zones|wrate|remove|rate}"
case "$mode" in forms | ttl | zone | all | foreign | txt2 | types | caa | auth | invented | referral | zones | wrate | remove | rate) ;; *) echo "unknown mode $mode" >&2; exit 2 ;; esac
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
[ "$(stat -c %a "$envfile")" = 600 ] || exit 2
eval "$(grep -E "^ZONEWRIGHT_LIVE_GCORE_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="${ZONEWRIGHT_LIVE_GCORE_ZONE%.}"
[ -n "$zone" ] || exit 2
api="https://api.gcore.com/dns/v2"
here="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$here/live-logs"
log="$here/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-gcore-std-$mode.log"
say() { echo "$*" | tee -a "$log"; }
label="zwprobe-$(openssl rand -hex 4)"
mapfile -t nss < <(dig +short NS "$zone." @1.1.1.1 | sed 's/\.$//' | sort)
ns="${nss[0]:-}"
[ -n "$ns" ] || { echo "no NS for $zone at 1.1.1.1" >&2; exit 2; }
summary="$mode: did not finish"
say "# gcore standard probes ($mode), zone $zone, label $label, name server $ns, $(date -u +%FT%TZ)"

# The authorization header, on standard output for `curl -H @-`.
h() { jq -rn '"Authorization: APIKey " + ($ENV.ZONEWRIGHT_LIVE_GCORE_CREDENTIALS|fromjson).api_token'; }
# Removes members that may identify the account from an answer.
scrub() { jq -c 'walk(if type == "object" then del(.client_id, .clientId, .account_id) else . end)' 2>/dev/null || cat; }
# call METHOD URL [BODY]: prints the body, then the status on a line of its own.
call() {
  local m="$1" u="$2" b="${3:-}"
  sleep 1
  if [ -n "$b" ]; then
    h | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X "$m" -d "$b" -w '\n%{http_code}' "$u"
  else
    h | curl -sS --max-time 40 -H @- -X "$m" -w '\n%{http_code}' "$u"
  fi
}
body() { sed '$d' <<<"$1"; }
status() { tail -n1 <<<"$1"; }
# The rrset URL of an owner name (fully qualified, without the dot) and a type; `*` as `%2A`.
url() { echo "$api/zones/$zone/${1//\*/%2A}/$2"; }
# The rrset URL in another zone ZONE NAME TYPE: the throwaway zones of the mode `zones`.
zurl() { echo "$api/zones/$1/${2//\*/%2A}/$3"; }
# What the zone's name server serves for a name and type, with the TTL.
served() { dig +norec +noall +answer +tries=2 "$2" "$1" "@$ns" | tr -s ' \t' ' ' | tr '\n' '|'; }
# What every name server serves for a name and type, after a patient first wait.
served_all() {
  local n
  for n in "${nss[@]}"; do say "   served at $n: $(dig +norec +noall +answer +tries=2 "$2" "$1" "@$n" | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-600)"; done
}
# The fields of a raw rrset that the client does not model, sorted, for a before/after comparison.
unmodeled() { jq -cS '{pickers, filters, filter_set_id, meta, records: [.resource_records[]? | {content, enabled, meta}]}' 2>/dev/null; }

created=()
create() { # NAME TYPE BODY
  local out st
  out="$(call POST "$(url "$1" "$2")" "$3")"; st="$(status "$out")"
  say "create  $1 $2 $3"
  say "   status $st $(body "$out" | scrub | cut -c1-300)"
  if [ "$st" = 200 ] || [ "$st" = 201 ]; then created+=("$1 $2"); fi
}
show() { # NAME TYPE
  local out
  out="$(call GET "$(url "$1" "$2")")"
  say "   GET    $(status "$out") $(body "$out" | scrub | cut -c1-900)"
}
remove_all() {
  local entry
  for entry in "${created[@]}"; do
    set -- $entry
    say "delete  $1 $2: $(status "$(call DELETE "$(url "$1" "$2")")")"
  done
  created=()
}
left() {
  local out
  out="$(call GET "$api/zones/$zone/rrsets?limit=1000")"
  say "left under $label: $(body "$out" | jq -c --arg l "$label" '[.rrsets[]? | select(.name | contains($l)) | .name + " " + .type]' 2>/dev/null)"
}

probe_forms() {
  local b="$label.$zone"
  say "## P2 forms"
  create "host.$b" A '{"ttl":120,"resource_records":[{"content":["192.0.2.1"]},{"content":["192.0.2.2"]}]}'
  create "*.$b" A '{"ttl":120,"resource_records":[{"content":["192.0.2.3"]}]}'
  create "nottl.$b" A '{"resource_records":[{"content":["192.0.2.4"]}]}'
  create "v6.$b" AAAA '{"ttl":120,"resource_records":[{"content":["2001:db8::1"]},{"content":["2001:DB8::2"]}]}'
  create "caa.$b" CAA '{"ttl":120,"resource_records":[{"content":[0,"issue","letsencrypt.org"]},{"content":[128,"iodef","mailto:security@example.net"]}]}'
  create "alias.$b" CNAME '{"ttl":120,"resource_records":[{"content":["target.example.net"]}]}'
  create "alias-in.$b" CNAME "{\"ttl\":120,\"resource_records\":[{\"content\":[\"Host.$b.\"]}]}"
  create "alias-apex.$b" CNAME "{\"ttl\":120,\"resource_records\":[{\"content\":[\"$zone\"]}]}"
  create "mx.$b" MX "{\"ttl\":120,\"resource_records\":[{\"content\":[20,\"mx.example.net\"]},{\"content\":[10,\"host.$b\"]},{\"content\":[30,\"$zone.\"]}]}"
  create "sub.$b" NS '{"ttl":120,"resource_records":[{"content":["ns.example.net"]},{"content":["ns2.example.net."]}]}'
  create "_sip._tcp.$b" SRV "{\"ttl\":120,\"resource_records\":[{\"content\":[10,20,5060,\"sip.example.net\"]},{\"content\":[20,0,5061,\"host.$b\"]}]}"
  create "txt.$b" TXT '{"ttl":120,"resource_records":[{"content":["zwprobe"]},{"content":["two words"]}]}'
  local entry
  for entry in "${created[@]}"; do
    set -- $entry
    say "read    $1 $2"
    show "$1" "$2"
  done
  local out
  out="$(call GET "$api/zones/$zone/rrsets?limit=1000")"
  say "listing $(status "$out"): $(body "$out" | jq -c --arg l "$label" '[.rrsets[]? | select(.name | contains($l))]' 2>/dev/null | scrub | cut -c1-4000)"
  sleep 5
  for entry in "${created[@]}"; do
    set -- $entry
    say "   served $1 $2: $(served "$1" "$2" | cut -c1-400)"
  done
  remove_all
}

probe_ttl() {
  local b="$label.$zone" t
  say "## P3 ttl"
  for t in none 0 1 119 120 121 2147483647 2147483648 4294967296; do
    local name="ttl-$t.$b" doc
    if [ "$t" = none ]; then
      doc='{"resource_records":[{"content":["192.0.2.30"]}]}'
    else
      doc="{\"ttl\":$t,\"resource_records\":[{\"content\":[\"192.0.2.30\"]}]}"
    fi
    create "$name" A "$doc"
  done
  local entry
  for entry in "${created[@]}"; do
    set -- $entry
    local out
    out="$(call GET "$(url "$1" "$2")")"
    say "stored  $1: $(status "$out") ttl $(body "$out" | jq -c '.ttl' 2>/dev/null)"
  done
  sleep 5
  for entry in "${created[@]}"; do
    set -- $entry
    say "   served $1: $(served "$1" "$2" | cut -c1-300)"
  done
  remove_all
}

probe_zone() {
  local missing="zwprobe-$(openssl rand -hex 4).invalid" out
  say "## P4 unknown zone $missing"
  out="$(call GET "$api/zones/$missing")"; say "zone    $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  out="$(call GET "$api/zones/$missing/$missing/A")"; say "rrset   $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  out="$(call GET "$api/zones/$missing/rrsets")"; say "listing $(status "$out") $(body "$out" | scrub | cut -c1-300)"
}

probe_foreign() {
  local b="$label.$zone" entry out after
  say "## foreign rrsets (G1, G2, G16)"
  create "picked.$b" TXT '{"ttl":120,"pickers":[{"type":"geodns","strict":false}],"resource_records":[{"content":["zwprobe-ru"],"meta":{"countries":["RU"]}},{"content":["zwprobe-default"],"meta":{"default":true}}]}'
  create "rrmeta.$b" TXT '{"ttl":120,"meta":{"notes":"zwprobe"},"resource_records":[{"content":["zwprobe-rrmeta"]}]}'
  create "fsid.$b" TXT '{"ttl":120,"filter_set_id":1,"resource_records":[{"content":["zwprobe-fsid"]}]}'
  create "disabled.$b" TXT '{"ttl":120,"resource_records":[{"content":["zwprobe-on"]},{"content":["zwprobe-off"],"enabled":false}]}'
  create "enable.$b" TXT '{"ttl":120,"resource_records":[{"content":["zwprobe-on"]},{"content":["zwprobe-off"],"enabled":false}]}'
  create "noted.$b" TXT '{"ttl":120,"resource_records":[{"content":["zwprobe-noted"],"meta":{"notes":"zwprobe"}}]}'
  declare -A before_of
  for entry in "${created[@]}"; do
    set -- $entry
    out="$(call GET "$(url "$1" "$2")")"
    say "before  $1 $2: $(status "$out") $(body "$out" | scrub | cut -c1-900)"
    before_of["$1"]="$(body "$out" | unmodeled)"
  done
  sleep 20
  for entry in "${created[@]}"; do set -- $entry; say "served before $1"; served_all "$1" "$2"; done
  say "client: running live_gcore_foreign_sets"
  ( cd "$here/dev" && ZONEWRIGHT_LIVE_GCORE_FOREIGN_LABEL="$b" cargo test -p zonewright --features gcore,inspector --test gcore -- --ignored --exact live_gcore_foreign_sets --nocapture --test-threads=1 ) 2>&1 | grep -E 'live:|test result|panicked|FAILED' | tee -a "$log"
  local client_status="${PIPESTATUS[0]}"
  local same=0 changed=0
  for entry in "${created[@]}"; do
    set -- $entry
    out="$(call GET "$(url "$1" "$2")")"
    say "after   $1 $2: $(status "$out") $(body "$out" | scrub | cut -c1-900)"
    after="$(body "$out" | unmodeled)"
    if [ "$after" = "${before_of[$1]}" ]; then same=$((same + 1)); say "   unmodeled fields unchanged: yes"; else changed=$((changed + 1)); say "   unmodeled fields unchanged: NO"; say "   before ${before_of[$1]}"; say "   after  $after"; fi
  done
  sleep 20
  for entry in "${created[@]}"; do set -- $entry; say "served after $1"; served_all "$1" "$2"; done
  summary="foreign: ${#created[@]} sets accepted; client test exit $client_status; unmodeled fields unchanged in $same, changed in $changed (the client test changes disabled.*, enable.* and noted.* on purpose: their after lines must still hold the disabled record and the note)"
  remove_all
}

probe_txt2() {
  local b="$label.$zone" i=0 accepted=0 refused=0 v out st
  say "## txt2 (G8 to G11)"
  while IFS= read -r v; do
    i=$((i + 1))
    out="$(call POST "$(url "t$i.$b" TXT)" "$(jq -cn --arg c "$v" '{ttl:120,resource_records:[{content:[$c]}]}')")"; st="$(status "$out")"
    say "sent    t$i $(jq -cn --arg c "$v" '$c' | cut -c1-120)"
    if [ "$st" != 200 ] && [ "$st" != 201 ]; then refused=$((refused + 1)); say "   refused $st $(body "$out" | scrub | cut -c1-300)"; continue; fi
    accepted=$((accepted + 1)); created+=("t$i.$b TXT")
    out="$(call GET "$(url "t$i.$b" TXT)")"; say "   listed  $(body "$out" | jq -c '[.resource_records[].content]' | cut -c1-400)"
  done <<VALUES

a\\000b
a\\001b
a\\031b
a\\127b
$(printf 'a\tb')
"abc
abc"
a\\
a\\é
a\\12
a\\1234
$(printf 'x%.0s' $(seq 1 1000))
$(printf 'y%.0s' $(seq 1 4096))
VALUES
  sleep 20
  local entry
  for entry in "${created[@]}"; do set -- $entry; say "served $1"; served_all "$1" "$2"; done
  summary="txt2: $accepted of $i strings accepted, $refused refused; listed and served above"
  remove_all
}

probe_types() {
  local b="$label.$zone" entry accepted
  say "## types (G6)"
  create "ptr.$b" PTR '{"ttl":120,"resource_records":[{"content":["host.example.org"]}]}'
  create "https1.$b" HTTPS '{"ttl":120,"resource_records":[{"content":[1,".",["alpn","h2"]]}]}'
  create "https2.$b" HTTPS '{"ttl":120,"resource_records":[{"content":["1 . alpn=h2"]}]}'
  create "https3.$b" HTTPS '{"ttl":120,"resource_records":[{"content":[1,".","alpn=h2"]}]}'
  create "https4.$b" HTTPS '{"ttl":120,"resource_records":[{"content":[1,"svc.example.net",["alpn","h2","h3"],["port","8443"]]}]}'
  create "svcb1.$b" SVCB '{"ttl":120,"resource_records":[{"content":[1,"svc.example.net",["alpn","h2"]]}]}'
  create "svcb2.$b" SVCB '{"ttl":120,"resource_records":[{"content":["1 svc.example.net alpn=h2"]}]}'
  create "svcb3.$b" SVCB '{"ttl":120,"resource_records":[{"content":[0,"svc.example.net"]}]}'
  create "ds1.$b" DS '{"ttl":120,"resource_records":[{"content":[12345,13,2,"2bb183af5f22588179a53b0a98631fad1a292118bd0b6e4c3e3ac58e0f2c42b0"]}]}'
  create "ds2.$b" DS '{"ttl":120,"resource_records":[{"content":["12345 13 2 2bb183af5f22588179a53b0a98631fad1a292118bd0b6e4c3e3ac58e0f2c42b0"]}]}'
  for entry in "${created[@]}"; do set -- $entry; say "read    $1 $2"; show "$1" "$2"; done
  sleep 20
  for entry in "${created[@]}"; do set -- $entry; say "served $1 $2"; served_all "$1" "$2"; done
  accepted="${#created[@]}"
  summary="types: $accepted of 10 forms accepted; per form above"
  remove_all
}

probe_caa() {
  local b="$label.$zone" entry
  say "## caa and escaped names (G7)"
  create "caa-quote.$b" CAA '{"ttl":120,"resource_records":[{"content":[0,"issue","ca.example.net; account=\"x\""]}]}'
  create "caa-backslash.$b" CAA '{"ttl":120,"resource_records":[{"content":[0,"issue","ca\\example.net"]}]}'
  create "caa-utf8.$b" CAA '{"ttl":120,"resource_records":[{"content":[0,"issue","café.example"]}]}'
  create "caa-space.$b" CAA '{"ttl":120,"resource_records":[{"content":[0,"issue","ca.example.net; account=a b"]}]}'
  create "cname-esc1.$b" CNAME '{"ttl":120,"resource_records":[{"content":["we\\.ird.example.net"]}]}'
  create "cname-esc2.$b" CNAME '{"ttl":120,"resource_records":[{"content":["we\\046ird.example.net"]}]}'
  for entry in "${created[@]}"; do set -- $entry; say "read    $1 $2"; show "$1" "$2"; done
  sleep 20
  for entry in "${created[@]}"; do set -- $entry; say "served $1 $2"; served_all "$1" "$2"; done
  summary="caa: ${#created[@]} of 6 forms accepted; listed and served above"
  remove_all
}

probe_auth() {
  local out
  say "## auth (G13)"
  out="$(echo 'Authorization: APIKey zwprobe-not-a-key' | curl -sS --max-time 40 -H @- -w '\n%{http_code}' "$api/zones?limit=1")"
  say "wrong key, zones   $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  sleep 1
  out="$(echo 'Authorization: APIKey zwprobe-not-a-key' | curl -sS --max-time 40 -H @- -w '\n%{http_code}' "$(url "x.$label.$zone" A)")"
  say "wrong key, rrset   $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  sleep 1
  out="$(curl -sS --max-time 40 -w '\n%{http_code}' "$api/zones?limit=1")"
  say "no header, zones   $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  summary="auth: statuses above (a revoked token needs one the maintainer revokes)"
}

probe_invented() {
  local b="$label.$zone" out
  say "## invented answers of the mock (G14)"
  out="$(call PUT "$(url "missing.$b" A)" '{"ttl":120,"resource_records":[{"content":["192.0.2.50"]}]}')"
  say "PUT of a missing rrset            $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  [ "$(status "$out")" = 200 ] && created+=("missing.$b A")
  out="$(call GET "$api/zones/$zone/x.$b./A")"; say "GET name with a trailing dot      $(status "$out") $(body "$out" | scrub | cut -c1-200)"
  out="$(call GET "$api/zones/$zone/X.${b^^}/A")"; say "GET name in upper case            $(status "$out") $(body "$out" | scrub | cut -c1-200)"
  out="$(call GET "$api/zones/$zone/x.example.net/A")"; say "GET name outside the zone         $(status "$out") $(body "$out" | scrub | cut -c1-200)"
  create "withid.$b" A '{"ttl":120,"id":1,"resource_records":[{"id":1,"content":["192.0.2.51"]}]}'
  create "empty.$b" A '{"ttl":120,"resource_records":[]}'
  create "mxshort.$b" MX '{"ttl":120,"resource_records":[{"content":[10]}]}'
  create "astring.$b" A '{"ttl":120,"resource_records":[{"content":["not-an-address"]}]}'
  out="$(call GET "$api/zones/$zone/rrsets?limit=1000")"; say "listing limit=1000                $(status "$out") rrsets $(body "$out" | jq '.rrsets | length' 2>/dev/null) total $(body "$out" | jq '.total_amount' 2>/dev/null)"
  out="$(call GET "$api/zones/$zone/rrsets?offset=100000")"; say "listing offset past the end       $(status "$out") rrsets $(body "$out" | jq '.rrsets | length' 2>/dev/null) total $(body "$out" | jq '.total_amount' 2>/dev/null)"
  summary="invented: answers above; ${#created[@]} writes were accepted and are deleted"
  remove_all
}

probe_referral() {
  local b="$label.$zone" n
  say "## referral (G18)"
  create "sub.$b" NS '{"ttl":120,"resource_records":[{"content":["ns1.example.net"]},{"content":["ns2.example.net"]}]}'
  sleep 20
  for n in "${nss[@]}"; do
    say "at $n:"
    dig +norec +noall +answer +authority +additional +tries=2 NS "sub.$b" "@$n" | tr -s ' \t' ' ' | sed 's/^/   /' | tee -a "$log"
    dig +norec +noall +comments +tries=2 A "host.sub.$b" "@$n" | grep -E 'status|flags' | sed 's/^/   /' | tee -a "$log"
  done
  summary="referral: answers and authority sections above"
  remove_all
}

probe_wrate() {
  local u i st start now code=""
  say "## write rate (G5)"
  u="$(url "w.$label.$zone" A)"
  created+=("w.$label.$zone A")
  start=$(date +%s)
  for i in $(seq 1 300); do
    if [ $((i % 2)) = 1 ]; then
      st="$(h | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X POST -d '{"ttl":120,"resource_records":[{"content":["192.0.2.70"]}]}' -D "$here/live-logs/.gcore-rate-headers" -o "$here/live-logs/.gcore-rate-body" -w '%{http_code}' "$u")"
    else
      st="$(h | curl -sS --max-time 40 -H @- -X DELETE -D "$here/live-logs/.gcore-rate-headers" -o "$here/live-logs/.gcore-rate-body" -w '%{http_code}' "$u")"
    fi
    if [ "$st" != 200 ]; then code="$st"; break; fi
  done
  now=$(date +%s)
  if [ -n "$code" ]; then
    say "refused with $code at write $i after $((now - start)) s"
    say "   headers: $(tr -d '\r' < "$here/live-logs/.gcore-rate-headers" | grep -iE 'retry|limit|^HTTP' | tr '\n' '|')"
    say "   body: $(scrub < "$here/live-logs/.gcore-rate-body" | cut -c1-300)"
    summary="wrate: refused with $code at write $i after $((now - start)) s"
  else
    say "300 writes in $((now - start)) s without a refusal"
    summary="wrate: 300 writes in $((now - start)) s, no refusal"
  fi
  rm -f "$here/live-logs/.gcore-rate-headers" "$here/live-logs/.gcore-rate-body"
}

probe_rate() {
  local i st start code="" now
  say "## rate (G5), reads only"
  start=$(date +%s)
  for i in $(seq 1 300); do
    st="$(h | curl -sS --max-time 40 -H @- -D "$here/live-logs/.gcore-rate-headers" -o "$here/live-logs/.gcore-rate-body" -w '%{http_code}' "$(url "absent.$label.$zone" A)")"
    if [ "$st" != 200 ] && [ "$st" != 404 ]; then code="$st"; break; fi
  done
  now=$(date +%s)
  if [ -n "$code" ]; then
    say "burst: refused with $code at read $i after $((now - start)) s"
    say "   headers: $(tr -d '\r' < "$here/live-logs/.gcore-rate-headers" | grep -iE 'retry|limit|^HTTP' | tr '\n' '|')"
    say "   body: $(scrub < "$here/live-logs/.gcore-rate-body" | cut -c1-300)"
    summary="rate: burst refused with $code at read $i after $((now - start)) s; nothing more sent"
  else
    say "burst: 300 reads in $((now - start)) s without a refusal"
    start=$(date +%s)
    for i in $(seq 1 100); do
      st="$(h | curl -sS --max-time 40 -H @- -D "$here/live-logs/.gcore-rate-headers" -o "$here/live-logs/.gcore-rate-body" -w '%{http_code}' "$(url "absent.$label.$zone" A)")"
      if [ "$st" != 200 ] && [ "$st" != 404 ]; then code="$st"; break; fi
      sleep 1
    done
    now=$(date +%s)
    if [ -n "$code" ]; then
      say "sustained: refused with $code at read $i; headers $(tr -d '\r' < "$here/live-logs/.gcore-rate-headers" | grep -iE 'retry|limit|^HTTP' | tr '\n' '|') body $(scrub < "$here/live-logs/.gcore-rate-body" | cut -c1-200)"
      summary="rate: 300 burst reads accepted; sustained refused with $code at read $i"
    else
      summary="rate: 300 burst reads and 100 at one a second, no refusal (times above)"
    fi
  fi
  rm -f "$here/live-logs/.gcore-rate-headers" "$here/live-logs/.gcore-rate-body"
}

zones_made=()
remove_zones() {
  local z st
  for z in "${zones_made[@]}"; do
    st="$(status "$(call DELETE "$api/zones/$z")")"
    [ "$st" = 200 ] || [ "$st" = 204 ] || st="$st, then $(status "$(call DELETE "$api/secondary-zones/$z")")"
    say "delete zone $z: $st"
  done
  zones_made=()
}
client_state() { # STATE ZONE
  say "client: live_gcore_zone_states in the state $1"
  ( cd "$here/dev" && ZONEWRIGHT_LIVE_GCORE_ZONE_STATE="$1" ZONEWRIGHT_LIVE_GCORE_THROWAWAY_ZONE="$2" cargo test -p zonewright --features gcore,inspector --test gcore -- --ignored --exact live_gcore_zone_states --nocapture --test-threads=1 ) 2>&1 | grep -E 'live:|test result|panicked' | tee -a "$log"
  return "${PIPESTATUS[0]}"
}
probe_zones() {
  local z="" candidate out st n results=""
  say "## zones (G3)"
  for candidate in "zwprobe-$(openssl rand -hex 4).example" "zwprobe-$(openssl rand -hex 4).$zone"; do
    [ "$candidate" != "$zone" ] || exit 2
    out="$(call POST "$api/zones" "{\"name\":\"$candidate\"}")"; st="$(status "$out")"
    say "create zone $candidate: $st $(body "$out" | scrub | cut -c1-300)"
    if [ "$st" = 200 ] || [ "$st" = 201 ]; then z="$candidate"; zones_made+=("$z"); break; fi
  done
  if [ -z "$z" ]; then summary="zones: the API refused both throwaway zone names; answers above"; return; fi
  out="$(call GET "$api/zones/$z")"; say "zone       $(status "$out") $(body "$out" | scrub | cut -c1-600)"
  out="$(call POST "$(zurl "$z" "zw.$z" A)" '{"ttl":120,"resource_records":[{"content":["192.0.2.60"]}]}')"
  say "rrset      $(status "$out") $(body "$out" | scrub | cut -c1-200)"
  sleep 20
  for n in "${nss[@]}"; do say "   enabled, at $n: $(dig +norec +noall +comments +answer +tries=2 A "zw.$z" "@$n" | grep -E 'status|IN' | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-300)"; done
  [ "$z" != "$zone" ] || exit 2
  out="$(call PATCH "$api/zones/$z/disable")"; say "disable    $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  out="$(call GET "$api/zones/$z")"; say "zone       $(status "$out") enabled=$(body "$out" | jq -c '.enabled' 2>/dev/null) status=$(body "$out" | jq -c '.status' 2>/dev/null)"
  out="$(call GET "$(zurl "$z" "zw.$z" A)")"; say "rrset      $(status "$out") $(body "$out" | scrub | cut -c1-200)"
  out="$(call POST "$(zurl "$z" "zw2.$z" A)" '{"ttl":120,"resource_records":[{"content":["192.0.2.61"]}]}')"
  say "write while disabled $(status "$out") $(body "$out" | scrub | cut -c1-200)"
  sleep 20
  for n in "${nss[@]}"; do say "   disabled, at $n: $(dig +norec +noall +comments +answer +tries=2 A "zw.$z" "@$n" | grep -E 'status|IN' | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-300)"; done
  client_state disabled "$z"; results="disabled:$?"
  out="$(call PATCH "$api/zones/$z/enable")"; say "enable     $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  out="$(call DELETE "$api/zones/$z")"; say "delete     $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  st="$(status "$out")"; if [ "$st" = 200 ] || [ "$st" = 204 ]; then zones_made=(); fi
  out="$(call GET "$api/zones/$z")"; say "deleted zone  $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  out="$(call GET "$(zurl "$z" "zw.$z" A)")"; say "deleted rrset $(status "$out") $(body "$out" | scrub | cut -c1-300)"
  client_state deleted "$z"; results="$results deleted:$?"
  local z2="zwprobe-$(openssl rand -hex 4).${z#*.}"
  out="$(call POST "$api/secondary-zones" "{\"zone_name\":\"$z2\",\"primary_server\":\"192.0.2.1\"}")"; st="$(status "$out")"
  say "create secondary $z2: $st $(body "$out" | scrub | cut -c1-1500)"
  if [ "$st" = 200 ] || [ "$st" = 201 ]; then
    zones_made+=("$z2")
    out="$(call GET "$api/zones/$z2")"; say "secondary  $(status "$out") $(body "$out" | scrub | cut -c1-600)"
    client_state secondary "$z2"; results="$results secondary:$?"
  fi
  remove_zones
  summary="zones: throwaway zone $z created and deleted; client test exits $results; answers above"
}

# Whatever happens, what this run created is deleted.
trap 'remove_all; remove_zones; left; say "summary: $summary"' EXIT
case "$mode" in
  forms) probe_forms; summary="forms: done; per type above" ;;
  ttl) probe_ttl; summary="ttl: done; per TTL above" ;;
  zone) probe_zone; summary="zone: statuses above" ;;
  all) probe_forms; probe_ttl; probe_zone; summary="all: forms, ttl and zone done" ;;
  foreign) probe_foreign ;;
  txt2) probe_txt2 ;;
  types) probe_types ;;
  caa) probe_caa ;;
  auth) probe_auth ;;
  invented) probe_invented ;;
  referral) probe_referral ;;
  zones) probe_zones ;;
  wrate) probe_wrate ;;
  remove)
    shift
    removed=0
    while [ "$#" -ge 2 ]; do
      n="${1%.}"; t="$2"; shift 2
      case "$n" in
        *zwprobe-* | *zwlive-*) ;;
        *) say "not a test name, not deleted: $n"; continue ;;
      esac
      case "$n" in *."$zone") ;; *) n="$n.$zone" ;; esac
      say "delete  $n $t: $(status "$(call DELETE "$(url "$n" "$t")")")"
      removed=$((removed + 1))
    done
    out="$(call GET "$api/zones/$zone/rrsets?limit=1000")"
    say "listing now: $(body "$out" | jq -c '[.rrsets[]? | .name + " " + .type]' 2>/dev/null)"
    summary="remove: $removed deletes sent; listing above"
    ;;
  rate) probe_rate ;;
esac
say "# done $(date -u +%FT%TZ), log $log"
