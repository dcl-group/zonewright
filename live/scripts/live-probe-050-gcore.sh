#!/usr/bin/env bash
# Probes of release 0.5.0 for Gcore: DS at a delegation (P8 of TESTING_PROVIDERS.md section 14) and
# the apex probe P7 (design item 47), by plain requests whose answer bodies are kept in the log (the
# crate never logs a body).
#
# Run by the maintainer only, one mode at a time.
#
#   live/scripts/live-probe-050-gcore.sh ds        a DS rrset at a name below the label without an NS
#                                            rrset there, then an NS rrset and a DS rrset at another
#                                            name below the label (a delegation): the answers, the
#                                            rrset as read and listed, the referral and the DS each
#                                            name server serves
#   live/scripts/live-probe-050-gcore.sh apex      P7 in a throwaway zone that no parent delegates
#                                            (ZONEWRIGHT_LIVE_GCORE_APEX_ZONE, or
#                                            `<prefix>-p050-<hex>.com` when unset; refused when it
#                                            equals, contains or lies within the test zone, or when the
#                                            public DNS delegates it): created (the warnings kept);
#                                            the zone object read and its SOA and NS asked at the
#                                            zone's servers; each SOA member changed by a `PUT` of the
#                                            zone with every input member as read, read back and
#                                            served; a `PUT` with one member alone (are the others
#                                            reset?); `contact` in two forms; the apex NS rrset
#                                            widened, set without the provider's servers and put back;
#                                            then the zone deleted and read again
#   live/scripts/live-probe-050-gcore.sh cleanup   deletes every rrset of the test zone with a label
#                                            that begins with `<prefix>-p050-` (DS first), and every
#                                            zone named `<prefix>-p050-<hex>.com`
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_GCORE_CREDENTIALS,
# _ZONE, _PREFIX, and optionally _APEX_ZONE. Every rrset of the test zone is written below one label
# `<prefix>-p050-<8 hex digits>`, never at the zone itself, and deleted by name and type at exit; a
# throwaway zone this run created is deleted at exit whatever happened. The token goes to curl on
# stdin. PROBE_DNS_TIMEOUT (seconds, default 120) bounds each wait for a name server.
#
# Never add `set -x` here: it would print the token.
set -uo pipefail
# Names hold `*` nowhere here, but no globbing anyway.
set -f
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
case "$mode" in ds | apex | cleanup) ;; *) sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
die() { echo "probe: $*" >&2; exit 2; }
[ "$(stat -c %a "$envfile")" = 600 ] || die "env file must be mode 600"
eval "$(grep -E "^ZONEWRIGHT_LIVE_GCORE_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="${ZONEWRIGHT_LIVE_GCORE_ZONE%.}"
[ -n "$zone" ] || die "ZONEWRIGHT_LIVE_GCORE_ZONE is not set"
prefix="${ZONEWRIGHT_LIVE_GCORE_PREFIX:-}"
[[ "$prefix" =~ ^zw[a-z0-9-]{0,30}$ ]] || die "ZONEWRIGHT_LIVE_GCORE_PREFIX must be one label that begins with zw"
api="https://api.gcore.com/dns/v2"
dns_timeout="${PROBE_DNS_TIMEOUT:-120}"
mkdir -p "$logdir"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-gcore-probe-050-$mode.log"
say() { echo "$*" | tee -a "$log"; }
hex="$(openssl rand -hex 4)"
label="$prefix-p050-$hex"
mapfile -t nss < <(dig +short NS "$zone." @1.1.1.1 | sed 's/\.$//' | sort)
say "# gcore probe 0.5.0 $mode, zone $zone, label $label, ${#nss[@]} name servers, $(date -u +%FT%TZ)"

# The authorization header, on standard output for `curl -H @-`.
h() { jq -rn '"Authorization: APIKey " + ($ENV.ZONEWRIGHT_LIVE_GCORE_CREDENTIALS|fromjson).api_token'; }
# Removes members that may identify the account from an answer.
scrub() { jq -c 'walk(if type == "object" then del(.client_id, .clientId, .account_id) else . end)' 2>/dev/null || cat; }
# req METHOD PATH [BODY]: sets $status and $body (scrubbed), and logs both.
req() {
  local out
  sleep 1
  if [ $# -ge 3 ]; then
    out="$(h | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X "$1" -d "$3" -w '\n%{http_code}' "$api$2" 2>&1)"
  else
    out="$(h | curl -sS --max-time 40 -H @- -X "$1" -w '\n%{http_code}' "$api$2" 2>&1)"
  fi
  status="$(tail -n1 <<<"$out")"
  body="$(sed '$d' <<<"$out" | scrub)"
  say "   $1 $2${3:+ body $(cut -c1-1500 <<<"$3")}"
  say "      -> $status $(cut -c1-2500 <<<"$body")"
}

created=()   # "name type" of the rrsets this run created in the test zone
newzone=""   # the name of a throwaway zone this run created, until it is deleted
summary="$mode: did not finish"

# The rrsets of the test zone with a label that begins with $1, as `name type`, DS first.
matching() {
  local out
  out="$(h | curl -sS --max-time 40 -H @- "$api/zones/$zone/rrsets?limit=1000" 2>/dev/null)"
  jq -r --arg p "$1" '.rrsets[]? | select(.name|ascii_downcase|split(".")|any(startswith($p))) | "\(if .type == "DS" then 0 else 1 end) \(.name) \(.type)"' <<<"$out" 2>/dev/null | sort -n | cut -d' ' -f2-
}

delete_zone() {
  say ""; say "# P7b: delete the throwaway zone $newzone"
  req DELETE "/zones/$newzone"
  req GET "/zones/$newzone"
  [ "$status" = 404 ] && newzone=""
}

cleanup() {
  local i
  if [ "${#created[@]}" -gt 0 ]; then
    say ""; say "# cleanup: delete what this run created, the last first"
    for ((i = ${#created[@]} - 1; i >= 0; i--)); do
      set -- ${created[$i]}
      req DELETE "/zones/$zone/$1/$2"
    done
    created=()
    say "# left under $label: $(matching "$label" | tr '\n' ',')"
  fi
  [ -z "$newzone" ] || delete_zone
  say "summary: $summary${newzone:+; THE THROWAWAY ZONE $newzone WAS NOT DELETED}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

case "$mode" in
cleanup)
  n=0
  while read -r name type; do
    [ -n "$name" ] || continue
    req DELETE "/zones/$zone/$name/$type"; n=$((n + 1))
  done < <(matching "$prefix-p050-")
  req GET "/zones?limit=1000"
  z=0
  while read -r name; do
    [ -n "$name" ] || continue
    [[ "$name" =~ ^$prefix-p050-[0-9a-f]+\.com$ ]] || continue
    req DELETE "/zones/$name"; z=$((z + 1))
  done < <(jq -r '.zones[]?.name' <<<"$body")
  summary="cleanup: $n rrsets and $z zones deleted; left: $(matching "$prefix-p050-" | tr '\n' ',')"
  ;;

ds)
  digest="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  ds="$(jq -cn --arg d "$digest" '{ttl:120, resource_records:[{content:[12345, 13, 2, $d]}]}')"
  # wr <relative name> <type> <body>: a create; remembered for the cleanup when taken
  wr() {
    local n="$1.$label.$zone"
    req POST "/zones/$zone/$n/$2" "$3"
    case "$status" in 200 | 201) created+=("$n $2") ;; esac
  }
  served() { # <fqdn> <type> [sections]: every name server until it answers, or the timeout
    local ns start ans now
    for ns in "${nss[@]}"; do
      start="$(date +%s)"; ans=""
      while :; do
        ans="$(dig +norec +noall +answer ${3:-} +tries=2 +time=3 "$2" "$1." "@$ns" 2>&1 | tr -s ' \t' ' ' | tr '\n' '|')"
        now="$(date +%s)"
        [ -n "$ans" ] && break
        [ $((now - start)) -ge "$dns_timeout" ] && break
        sleep 5
      done
      say "   SERVED by $ns after $((now - start)) s: $(cut -c1-600 <<<"${ans:-nothing}")"
    done
  }
  say ""; say "# DS at a name with no NS rrset (ds-alone.<label>)"
  wr ds-alone DS "$ds"
  if [ "$status" = 200 ] || [ "$status" = 201 ]; then
    req GET "/zones/$zone/ds-alone.$label.$zone/DS"
    say "# served (the name is no delegation: an authoritative answer is expected)"
    served "ds-alone.$label.$zone" DS
  fi
  say ""; say "# an NS rrset at deleg.<label>, then a DS rrset there"
  wr deleg NS '{"ttl":120,"resource_records":[{"content":["ns1.example.net"]},{"content":["ns2.example.net"]}]}'
  wr deleg DS "$ds"
  req GET "/zones/$zone/deleg.$label.$zone/DS"
  say ""; say "# as the listing states them"
  out="$(h | curl -sS --max-time 40 -H @- "$api/zones/$zone/rrsets?limit=1000" 2>/dev/null)"
  jq -c --arg l "$label" '.rrsets[]? | select(.name|contains($l)) | {name, type, ttl, records: [.resource_records[]? | .content]}' <<<"$out" 2>/dev/null \
    | while IFS= read -r r; do say "   LISTED $r"; done
  say ""; say "# DS at each name server, and the referral"
  served "deleg.$label.$zone" DS
  served "deleg.$label.$zone" NS "+authority"
  summary="ds: ${#created[@]} rrsets created; answers above"
  ;;

apex)
  apex="${ZONEWRIGHT_LIVE_GCORE_APEX_ZONE:-$prefix-p050-$hex.com}"
  apex="${apex%.}"; apex="${apex,,}"
  case "$apex" in "$zone" | *".$zone") die "the throwaway zone equals or lies within the test zone" ;; esac
  case "$zone" in *".$apex") die "the throwaway zone contains the test zone" ;; esac
  say ""; say "# P7a: is $apex delegated?"
  for r in 1.1.1.1 8.8.8.8; do
    a="$(dig +noall +comments +answer +authority NS "$apex." "@$r" 2>&1)"
    say "   at $r: $(grep -E 'status:|IN' <<<"$a" | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-400)"
    grep -qiE "^$apex\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+NS" <<<"$a" && die "the public DNS delegates $apex: refused"
  done
  pns="$(dig +short NS "${apex#*.}." @1.1.1.1 | head -1)"
  [ -n "$pns" ] || die "no name server of the parent found: cannot tell whether $apex is delegated"
  a="$(dig +norec +noall +comments +authority NS "$apex." "@$pns" 2>&1)"
  say "   at the parent's server $pns: $(grep -E 'status:|IN' <<<"$a" | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-400)"
  grep -qiE "^$apex\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+NS" <<<"$a" && die "the parent of $apex delegates it: refused"
  say "   not delegated"

  say ""; say "# P7a: create the zone $apex"
  req POST "/zones" "$(jq -cn --arg n "$apex" '{name:$n}')"
  case "$status" in 200 | 201) newzone="$apex" ;; *) summary="apex: the zone was not created: $status"; exit 0 ;; esac
  say "   warnings: $(jq -c '.warnings' <<<"$body")"
  req GET "/zones/$apex"
  z0="$body"
  mapfile -t assigned < <(jq -r --arg z "$apex" '.records[]? | select(.type == "NS") | .short_answers[]?' <<<"$z0" | sed 's/\.$//' | sort)
  [ "${#assigned[@]}" -gt 0 ] || mapfile -t assigned < <(printf '%s\n' "${nss[@]}")
  say "   the zone's NS (assigned servers): ${assigned[*]}"
  ask() { # <type>: every assigned server directly, without recursion
    local ns
    for ns in "${assigned[@]}"; do
      say "   ASKED $ns $1: $(dig +norec +noall +comments +answer +tries=2 +time=3 "$1" "$apex." "@$ns" 2>&1 \
        | grep -E 'status:|flags:|IN' | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-500)"
    done
  }
  sleep 20
  say ""; say "# the assigned servers, asked for the zone before any change"
  ask SOA
  ask NS
  answers=0
  [ -n "$(dig +norec +short +tries=2 +time=3 SOA "$apex." "@${assigned[0]}" 2>/dev/null)" ] && answers=1
  say "   the assigned servers answer for the undelegated zone: $([ "$answers" = 1 ] && echo yes || echo no)"
  req GET "/zones/$apex/$apex/NS"
  req GET "/zones/$apex/$apex/SOA"

  input='["contact","enabled","expiry","meta","name","nx_ttl","primary_server","refresh","retry","serial"]'
  # put <what> <jq on the zone object as read, giving the body>: one PUT of the zone; the zone
  # read back; the SOA served.
  put() {
    local cur b
    req GET "/zones/$apex" >/dev/null 2>&1
    cur="$body"
    b="$(jq -c --argjson i "$input" "with_entries(select(.key as \$k | \$i | index(\$k))) | with_entries(select(.value != null)) | $2" <<<"$cur")"
    say ""; say "# PUT the zone: $1"
    req PUT "/zones/$apex" "$b"
    req GET "/zones/$apex"
    say "   READ BACK: $(jq -c '{primary_server, contact, serial, refresh, retry, expiry, nx_ttl, enabled}' <<<"$body")"
    if [ "$answers" = 1 ]; then
      sleep 20
      local ns
      for ns in "${assigned[@]}"; do
        say "   SERVED $ns: $(dig +norec +noall +answer +tries=2 +time=3 SOA "$apex." "@$ns" 2>&1 | tr -s ' \t' ' ' | cut -c1-300)"
      done
    fi
  }
  put "every input member as read (no change)" 'del(.serial)'
  put "refresh + 3600" 'del(.serial) | .refresh += 3600'
  put "retry + 600" 'del(.serial) | .retry += 600'
  put "expiry + 86400" 'del(.serial) | .expiry += 86400'
  put "nx_ttl + 3600" 'del(.serial) | .nx_ttl += 3600'
  put "nx_ttl 600" 'del(.serial) | .nx_ttl = 600'
  put "nx_ttl 3600" 'del(.serial) | .nx_ttl = 3600'
  put "nx_ttl 0" 'del(.serial) | .nx_ttl = 0'
  put "serial + 1" '.serial += 1'
  put "serial - 1 (smaller than read)" '.serial -= 1'
  put "contact as an e-mail address, zw-$hex@example.net" "del(.serial) | .contact = \"zw-$hex@example.net\""
  put "contact as a name, zw-$hex.example.net." "del(.serial) | .contact = \"zw-$hex.example.net.\""
  put "contact as a name without the final dot, zw-$hex.example.net" "del(.serial) | .contact = \"zw-$hex.example.net\""
  put "primary_server ns-zw-$hex.$apex" "del(.serial) | .primary_server = \"ns-zw-$hex.$apex\""
  put "primary_server as read, resent unchanged" 'del(.serial)'
  put "name and refresh alone (refresh + 60): are the other members reset?" '{name, refresh: (.refresh + 60)}'
  put "refresh 0" 'del(.serial) | .refresh = 0'

  say ""; say "# who moves the serial: an A rrset written below the apex"
  req GET "/zones/$apex" >/dev/null; s0="$(jq -r '.serial' <<<"$body")"
  req POST "/zones/$apex/zw-$hex.$apex/A" '{"ttl":120,"resource_records":[{"content":["192.0.2.1"]}]}'
  req GET "/zones/$apex"; say "   serial before $s0, after the rrset write $(jq -r '.serial' <<<"$body")"
  [ "$answers" = 1 ] && { sleep 20; ask SOA; }

  say ""; say "# apex NS: the rrset at the zone's name"
  req GET "/zones/$apex/$apex/NS"
  ns0="$body"
  orig="$(jq -c '[.resource_records[]?.content]' <<<"$ns0")"
  nsput() { # <what> <content arrays JSON>
    say ""; say "# apex NS: $1"
    req PUT "/zones/$apex/$apex/NS" "$(jq -cn --argjson c "$2" --argjson t "$(jq '.ttl // 3600' <<<"$ns0")" '{ttl:$t, resource_records:[$c[] | {content:.}]}')"
    req GET "/zones/$apex/$apex/NS"
    say "   READ BACK: $(jq -c '[.resource_records[]?.content]' <<<"$body")"
    [ "$answers" = 1 ] && { sleep 20; ask NS; }
  }
  nsput "widened by ns-zw-$hex.$apex" "$(jq -c --arg x "ns-zw-$hex.$apex" '. + [[$x]]' <<<"$orig")"
  nsput "without the provider's servers (the extra target alone)" "$(jq -cn --arg x "ns-zw-$hex.$apex" '[[$x]]')"
  nsput "put back as read" "$orig"
  delete_zone
  summary="apex: the throwaway zone was created, probed and $([ -z "$newzone" ] && echo deleted || echo NOT deleted)"
  ;;
esac
