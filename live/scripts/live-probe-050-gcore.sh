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
#                                            equals, contains or lies within the test zone, when the
#                                            public DNS delegates it, or when the account holds a zone
#                                            of that name already): created (the warnings kept);
#                                            the zone object read and its SOA and NS asked at the
#                                            zone's servers; each SOA member changed by a `PUT` of the
#                                            zone with every input member as read, read back and
#                                            served; a `PUT` with one member alone (are the others
#                                            reset?); `contact` in two forms; the apex NS rrset
#                                            widened, set without the provider's servers and put back;
#                                            then the zone deleted and read again
#   live/scripts/live-probe-050-gcore.sh cleanup   deletes every rrset of the test zone whose name
#                                            holds, as one whole label, exactly
#                                            `<prefix>-p050-<8 hex digits>` (DS first), and every zone
#                                            named exactly `<prefix>-p050-<8 hex digits>.com`
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_GCORE_CREDENTIALS,
# _ZONE, _PREFIX, and optionally _APEX_ZONE. Every rrset of the test zone is written below one label
# `<prefix>-p050-<8 hex digits>`, never at the zone itself, and deleted by name and type at exit;
# one whose create got no clear answer is read by its exact name and type at exit and deleted when
# found. A throwaway zone this run created is deleted at exit whatever happened, and one whose
# create got no answer is read by its exact name and deleted when found. `MAY EXIST` in the log
# names what a read could not tell about, and a failed listing of the label reads as `CANNOT
# TELL`, never as nothing. After a rate refusal (429) nothing more is sent, not even the cleanup:
# the log lists what is left for removal by hand. The token goes to curl on stdin.
# PROBE_DNS_TIMEOUT (seconds, default 120) bounds each wait for a name server.
#
# Never add `set -x` here: it would print the token.
set -uo pipefail
# Names hold `*` nowhere here, but no globbing anyway.
set -f
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
case "$mode" in ds | apex | cleanup) ;; *) sed -n '2,41p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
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
# A rate refusal ends the run (TESTING_PROVIDERS.md, section 10, rule 4): `req` and `rrsets` send
# nothing after it, not even the cleanup, which prints instead what is left for removal by hand.
# The flag is set in this shell; the marker file carries a refusal met in a command substitution
# (a subshell, whose variables never reach this shell).
ratedir="$(mktemp -d "${TMPDIR:-/tmp}/zwprobe.XXXXXX")"
trap 'rm -rf "$ratedir"' EXIT
rate_stop=0
exiting=0
rate_refused() { [ "$rate_stop" = 1 ] || { [ -e "$ratedir/refused" ] && rate_stop=1; }; }
refuse() { rate_stop=1; : >"$ratedir/refused"; say "   RATE REFUSED: no further request" >&2; }

# req METHOD PATH [BODY]: sets $status and $body (scrubbed), and logs both. After a rate refusal
# it sends nothing: the run ends there, or, inside the exit cleanup, the call returns 1 with
# $status empty.
req() {
  local out
  if rate_refused; then status=""; body=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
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
  if [ "$status" = 429 ]; then refuse; [ "$exiting" = 1 ] || exit 3; return 1; fi
}

created=()   # "name type" of the rrsets this run created in the test zone; "name type ?" for a
             # create that got no clear answer, read by its name and type at exit
inflight=""  # "name type" of a create sent and not yet settled (its answer may never come)
may=()       # "name type" of each create whose answer was lost and whose read could not tell
newzone=""   # the name of a throwaway zone this run created, until it is deleted
newname=""   # the name of the throwaway zone, set before the create
zone_pending=0  # 1 while a create of $newname may have been applied and nothing says whether
summary="$mode: did not finish"

# Read a complete Gcore collection before returning any rows. As in the Rust client's
# gcore_shared/api.rs, an offset is the number of items received so far. A total equal to
# the first page's length might count just that page. Later equality proves the end, or an
# empty page confirms it when no stated total promises more items. An explicit null array
# is the Go server's empty list; a missing collection is not evidence that it is empty.
list_complete() {
  local path="$1" key="$2" page offset=0 count total minimum=0 after
  local out code raw items previous="" bytes=0 transport LC_ALL=C
  local -a pages=()
  # Match the Rust pager's bounds (1000 pages and 64 MiB in total, 4 MiB per answer).
  for ((page=0; page<1000; page++)); do
    rate_refused && return 1
    sleep 1
    transport=0
    out="$(h | curl -sS --max-time 40 --max-filesize 4194304 -H @- -w '\n%{http_code}' \
      "$api$path?offset=$offset&limit=1000" 2>/dev/null)" || transport=$?
    code="${out##*$'\n'}"
    [[ "$code" =~ ^[0-9]{3}$ ]] || code=000
    say "   GET $path offset=$offset: $code" >&2
    if [ "$code" = 429 ]; then refuse; return 1; fi
    [ "$transport" = 0 ] && [ "$code" = 200 ] || return 1
    raw="${out%$'\n'*}"
    # Count bytes, not characters, even under a UTF-8 locale.
    bytes=$((bytes + ${#raw}))
    [ "$bytes" -le 67108864 ] || return 1
    items="$(jq -ceS -s --arg key "$key" '
      select(length == 1) | .[0] | select(type == "object" and has($key) and .error == null)
      | . as $page
      | select(.total_amount == null or
          (.total_amount | type == "number" and . >= 0 and . == floor and . <= 9007199254740991))
      | select(.[$key] == null or (.[$key] | type) == "array")
      | (.[$key] // []) as $items
      | select(all($items[]; type == "object" and (.name | type == "string" and length > 0) and
          ($key == "zones" or (.type | type == "string" and length > 0))))
      | {items: $items, total: ($page.total_amount // 0)}
    ' <<<"$raw" 2>/dev/null)" || return 1
    total="$(jq -er '.total' <<<"$items")" || return 1
    items="$(jq -ceS '.items' <<<"$items")" || return 1
    count="$(jq -er 'length' <<<"$items")" || return 1
    if ((total > count && total > minimum)); then minimum="$total"; fi
    if ((count == 0)); then
      ((minimum <= offset)) || return 1
      break
    fi
    [ "$items" != "$previous" ] || return 1
    previous="$items"
    pages+=("$items")
    after=$((offset + count))
    if ((offset > 0 && total == after && minimum <= after)); then break; fi
    offset="$after"
  done
  ((page < 1000)) || return 1
  # Overlapping pages can hide a missing row even when their lengths add up. Names and
  # record types are the resource identities used by these endpoints.
  printf '%s\n' "${pages[@]}" | jq -ce -s --arg key "$key" '
    (add // []) as $all
    | select(($all | unique_by((.name | ascii_downcase | rtrimstr(".")),
        (if $key == "zones" then "" else (.type | ascii_upcase) end)) | length) == ($all | length))
    | $all
  ' 2>/dev/null
}

rrsets() { list_complete "/zones/$zone/rrsets" rrsets; }
zones() { list_complete /zones zones; }

# The rrsets of the test zone whose name holds a label below the zone that matches the regex $1
# as a whole (^...$), as name and type, DS first. A failed listing emits no matches.
matching() {
  local out
  out="$(rrsets)" || return 1
  jq -r --arg re "$1" --arg z "${zone,,}" '
    def labels: ascii_downcase | rtrimstr(".") | if endswith("." + $z)
        then rtrimstr("." + $z) | split(".") else [] end;
    [.[] | select(.name | labels | any(test($re)))]
    | if all(.[]; (.name | test("^[A-Za-z0-9_.*-]+$")) and (.type | test("^[A-Za-z0-9]+$"))) then
        sort_by(if .type == "DS" then 0 else 1 end)[] | "\(.name) \(.type)"
      else error("invalid cleanup resource") end
  ' <<<"$out" 2>/dev/null
}

# The throwaway zones use the same exact label shape as the rrsets.
matching_zones() {
  local out
  out="$(zones)" || return 1
  jq -r --arg re "^$prefix-p050-[0-9a-f]{8}\\.com\$" '
    .[].name | ascii_downcase | rtrimstr(".") | select(test($re))
  ' <<<"$out" 2>/dev/null
}

delete_zone() {
  say ""; say "# P7b: delete the throwaway zone $newzone"
  req DELETE "/zones/$newzone" || return 0
  req GET "/zones/$newzone" || return 0
  [ "$status" = 404 ] && newzone=""
}

# lookup_zone: after a create of $newname that got no clear answer, the zone read by that exact
# name. Found (200 and the same name): it goes to $newzone. 404: nothing was created. Anything
# else: the zone may exist, and $zone_pending stays set.
lookup_zone() {
  say ""; say "# the create of $newname got no clear answer: the zone read by its exact name"
  req GET "/zones/$newname" || return 0
  case "$status" in
    200) [ "$(jq -r '.name // empty' <<<"$body" 2>/dev/null)" = "$newname" ] && { newzone="$newname"; zone_pending=0; } ;;
    404) say "   no zone of that name: the create was not applied"; zone_pending=0 ;;
  esac
}

# find_lost <name> <type>: after a create that got no clear answer, the rrset read by exactly that
# name and type (the path says both; the answer may leave them out, see `WireRrset` in the crate's
# `gcore_shared/api.rs`). 200: the rrset is below this run's own label, so it is this run's, and it
# is deleted by name and type. 404: nothing was created. Returns 1 when the read cannot tell (any
# other answer, or a rate refusal).
find_lost() {
  say "   the create of $1 $2 got no clear answer: read by its exact name and type"
  req GET "/zones/$zone/$1/$2" || return 1
  case "$status" in
    404) say "   no rrset of that name and type: the create was not applied"; return 0 ;;
    200)
      req DELETE "/zones/$zone/$1/$2" || return 1
      case "$status" in 200 | 204 | 404) return 0 ;; *) return 1 ;; esac
      ;;
    *) return 1 ;;
  esac
}

# Tracks the complete explicit-cleanup plan separately from the resources a probe created.
# If a rate refusal exits the loop, the trap can name the unresolved current item and tail.
cleanup_rrsets=()
cleanup_zones=()
cleanup_lists_verified=0
rrset_next=0
zone_next=0
n=0
z=0

cleanup_pattern() {
  local pattern="^$prefix-p050-[0-9a-f]{8}\$" found name type remaining
  local absent_rrsets=0 absent_zones=0 failed=0
  say "# cleanup mode: rrsets below the exact probe label (DS first) and zones of the exact probe name"
  if ! found="$(matching "$pattern")"; then
    summary="cleanup: RRSET LISTING NOT VERIFIED; no rrset or zone deletion attempted"
    rate_refused && return 3
    return 2
  fi
  if [ -n "$found" ]; then mapfile -t cleanup_rrsets <<<"$found"; fi
  if ! found="$(matching_zones)"; then
    summary="cleanup: ZONE LISTING NOT VERIFIED; no rrset or zone deletion attempted"
    rate_refused && return 3
    return 2
  fi
  if [ -n "$found" ]; then mapfile -t cleanup_zones <<<"$found"; fi

  cleanup_lists_verified=1
  summary="cleanup: both initial listings verified"
  for ((rrset_next=0; rrset_next<${#cleanup_rrsets[@]}; rrset_next++)); do
    read -r name type <<<"${cleanup_rrsets[rrset_next]}"
    req DELETE "/zones/$zone/$name/$type"
    case "$status" in
      200 | 204) n=$((n + 1)); say "   DELETED rrset $name $type" ;;
      404) absent_rrsets=$((absent_rrsets + 1)); say "   ALREADY ABSENT rrset $name $type" ;;
      *) failed=1; say "   DELETE UNCONFIRMED rrset $name $type (status $status)" ;;
    esac
  done
  for ((zone_next=0; zone_next<${#cleanup_zones[@]}; zone_next++)); do
    name="${cleanup_zones[zone_next]}"
    req DELETE "/zones/$name"
    case "$status" in
      200 | 204) z=$((z + 1)); say "   DELETED zone $name" ;;
      404) absent_zones=$((absent_zones + 1)); say "   ALREADY ABSENT zone $name" ;;
      *) failed=1; say "   DELETE UNCONFIRMED zone $name (status $status)" ;;
    esac
  done
  summary="cleanup: $n rrsets and $z zones acknowledged deleted; already absent: $absent_rrsets rrsets and $absent_zones zones"
  if [ "${#cleanup_rrsets[@]}" -ne 0 ]; then
    if ! remaining="$(matching "$pattern")"; then
      summary+="; RRSETS LEFT UNKNOWN (final listing not verified)"
      failed=1
      rate_refused && return 3
    elif [ -n "$remaining" ]; then
      say "   RRSETS STILL PRESENT: $(tr '\n' ',' <<<"$remaining")"
      summary+="; rrsets still present"
      failed=1
    else
      summary+="; no matching rrsets remain"
    fi
  else
    summary+="; no matching rrsets"
  fi
  if [ "${#cleanup_zones[@]}" -ne 0 ]; then
    if ! remaining="$(matching_zones)"; then
      summary+="; ZONES LEFT UNKNOWN (final listing not verified)"
      failed=1
      rate_refused && return 3
    elif [ -n "$remaining" ]; then
      say "   ZONES STILL PRESENT: $(tr '\n' ',' <<<"$remaining")"
      summary+="; zones still present"
      failed=1
    else
      summary+="; no matching zones remain"
    fi
  else
    summary+="; no matching zones"
  fi
  [ "$failed" = 0 ] || return 2
}

cleanup() {
  exiting=1
  local i left=() leftover="" list
  # A create sent and not settled: interrupted before its answer, or after it but before it was
  # recorded. A 429 created nothing.
  if [ -n "$inflight" ] && [ "$status" != 429 ]; then created+=("$inflight ?"); fi
  inflight=""
  if [ "${#created[@]}" -gt 0 ] && ! rate_refused; then
    say ""; say "# cleanup: delete what this run created, the last first (a create without an answer: when its read finds it)"
    for ((i = ${#created[@]} - 1; i >= 0; i--)); do
      set -- ${created[$i]}
      if [ "${3:-}" = "?" ]; then
        if ! find_lost "$1" "$2"; then
          rate_refused && break
          may+=("$1 $2")
        fi
      else
        req DELETE "/zones/$zone/$1/$2" || break
        case "$status" in
          200 | 204 | 404) ;;
          *) leftover+="; delete of $1 $2 unconfirmed (status $status)" ;;
        esac
      fi
      created=("${created[@]:0:i}")
    done
    if ! rate_refused; then
      if list="$(matching "^$label\$")"; then
        list="$(sed '/^$/d' <<<"$list" | tr '\n' ',')"
        say "# left under $label: ${list:-nothing}"
        [ -z "$list" ] || leftover+="; matching rrsets still present: $list"
      elif ! rate_refused; then
        say "# left under $label: CANNOT TELL, the listing failed"
        leftover+="; what is left under the label $label cannot be told (the listing failed)"
      fi
    fi
  fi
  if ! rate_refused && [ -z "$newzone" ] && [ "$zone_pending" = 1 ]; then lookup_zone; fi
  if ! rate_refused && [ -n "$newzone" ]; then delete_zone; fi
  for i in "${may[@]}"; do
    say "   MAY EXIST: rrset $i (its create got no clear answer and the read could not tell; delete it by hand)"
    leftover+="; MAY EXIST: rrset $i (delete it by hand)"
  done
  if rate_refused; then
    say ""; say "# STOPPED BY A RATE REFUSAL: nothing more is sent; remove by hand once the refusal has ended:"
    for ((i = ${#created[@]} - 1; i >= 0; i--)); do
      set -- ${created[$i]}
      if [ "${3:-}" = "?" ]; then left+=("MAY EXIST rrset $1 $2 (its create got no clear answer)"); else left+=("rrset $1 $2"); fi
    done
    [ -z "$newzone" ] || left+=("the throwaway zone $newzone (its rrsets go with it)")
    if [ "$mode" = cleanup ] && [ "$cleanup_lists_verified" = 1 ]; then
      for ((i=rrset_next; i<${#cleanup_rrsets[@]}; i++)); do left+=("rrset ${cleanup_rrsets[i]}"); done
      for ((i=zone_next; i<${#cleanup_zones[@]}; i++)); do left+=("zone ${cleanup_zones[i]}"); done
      summary+="; $n rrset and $z zone deletions acknowledged before the refusal"
    fi
    for i in "${left[@]}"; do say "   LEFT: $i"; done
    if [ "${#left[@]}" -ne 0 ]; then
      list="$(printf '%s, ' "${left[@]}")"; list="${list%, }"
      leftover+="; stopped by a rate refusal; left for removal by hand: $list"
    else
      leftover+="; stopped by a rate refusal; the remaining inventory was not verified"
    fi
  elif [ -n "$newzone" ]; then
    leftover+="; THE THROWAWAY ZONE $newzone WAS NOT DELETED"
  fi
  if [ -z "$newzone" ] && [ "$zone_pending" = 1 ]; then
    say "   MAY EXIST: $newname (delete it by hand)"
    leftover+="; MAY EXIST: $newname (delete it by hand)"
  fi
  say "summary: $summary$leftover"
  rm -rf "$ratedir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

case "$mode" in
cleanup)
  cleanup_pattern
  exit $?
  ;;

ds)
  digest="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  ds="$(jq -cn --arg d "$digest" '{ttl:120, resource_records:[{content:[12345, 13, 2, $d]}]}')"
  # wr <relative name> <type> <body>: a create; remembered for the cleanup when taken, and, when
  # it got no clear answer (none, a timeout, a 5xx, or the run interrupted), as one to read by its
  # name and type at exit. The name and type are recorded before the request; a 4xx created nothing.
  wr() {
    local n="$1.$label.$zone"
    rate_refused && exit 3
    inflight="$n $2"; status=""
    req POST "/zones/$zone/$n/$2" "$3"
    case "$status" in
      200 | 201) created+=("$n $2") ;;
      4[0-9][0-9]) ;;
      *) created+=("$n $2 ?"); say "   NO CLEAR ANSWER ($status): read by its name and type at exit" ;;
    esac
    inflight=""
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
  if ! out="$(rrsets)"; then
    summary="ds: RRSET LISTING NOT VERIFIED"
    rate_refused && exit 3
    exit 2
  fi
  jq -c --arg l "$label" '.[] | select(.name|contains($l)) | {name, type, ttl, records: [.resource_records[]? | .content]}' <<<"$out" 2>/dev/null \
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

  # A create whose answer is lost is settled by a read of the name at exit; a zone of that name
  # there before the create would be taken for this run's.
  say ""; say "# P7a: no zone named $apex in the account yet"
  req GET "/zones/$apex"
  [ "$status" = 404 ] || die "a zone named $apex is in the account already, or the read failed ($status): refused"

  say ""; say "# P7a: create the zone $apex"
  newname="$apex"; zone_pending=1
  req POST "/zones" "$(jq -cn --arg n "$apex" '{name:$n}')"
  # A 4xx answer created nothing; any other answer that is not a success (none, a timeout, a 5xx)
  # leaves the zone to the read at exit.
  case "$status" in
    200 | 201) newzone="$apex"; zone_pending=0 ;;
    4[0-9][0-9]) zone_pending=0; summary="apex: the zone was not created: $status"; exit 0 ;;
    *) summary="apex: the create got no clear answer ($status)"; exit 0 ;;
  esac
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
