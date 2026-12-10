#!/usr/bin/env bash
# Probes of release 0.5.0 for Cloudflare: the kept TXT forms of design item 45, the DS question of
# design item 55 and the apex probe P7 of TESTING_PROVIDERS.md section 14 (design item 47), by plain
# requests whose answer bodies are kept in the log (the crate never logs a body).
#
# Run by the maintainer only, one mode at a time. The test zone may be a production zone: in it a
# mode writes only below its own label and never touches another record.
#
#   live/scripts/live-probe-050-cloudflare.sh kept     the kept TXT forms not yet observed, each a record
#                                                at a name of its own under the label: `"a" "" "b"`,
#                                                `"a""b"`, `"<254>" "<46>"` of UTF-8, and unquoted
#                                                content of 300 octets; created (or the refusal), read
#                                                by id, and the strings every name server serves
#   live/scripts/live-probe-050-cloudflare.sh ds       a DS record at a name below the label without an
#                                                NS set there, then an NS set and a DS record at
#                                                another name below the label (a delegation): the
#                                                answers, the record as read and listed, the referral
#                                                and the DS each name server serves
#   live/scripts/live-probe-050-cloudflare.sh apex     P7 in a throwaway zone that no parent delegates
#                                                (ZONEWRIGHT_LIVE_CLOUDFLARE_APEX_ZONE, or
#                                                `<prefix>-p050-<hex>.com` when unset; refused when it
#                                                equals, contains or lies within the test zone, when
#                                                the public DNS delegates it, or when the account holds
#                                                a zone of that name already): created in the test
#                                                zone's account (plan and price recorded; a zone with a
#                                                price is deleted at once); `dns_settings` read; each
#                                                SOA field patched alone, inside and outside the
#                                                documented bounds, read back and asked at the assigned
#                                                servers; `ns_ttl` patched; an NS record at the apex
#                                                tried; then the zone deleted and read again
#   live/scripts/live-probe-050-cloudflare.sh cleanup  deletes every record of the test zone whose name
#                                                holds, as one whole label, exactly
#                                                `<prefix>-p050-<8 hex digits>` (DS before NS), and
#                                                every zone of the account named exactly
#                                                `<prefix>-p050-<8 hex digits>.com`
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_CLOUDFLARE_CREDENTIALS,
# _ZONE, _PREFIX, and optionally _APEX_ZONE. Every record is deleted by id at the end (also when the
# script is interrupted); a record whose create got no clear answer is looked up at the end by its
# exact name and type and deleted by the id found. A throwaway zone this run created is deleted at
# exit whatever happened, and one whose create got no answer is looked up by its exact name and
# deleted by the id found. `MAY EXIST` in the log names what a lookup could not tell about, and a
# failed listing of the label reads as `CANNOT TELL`, never as nothing. After a rate refusal (429)
# nothing more is sent, not even the cleanup: the log lists what is left for removal by hand.
# The token goes to curl as a header on standard input only, and every line written passes `mask`.
# PROBE_DNS_TIMEOUT (seconds, default 120) bounds each wait for a name server.
#
# Never add `set -x` here: it would print the token.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
case "$mode" in kept | ds | apex | cleanup) ;; *) sed -n '2,47p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
die() { echo "probe: $*" >&2; exit 2; }
[ "$(stat -c %a "$envfile")" = 600 ] || die "env file must be mode 600"
eval "$(grep -E "^ZONEWRIGHT_LIVE_CLOUDFLARE_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="${ZONEWRIGHT_LIVE_CLOUDFLARE_ZONE:?ZONEWRIGHT_LIVE_CLOUDFLARE_ZONE is not set}"
zone="${zone%.}"
prefix="${ZONEWRIGHT_LIVE_CLOUDFLARE_PREFIX:-}"
[[ "$prefix" =~ ^zw[a-z0-9-]{0,30}$ ]] || die "ZONEWRIGHT_LIVE_CLOUDFLARE_PREFIX must be one label that begins with zw"
api="https://api.cloudflare.com/client/v4"
dns_timeout="${PROBE_DNS_TIMEOUT:-120}"
mkdir -p "$logdir"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-cloudflare-probe-050-$mode.log"
hex="$(openssl rand -hex 4)"
label="$prefix-p050-$hex"

# Replaces the token wherever it appears (an answer that echoes it), and the account identifier.
mask() {
  jq -Rr '($ENV.ZONEWRIGHT_LIVE_CLOUDFLARE_CREDENTIALS|fromjson).api_token as $t
    | (if ($t|length) > 0 then split($t) | join("<api_token>") else . end)
    | (($ENV.ZW_ACCOUNT // "") as $a | if ($a|length) > 0 then split($a) | join("<account>") else . end)'
}
say() { printf '%s\n' "$*" | mask | tee -a "$log"; }

# The authorization header, on standard output (piped to curl, never printed).
hdr() { jq -rn '"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_CLOUDFLARE_CREDENTIALS|fromjson).api_token'; }

# A rate refusal ends the run (TESTING_PROVIDERS.md, section 10, rule 4): `req` sends nothing after
# it, not even the cleanup, which prints instead what is left for removal by hand. The flag is set
# in this shell; the marker file carries a refusal met in a command substitution (a subshell, whose
# variables never reach this shell).
ratedir="$(mktemp -d "${TMPDIR:-/tmp}/zwprobe.XXXXXX")"
trap 'rm -rf "$ratedir"' EXIT
rate_stop=0
exiting=0
rate_refused() { [ "$rate_stop" = 1 ] || { [ -e "$ratedir/refused" ] && rate_stop=1; }; }
refuse() { rate_stop=1; : >"$ratedir/refused"; say "   RATE REFUSED: no further request" >&2; }

# req <method> <path> [JSON body]: sets $status and $body. After a rate refusal it sends nothing:
# the run ends there, or, inside the exit cleanup, the call returns 1 with $status empty.
req() {
  local out
  if rate_refused; then status=""; body=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
  if [ $# -ge 3 ]; then
    out="$(hdr | curl -sS --max-time 60 -H @- -H 'Content-Type: application/json' -X "$1" \
      -d "$3" -w '\n%{http_code}' "$api$2" 2>&1)"
  else
    out="$(hdr | curl -sS --max-time 60 -H @- -X "$1" -w '\n%{http_code}' "$api$2" 2>&1)"
  fi
  status="$(tail -n1 <<<"$out")"
  body="$(sed '$d' <<<"$out")"
  if [ "$status" = 429 ]; then refuse; [ "$exiting" = 1 ] || exit 3; return 1; fi
  sleep 0.3
}
errs() { jq -c '[.errors[]? | {code, message}]' <<<"$body" 2>/dev/null | cut -c1-500; }

# The test zone's identifier and account, by its exact name, of the one active zone.
req GET "/zones?name=$(jq -rn --arg n "$zone" '$n|@uri')"
zid="$(jq -r --arg z "$zone" '[.result[]? | select(.name == $z and .status == "active") | .id]
  | if length == 1 then .[0] else empty end' <<<"$body" 2>/dev/null)"
[ -n "$zid" ] || die "no single active zone of that name: status $status"
ZW_ACCOUNT="$(jq -r --arg z "$zone" '.result[] | select(.name == $z) | .account.id // empty' <<<"$body")"
export ZW_ACCOUNT

mapfile -t nss < <(dig +short NS "$zone." @1.1.1.1 | sed 's/\.$//' | sort)
say "# cloudflare probe 0.5.0 $mode, label $label, ${#nss[@]} name servers, $(date -u +%FT%TZ)"

# strings: the TXT records of `dig +short` on stdin, each as its character-strings with their
# lengths in octets.
strings() {
  python3 -I -c '
import sys
def parse(line):
    out, i, n = [], 0, len(line)
    while i < n:
        if line[i].isspace():
            i += 1; continue
        quoted = line[i] == "\""
        if quoted: i += 1
        buf = bytearray()
        while i < n and ((quoted and line[i] != "\"") or (not quoted and not line[i].isspace())):
            if line[i] == "\\" and i + 1 < n:
                if line[i+1:i+4].isdigit() and len(line[i+1:i+4]) == 3:
                    buf.append(int(line[i+1:i+4])); i += 4
                else:
                    buf += line[i+1].encode(); i += 2
            else:
                buf += line[i].encode(); i += 1
        if quoted: i += 1
        out.append(bytes(buf))
    return out
for line in sys.stdin:
    line = line.rstrip("\n")
    if not line: continue
    parts = []
    for s in parse(line):
        text = s.decode("utf-8", "replace")
        parts.append("[%d]%s" % (len(s), repr(text if len(text) <= 16 else text[:12] + "...")))
    print("%d strings: %s" % (len(parts), " ".join(parts)))'
}

# served <fqdn> <type> [sections]: asks every name server until its answer is not empty or the
# timeout has passed; TXT as strings, other types as dig prints them.
served() {
  local fqdn="$1" type="$2" ns start ans now
  for ns in "${nss[@]}"; do
    start="$(date +%s)"; ans=""
    while :; do
      if [ "$type" = TXT ]; then
        ans="$(dig +norec +short +tries=2 +time=3 TXT "$fqdn." "@$ns" 2>&1 | strings | tr '\n' ';')"
      else
        ans="$(dig +norec +noall +answer ${3:-} +tries=2 +time=3 "$type" "$fqdn." "@$ns" 2>&1 | tr '\t' ' ' | tr -s ' ' | tr '\n' ';')"
      fi
      now="$(date +%s)"
      [ -n "$ans" ] && break
      [ $((now - start)) -ge "$dns_timeout" ] && break
      sleep 5
    done
    say "   SERVED by $ns after $((now - start)) s: $(cut -c1-900 <<<"${ans:-nothing}")"
  done
}

ids=()
what=()       # "name type" of each record in `ids`, for a list of what is left by hand
created=0
refused=0
lost=0
inflight=""   # "name type" of a create sent and not yet settled (its answer may never come)
may=()        # "name type" of each create whose answer was lost and whose lookup could not tell
summary="$mode: did not finish"
newzone=""    # the identifier of a throwaway zone this run created, until it is deleted
newname=""    # its name, set before the create
zone_pending=0  # 1 while a create of $newname may have been applied and its identifier is unknown

# create <JSON body>: creates a record in the test zone; sets $id (empty when refused or lost) and
# $outcome (created, refused or lost). The name and type are recorded before the request: a create
# whose answer is lost (none, a timeout, a 5xx, a malformed body, or the run interrupted) goes to
# `ids` as `?`, and the cleanup looks it up by its exact name and type and deletes what it finds.
# An answer of the API with `success: false` and a 4xx status created nothing.
create() {
  local nt; nt="$(jq -r '"\(.name) \(.type)"' <<<"$1")"
  rate_refused && exit 3
  inflight="$nt"; status=""
  req POST "/zones/$zid/dns_records" "$1"
  id="$(jq -r 'if .success == true then .result.id // empty else empty end' <<<"$body" 2>/dev/null)"
  if [ -n "$id" ]; then
    ids+=("$id"); what+=("$nt"); created=$((created + 1)); outcome=created
  elif [[ "$status" == 4[0-9][0-9] ]] && [ "$(jq -r '.success' <<<"$body" 2>/dev/null)" = false ]; then
    refused=$((refused + 1)); outcome=refused
  else
    ids+=("?"); what+=("$nt"); lost=$((lost + 1)); outcome=lost
    say "   NO CLEAR ANSWER ($status): $nt is looked up by its exact name and type at exit"
  fi
  inflight=""
}
fields='{id, name, type, content, data, ttl}'

# find_lost <name> <type>: after a create that got no clear answer, the records of the test zone of
# exactly that name and type (the listing's `name` and `type` filters, then exact equality). They
# are below this run's own label, so every one is this run's: each is deleted by its id. Returns 1
# when the lookup cannot tell (a failed or malformed listing, or a rate refusal).
find_lost() {
  local n="${1,,}" t="$2" found fid
  say "   the create of $n $t got no clear answer: looked up by its exact name and type"
  req GET "/zones/$zid/dns_records?per_page=100&type=$t&name=$(jq -rn --arg n "$n" '$n|@uri')" || return 1
  found="$(jq -r --arg n "$n" --arg t "$t" 'if .success == true and (.result | type) == "array"
    then [.result[] | select((.name | ascii_downcase) == $n and .type == $t) | .id] | if length == 0 then "none" else join(" ") end
    else empty end' <<<"$body" 2>/dev/null)"
  if [ "$status" != 200 ] || [ -z "$found" ]; then say "   lookup: $status $(errs): cannot tell"; return 1; fi
  if [ "$found" = none ]; then say "   none of that name and type: the create was not applied"; return 0; fi
  for fid in $found; do
    req DELETE "/zones/$zid/dns_records/$fid" || return 1
    say "   found $fid, deleted: $status $(errs)"
  done
}

# The records of the test zone whose name holds a label below the zone that matches the regex $1
# as a whole (`^...$`), as `id name type`, every page. Returns 1, with nothing on stdout, when a
# page cannot be read: a failed listing never reads as "nothing".
records_matching() {
  local page=1 pages out=""
  while :; do
    req GET "/zones/$zid/dns_records?per_page=100&page=$page" || return 1
    [ "$status" = 200 ] && jq -e '.success == true and (.result | type == "array" and
      all(.[]; (.id | type == "string" and length > 0) and (.name | type == "string" and length > 0)
      and (.type | type == "string" and length > 0)))' <<<"$body" >/dev/null 2>&1 || return 1
    out+="$(jq -r --arg re "$1" --arg z "${zone,,}" '
      def labels: ascii_downcase | rtrimstr(".") | if . == $z then [] else rtrimstr("." + $z) | split(".") end;
      .result[] | select(.name | labels | any(test($re))) | "\(.id) \(.name) \(.type)"' <<<"$body" 2>/dev/null)"$'\n'
    pages="$(jq -r '.result_info.total_pages // 1' <<<"$body" 2>/dev/null)"
    [ "$page" -lt "${pages:-1}" ] || break
    page=$((page + 1))
  done
  sed '/^$/d' <<<"$out"
}

# The cleanup's filtered zone listing. Cloudflare numbers pages from one and states
# `result_info.total_pages` (zero for an empty listing). Stop at that page count and return
# the rows only once every page has been verified, with the crate's limit of 1000 pages.
cleanup_zones_listing() {
  local page=1 pages=0 total chunk count filter
  local -a listing=()
  filter="$(jq -rn --arg name "contains:$prefix-p050-" '$name | @uri')" || return 1
  while :; do
    req GET "/zones?per_page=50&name=$filter&page=$page" || return 1
    say "   zone listing page $page: $status" >&2
    [ "$status" = 200 ] || return 1
    chunk="$(jq -ces --argjson page "$page" '
      select(length == 1) | .[0]
      | select(type == "object" and .success == true and (.result_info | type == "object"))
      | select((.result_info.page == null or .result_info.page == $page) and (.result_info.total_pages |
          type == "number" and . == floor and . >= 0 and . <= 1000))
      | select(.result | type == "array" and length <= 50 and all(.[];
          (.id | type == "string" and test("\\A[A-Za-z0-9_-]+\\z")) and
          (.name | type == "string" and test("\\A[A-Za-z0-9_.-]+\\z"))))
      | select(.result_info.count == null or .result_info.count == (.result | length))
      | {total: .result_info.total_pages, rows: [.result[] | {id, name}]}
    ' <<<"$body" 2>/dev/null)" || return 1
    total="$(jq -er '.total' <<<"$chunk")" || return 1
    count="$(jq -er '.rows | length' <<<"$chunk")" || return 1
    if [ "$page" = 1 ]; then
      pages="$total"
    elif [ "$total" != "$pages" ]; then
      return 1
    fi
    if [ "$pages" = 0 ]; then
      [ "$count" = 0 ] || return 1
    elif [ "$pages" -gt 1 ] && [ "$count" = 0 ]; then
      return 1
    fi
    listing+=("$chunk")
    [ "$page" -lt "$pages" ] || break
    page=$((page + 1))
  done
  # A repeated ID may indicate an overlapping page that omitted another zone.
  printf '%s\n' "${listing[@]}" | jq -ces '
    [.[].rows[]] | select(length == (unique_by(.id | ascii_downcase) | length))
  '
}

delete_zone() {
  say ""; say "# P7b: delete the throwaway zone $newname"
  req DELETE "/zones/$newzone" || return 0
  say "   DELETE: $status $(errs)"
  req GET "/zones/$newzone" || return 0
  say "   the zone by its old identifier: $status $(errs) $(jq -c '.result | {name, status}?' <<<"$body" 2>/dev/null)"
  # Observed on 2026-12-09: the old ID answered 400, code 1001, after deletion.
  local absent=0
  if [ "$status" = 404 ]; then
    newzone=""
    return 0
  fi
  if [ "$status" = 400 ] &&
    jq -e '.success == false and (.errors | type == "array" and map(.code) == [1001])' <<<"$body" >/dev/null 2>&1; then
    absent=1
  fi
  req GET "/zones?name=$(jq -rn --arg n "$newname" '$n|@uri')" || return 0
  if [ "$status" = 200 ] && jq -e '.success == true and (.result | type == "array")' <<<"$body" >/dev/null 2>&1; then
    say "   zones of that name in the listing: $(jq -c '[.result[] | {name, status}]' <<<"$body")"
    if [ "$absent" = 1 ] && jq -e '.result == []' <<<"$body" >/dev/null; then newzone=""; fi
  else
    say "   zones of that name: CANNOT TELL, the listing failed ($status)"
  fi
}

# lookup_zone: after a create of $newname that got no clear answer, the zones of the account of
# exactly that name (the listing's `name` filter, then exact equality). One found: its identifier
# goes to $newzone. None in a well-formed listing: nothing was created. Anything else: the zone
# may exist, and $zone_pending stays set.
lookup_zone() {
  say ""; say "# the create of $newname got no clear answer: the zone looked up by its exact name"
  req GET "/zones?name=$(jq -rn --arg n "$newname" '$n|@uri')" || return 0
  local found
  found="$(jq -r --arg n "$newname" 'if .success == true and (.result | type) == "array"
    then [.result[] | select(.name == $n) | .id] | if length == 0 then "none" elif length == 1 then .[0] else empty end
    else empty end' <<<"$body" 2>/dev/null)"
  say "   lookup: $status $(errs) $(jq -c '[.result[]? | {name, status}]' <<<"$body" 2>/dev/null)"
  [ "$status" = 200 ] || return 0
  case "$found" in
    "") ;;
    none) say "   no zone of that name: the create was not applied"; zone_pending=0 ;;
    *) newzone="$found"; zone_pending=0 ;;
  esac
}

cleanup() {
  exiting=1
  local i left=() leftover="" under
  # A create sent and not settled: interrupted before its answer, or after it but before it was
  # recorded. A 429 created nothing.
  if [ -n "$inflight" ] && [ "$status" != 429 ]; then ids+=("?"); what+=("$inflight"); fi
  inflight=""
  if [ "${#ids[@]}" -gt 0 ] && ! rate_refused; then
    say ""; say "# delete by id, the last created first (a create without an answer: by the id its lookup finds)"
    for ((i = ${#ids[@]} - 1; i >= 0; i--)); do
      if [ "${ids[$i]}" = "?" ]; then
        if ! find_lost ${what[$i]}; then
          rate_refused && break
          may+=("${what[$i]}")
        fi
      else
        req DELETE "/zones/$zid/dns_records/${ids[$i]}" || break
        say "   ${ids[$i]}: $status $(errs)"
      fi
      ids=("${ids[@]:0:i}"); what=("${what[@]:0:i}")
    done
    if ! rate_refused; then
      if under="$(records_matching "^$label\$")"; then
        under="$(cut -d' ' -f2- <<<"$under" | sed '/^$/d' | tr '\n' ',')"
        say "# left under the label $label: ${under:-nothing}"
      elif ! rate_refused; then
        say "# left under the label $label: CANNOT TELL, the listing failed"
        leftover+="; what is left under the label $label cannot be told (the listing failed)"
      fi
    fi
  fi
  if ! rate_refused && [ -z "$newzone" ] && [ "$zone_pending" = 1 ]; then lookup_zone; fi
  if ! rate_refused && [ -n "$newzone" ]; then delete_zone; fi
  for i in "${may[@]}"; do
    say "   MAY EXIST: $i (its create got no clear answer and the lookup could not tell; delete it by hand)"
    leftover+="; MAY EXIST: $i (delete it by hand)"
  done
  if rate_refused; then
    say ""; say "# STOPPED BY A RATE REFUSAL: nothing more is sent; remove by hand once the refusal has ended:"
    for ((i = ${#ids[@]} - 1; i >= 0; i--)); do
      if [ "${ids[$i]}" = "?" ]; then left+=("MAY EXIST ${what[$i]} (its create got no clear answer)"); else left+=("${what[$i]} id ${ids[$i]}"); fi
    done
    [ -z "$newzone" ] || left+=("the throwaway zone $newname id $newzone (its records go with it)")
    for i in "${left[@]}"; do say "   LEFT: $i"; done
    [ "$mode" != cleanup ] || summary="cleanup: stopped after ${n:-0} records and ${z:-0} zones deleted; run it again once the refusal has ended${listing_note:-}"
    local list="nothing listed"
    if [ "$mode" = cleanup ] && [ -n "${listing_note:-}" ]; then list="remaining resources unknown"; fi
    [ "${#left[@]}" = 0 ] || { list="$(printf '%s, ' "${left[@]}")"; list="${list%, }"; }
    leftover+="; stopped by a rate refusal; left for removal by hand: $list"
  elif [ -n "$newzone" ]; then
    leftover+="; DELETION OF THE THROWAWAY ZONE $newname (id $newzone) WAS NOT CONFIRMED"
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
  # The prefix is one label of [a-z0-9-] (checked above): it holds no regex metacharacter, and `-`
  # is literal outside brackets. A name matches only with the exact label of a probe run.
  say "# cleanup mode: records whose name holds the label $prefix-p050-<8 hex digits> (DS first), and zones named exactly $prefix-p050-<8 hex digits>.com"
  n=0; z=0; unknown=0
  listing_note="; record listing failed; no records or zones deleted"
  if ! found="$(records_matching "^$prefix-p050-[0-9a-f]{8}\$")"; then
    rate_refused && exit 3
    summary="cleanup: record listing failed; no records or zones deleted"
    exit 1
  fi
  listing_note="; zone listing failed; no records or zones deleted"
  if ! zones="$(cleanup_zones_listing)"; then
    rate_refused && exit 3
    summary="cleanup: zone listing failed; no records or zones deleted"
    exit 1
  fi
  listing_note=""
  # Every DS goes first: a DS goes before the NS set it needs.
  while read -r id name type; do
    [ -n "$id" ] || continue
    req DELETE "/zones/$zid/dns_records/$id"
    if [ "$status" = 200 ] && jq -e --arg id "$id" '.success == true and .result.id == $id' <<<"$body" >/dev/null 2>&1; then
      say "   deleted $name $type"; n=$((n + 1))
    else
      say "   deletion unconfirmed: $name $type ($status)"; unknown=$((unknown + 1))
    fi
  done < <(awk '{print ($3=="DS"?0:1), $0}' <<<"$found" | sort -n | cut -d' ' -f2-)
  say "   zones listed by name: $(jq 'length' <<<"$zones")"
  while read -r id name; do
    [ -n "$id" ] || continue
    [[ "$name" =~ ^$prefix-p050-[0-9a-f]{8}\.com$ ]] || continue
    req DELETE "/zones/$id"
    if [ "$status" = 200 ] && jq -e --arg id "$id" '.success == true and .result.id == $id' <<<"$body" >/dev/null 2>&1; then
      say "   deleted the zone $name"; z=$((z + 1))
    else
      say "   deletion unconfirmed: zone $name ($status)"; unknown=$((unknown + 1))
    fi
  done < <(jq -r '.[] | "\(.id) \(.name)"' <<<"$zones")
  summary="cleanup: $n records and $z zones deleted"
  if [ "$unknown" -gt 0 ]; then summary+="; $unknown deletions unconfirmed"; exit 1; fi
  ;;

kept)
  say "# design 6.1: kept TXT forms, TTL 60, each at a name of its own"
  e127=""; for _ in $(seq 1 127); do e127+="é"; done
  e23=""; for _ in $(seq 1 23); do e23+="é"; done
  x300="$(printf 'x%.0s' $(seq 1 300))"
  i=0
  # `form` and `content`, never `what`: that array pairs each id with its name for the cleanup.
  while IFS='|' read -r form content; do
    [ -n "$form" ] || continue
    i=$((i + 1)); name="k$i.$label.$zone"
    content="${content//@E127@/$e127}"; content="${content//@E23@/$e23}"; content="${content//@X300@/$x300}"
    create "$(jq -cn --arg n "$name" --arg c "$content" '{type:"TXT", name:$n, content:$c, ttl:60}')"
    say ""; say "k$i $form: sent content $(jq -cn --arg c "$content" '$c' | cut -c1-200)"
    if [ -z "$id" ]; then
      [ "$outcome" = lost ] && say "   NO CLEAR ANSWER $status: $(errs)" || say "   REFUSED $status: $(errs)"
      continue
    fi
    say "   CREATED $status: content $(jq -c '.result.content' <<<"$body" | cut -c1-1200)"
    say "      as strings: $(jq -r '.result.content' <<<"$body" | strings)"
    req GET "/zones/$zid/dns_records/$id"
    say "   READ BY ID $status: content $(jq -c '.result.content' <<<"$body" | cut -c1-1200)"
    say "      as strings: $(jq -r '.result.content' <<<"$body" | strings)"
    req GET "/zones/$zid/dns_records?type=TXT&name=$(jq -rn --arg n "$name" '$n|@uri')"
    say "   LISTED $status: $(jq -c '[.result[]?.content]' <<<"$body" | cut -c1-1200)"
    say "      as strings: $(jq -r '.result[]?.content' <<<"$body" | strings | tr '\n' ';')"
    served "$name" TXT
  done <<'FORMS'
an empty string between two others|"a" "" "b"
two quoted strings with no space between|"a""b"
UTF-8 text in two strings of 254 and 46 octets|"@E127@" "@E23@"
unquoted content of 300 octets|@X300@
FORMS
  summary="kept: $created of $i forms accepted, $refused refused, $lost without a clear answer; per form above"
  ;;

ds)
  digest="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  dsdata="$(jq -cn --arg d "$digest" '{key_tag:12345, algorithm:13, digest_type:2, digest:$d}')"
  say ""; say "# DS at a name with no NS set (ds-alone.<label>)"
  create "$(jq -cn --arg n "ds-alone.$label.$zone" --argjson d "$dsdata" '{type:"DS", name:$n, data:$d, ttl:60}')"
  say "   answer: $status $(errs) $(jq -c ".result | $fields" <<<"$body" 2>/dev/null)"
  say ""; say "# an NS set at deleg.<label> (two targets), then a DS record there"
  for t in ns1.example.net ns2.example.net; do
    create "$(jq -cn --arg n "deleg.$label.$zone" --arg c "$t" '{type:"NS", name:$n, content:$c, ttl:60}')"
    say "   NS $t: $status $(errs)"
  done
  create "$(jq -cn --arg n "deleg.$label.$zone" --argjson d "$dsdata" '{type:"DS", name:$n, data:$d, ttl:60}')"
  say "   DS: $status $(errs)"
  if [ -n "$id" ]; then
    say "   CREATED: $(jq -c ".result | $fields" <<<"$body")"
    req GET "/zones/$zid/dns_records/$id"
    say "   READ BY ID: $(jq -c ".result | $fields" <<<"$body")"
    req GET "/zones/$zid/dns_records?type=DS&name=$(jq -rn --arg n "deleg.$label.$zone" '$n|@uri')"
    say "   LISTED: $(jq -c "[.result[]? | $fields]" <<<"$body")"
    say "   DS at each name server:"
    served "deleg.$label.$zone" DS
    say "   the referral (authority section) at each name server:"
    served "deleg.$label.$zone" NS "+authority"
    summary="ds: DS without NS refused or taken (above); DS at a delegation created, read, listed and served"
  else
    summary="ds: DS at a delegation $([ "$outcome" = lost ] && echo "got no clear answer" || echo refused) (above)"
  fi
  ;;

apex)
  apex="${ZONEWRIGHT_LIVE_CLOUDFLARE_APEX_ZONE:-$prefix-p050-$hex.com}"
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
  [ -n "$ZW_ACCOUNT" ] || die "the test zone's account is not known"
  # A create whose answer is lost is settled by a lookup of the name at exit; a zone of that name
  # there before the create would be taken for this run's.
  say ""; say "# P7a: no zone named $apex in the account yet"
  req GET "/zones?name=$(jq -rn --arg n "$apex" '$n|@uri')"
  say "   listing: $status $(errs) $(jq -c '[.result[]? | {name, status}]' <<<"$body" 2>/dev/null)"
  if [ "$status" != 200 ] || [ "$(jq --arg n "$apex" '[.result[]? | select(.name == $n)] | length' <<<"$body" 2>/dev/null)" != 0 ]; then
    die "a zone named $apex is in the account already, or the listing failed: refused"
  fi

  say ""; say "# P7a: create the zone $apex in the test zone's account"
  newname="$apex"; zone_pending=1
  req POST "/zones" "$(jq -cn --arg n "$apex" --arg a "$ZW_ACCOUNT" '{name:$n, account:{id:$a}, type:"full"}')"
  newzone="$(jq -r 'if .success == true then .result.id // empty else empty end' <<<"$body" 2>/dev/null)"
  say "   answer: $status $(errs)"
  if [ -z "$newzone" ]; then
    # An answer of the API with `success: false` and a 4xx status created nothing; any other
    # answer (none, a timeout, a 5xx, a malformed body) leaves the zone to the lookup at exit.
    if [[ "$status" == 4[0-9][0-9] ]] && [ "$(jq -r '.success' <<<"$body" 2>/dev/null)" = false ]; then
      zone_pending=0; summary="apex: the zone was not created: $status $(errs)"
    else
      summary="apex: the create got no clear answer ($status)"
    fi
    exit 0
  fi
  zone_pending=0
  say "   CREATED: $(jq -c '.result | {name, status, type, name_servers, original_name_servers, plan, paused}' <<<"$body")"
  price="$(jq -r '.result.plan.price // 0' <<<"$body")"
  if [ "$price" != 0 ]; then
    say "   THE ZONE'S PLAN HAS A PRICE ($price): deleted at once, nothing else done"
    summary="apex: stopped, the zone's plan has a price"
    exit 0
  fi
  mapfile -t assigned < <(jq -r '.result.name_servers[]?' <<<"$body" | sort)
  ask() { # <type>: every assigned server directly, without recursion
    local ns
    for ns in "${assigned[@]}"; do
      say "   ASKED $ns $1: $(dig +norec +noall +comments +answer +tries=2 +time=3 "$1" "$apex." "@$ns" 2>&1 \
        | grep -E 'status:|flags:|IN' | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-500)"
    done
  }
  sleep 10
  say ""; say "# the assigned servers, asked for the zone before any change"
  ask SOA
  ask NS
  answers=0
  [ -n "$(dig +norec +short +tries=2 +time=3 SOA "$apex." "@${assigned[0]}" 2>/dev/null)" ] && answers=1
  say "   the assigned servers answer for the undelegated zone: $([ "$answers" = 1 ] && echo yes || echo no)"
  req GET "/zones/$newzone/dns_settings"
  say ""; say "# dns_settings as read: $status $(errs) $(jq -c '.result' <<<"$body")"
  soa0="$(jq -c '.result.soa // empty' <<<"$body")"
  req GET "/zones/$newzone/dns_records?per_page=100"
  say "# the zone's record listing: $(jq -c "[.result[]? | $fields]" <<<"$body" | cut -c1-800)"

  # patch <what> <JSON body>: one PATCH of dns_settings; the answer, the SOA read back and served.
  patch() {
    say ""; say "# PATCH dns_settings: $1"
    say "   body: $2"
    req PATCH "/zones/$newzone/dns_settings" "$2"
    say "   answer: $status $(errs) soa $(jq -c '.result.soa // empty' <<<"$body" 2>/dev/null)"
    req GET "/zones/$newzone/dns_settings"
    say "   READ BACK: soa $(jq -c '.result.soa' <<<"$body") ns_ttl $(jq -c '.result.ns_ttl' <<<"$body")"
    if [ "$answers" = 1 ]; then
      sleep 15
      local ns
      for ns in "${assigned[@]}"; do
        say "   SERVED $ns: $(dig +norec +noall +answer +tries=2 +time=3 SOA "$apex." "@$ns" 2>&1 | tr -s ' \t' ' ' | cut -c1-300)"
      done
    fi
  }
  # Inside the bounds of the API page and, where they differ, outside the dashboard page's.
  patch "refresh 10000 -> 20000" '{"soa":{"refresh":20000}}'
  patch "retry 7200 (above the dashboard's 3600, within the API's 86400)" '{"soa":{"retry":7200}}'
  patch "expire 1209600" '{"soa":{"expire":1209600}}'
  patch "min_ttl 3600" '{"soa":{"min_ttl":3600}}'
  patch "ttl 300 (below the dashboard's 1800, the API's minimum)" '{"soa":{"ttl":300}}'
  patch "rname as a name, zw-$hex.$apex" "$(jq -cn --arg r "zw-$hex.$apex" '{soa:{rname:$r}}')"
  patch "rname as an e-mail address, zw-$hex@$apex" "$(jq -cn --arg r "zw-$hex@$apex" '{soa:{rname:$r}}')"
  patch "mname ns-zw-$hex.$apex" "$(jq -cn --arg r "ns-zw-$hex.$apex" '{soa:{mname:$r}}')"
  patch "mname null (the provider's value)" '{"soa":{"mname":null}}'
  # Outside the API page's bounds.
  patch "min_ttl 59 (below 60)" '{"soa":{"min_ttl":59}}'
  patch "min_ttl 86401 (above 86400)" '{"soa":{"min_ttl":86401}}'
  patch "refresh 599 (below 600)" '{"soa":{"refresh":599}}'
  patch "retry 599 (below 600)" '{"soa":{"retry":599}}'
  patch "expire 86399 (below 86400)" '{"soa":{"expire":86399}}'
  patch "expire 2419201 (above 2419200)" '{"soa":{"expire":2419201}}'
  patch "ttl 299 (below 300)" '{"soa":{"ttl":299}}'
  patch "ttl 86401 (above 86400)" '{"soa":{"ttl":86401}}'
  patch "retry 30000 (above refresh 20000)" '{"soa":{"retry":30000}}'
  patch "a serial member (none documented)" '{"soa":{"serial":12345}}'
  patch "ns_ttl 3600 (the TTL of the apex NS set)" '{"ns_ttl":3600}'
  [ -n "$soa0" ] && patch "every SOA field as read first" "$(jq -cn --argjson s "$soa0" '{soa:$s}')"
  say ""; say "# apex NS: an NS record at the apex of the throwaway zone"
  req POST "/zones/$newzone/dns_records" "$(jq -cn --arg n "$apex" --arg c "ns-zw-$hex.$apex" '{type:"NS", name:$n, content:$c, ttl:3600}')"
  nid="$(jq -r 'if .success == true then .result.id // empty else empty end' <<<"$body" 2>/dev/null)"
  say "   NS at the apex of the throwaway zone: $status $(errs) $(jq -c ".result | $fields" <<<"$body" 2>/dev/null)"
  if [ -n "$nid" ]; then
    req GET "/zones/$newzone/dns_records?type=NS"
    say "   LISTED NS: $(jq -c "[.result[]? | $fields]" <<<"$body")"
    [ "$answers" = 1 ] && { sleep 15; ask NS; }
    req DELETE "/zones/$newzone/dns_records/$nid"
    say "   deleted: $status $(errs)"
  fi
  delete_zone
  if [ -z "$newzone" ]; then
    summary="apex: the throwaway zone was created, probed and deleted"
  else
    summary="apex: the throwaway zone was created and probed; deletion was not confirmed"
  fi
  ;;
esac
