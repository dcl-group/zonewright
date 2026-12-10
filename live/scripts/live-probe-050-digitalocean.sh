#!/usr/bin/env bash
# Probes of release 0.5.0 for DigitalOcean: the apex probe P7 of TESTING_PROVIDERS.md section 14
# (design item 47), by plain requests whose answer bodies are kept in the log (the crate never logs
# a body).
#
# Run by the maintainer only, one mode at a time.
#
#   live/scripts/live-probe-050-digitalocean.sh apex     P7 in a throwaway domain that no parent
#                                                  delegates (ZONEWRIGHT_LIVE_DIGITALOCEAN_APEX_ZONE,
#                                                  or `<prefix>-p050-<hex>.com` when unset; refused
#                                                  when it equals, contains or lies within the test
#                                                  zone, when the public DNS delegates it, or when the
#                                                  account holds a domain of that name already): created;
#                                                  its records, zone file and the answers of the
#                                                  assigned servers read; the SOA record's TTL changed
#                                                  by PUT and by PATCH, its data and a delete tried,
#                                                  each read back and served; an NS record added at
#                                                  the apex, one of the provider's NS records deleted
#                                                  and created again; then the domain deleted and
#                                                  read again
#   live/scripts/live-probe-050-digitalocean.sh cleanup  deletes every domain of the account named
#                                                  exactly `<prefix>-p050-<8 hex digits>.com` (the
#                                                  test zone is not written by this script)
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS,
# _ZONE, _PREFIX, and optionally _APEX_ZONE. A throwaway domain this run created is deleted at exit
# whatever happened, and one whose create got no answer is read by its exact name and deleted when
# found (`MAY EXIST` in the log when the read cannot tell). After a rate refusal (429) nothing more
# is sent, not even the cleanup: the log lists what is left for removal by hand. The token goes to
# curl as a header on standard input only, and every line written passes `mask`.
#
# Never add `set -x` here: it would print the token.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
case "$mode" in apex | cleanup) ;; *) sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
die() { echo "probe: $*" >&2; exit 2; }
[ "$(stat -c %a "$envfile")" = 600 ] || die "env file must be mode 600"
eval "$(grep -E "^ZONEWRIGHT_LIVE_DIGITALOCEAN_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="${ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE:?ZONEWRIGHT_LIVE_DIGITALOCEAN_ZONE is not set}"
zone="${zone%.}"
prefix="${ZONEWRIGHT_LIVE_DIGITALOCEAN_PREFIX:-}"
[[ "$prefix" =~ ^zw[a-z0-9-]{0,30}$ ]] || die "ZONEWRIGHT_LIVE_DIGITALOCEAN_PREFIX must be one label that begins with zw"
api="https://api.digitalocean.com/v2"
mkdir -p "$logdir"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-digitalocean-probe-050-$mode.log"
hex="$(openssl rand -hex 4)"

mask() {
  jq -Rr '($ENV.ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS|fromjson).api_token as $t
    | if ($t|length) > 0 then split($t) | join("<api_token>") else . end'
}
say() { printf '%s\n' "$*" | mask | tee -a "$log"; }
hdr() { jq -rn '"Authorization: Bearer " + ($ENV.ZONEWRIGHT_LIVE_DIGITALOCEAN_CREDENTIALS|fromjson).api_token'; }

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

# req <method> <path> [JSON body]: sets $status and $body, and logs both. After a rate refusal it
# sends nothing: the run ends there, or, inside the exit cleanup, the call returns 1 with $status
# empty.
req() {
  local out
  if rate_refused; then status=""; body=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
  if [ $# -ge 3 ]; then
    out="$(hdr | curl -sS --max-time 40 -H @- -H 'Content-Type: application/json' -X "$1" \
      -d "$3" -w '\n%{http_code}' "$api$2" 2>&1)"
  else
    out="$(hdr | curl -sS --max-time 40 -H @- -X "$1" -w '\n%{http_code}' "$api$2" 2>&1)"
  fi
  status="$(tail -n1 <<<"$out")"
  body="$(sed '$d' <<<"$out")"
  say "   $1 $2${3:+ body $3}"
  say "      -> $status $(jq -c . <<<"$body" 2>/dev/null | cut -c1-2500)"
  if [ "$status" = 429 ]; then refuse; [ "$exiting" = 1 ] || exit 3; return 1; fi
  sleep 0.3
}

say "# digitalocean probe 0.5.0 $mode, $(date -u +%FT%TZ)"
newzone=""      # the name of a throwaway domain this run created, until it is deleted
newname=""      # the name of the throwaway domain, set before the create
zone_pending=0  # 1 while a create of $newname may have been applied and nothing says whether
summary="$mode: did not finish"
delete_domain() {
  say ""; say "# P7b: delete the throwaway domain $newzone"
  req DELETE "/domains/$newzone" || return 0
  req GET "/domains/$newzone" || return 0
  [ "$status" = 404 ] && newzone=""
}
# lookup_domain: after a create of $newname that got no clear answer, the domain read by that exact
# name. Found (200 and the same name): it goes to $newzone. 404: nothing was created. Anything
# else: the domain may exist, and $zone_pending stays set.
lookup_domain() {
  say ""; say "# the create of $newname got no clear answer: the domain read by its exact name"
  req GET "/domains/$newname" || return 0
  case "$status" in
    200) [ "$(jq -r '.domain.name // empty' <<<"$body" 2>/dev/null)" = "$newname" ] && { newzone="$newname"; zone_pending=0; } ;;
    404) say "   no domain of that name: the create was not applied"; zone_pending=0 ;;
  esac
}
cleanup() {
  exiting=1
  local leftover=""
  if ! rate_refused && [ -z "$newzone" ] && [ "$zone_pending" = 1 ]; then lookup_domain; fi
  if ! rate_refused && [ -n "$newzone" ]; then delete_domain; fi
  if rate_refused; then
    say ""; say "# STOPPED BY A RATE REFUSAL: nothing more is sent; remove by hand once the refusal has ended:"
    [ -z "$newzone" ] || say "   LEFT: the throwaway domain $newzone (its records go with it)"
    [ "$mode" != cleanup ] || summary="cleanup: stopped after ${z:-0} domains deleted; run it again once the refusal has ended${listing_note:-}"
    leftover="; stopped by a rate refusal; left for removal by hand: ${newzone:+the throwaway domain $newzone}"
    [ -n "$newzone" ] || leftover+="nothing listed"
  elif [ -n "$newzone" ]; then
    leftover="; THE THROWAWAY DOMAIN $newzone WAS NOT DELETED"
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
  # is literal outside brackets. A name matches only with the exact form of a probe run.
  say "# cleanup mode: domains named exactly $prefix-p050-<8 hex digits>.com"
  listing_note="; domain listing failed; no domains deleted"
  # DigitalOcean's client follows the presence of links.pages.next, fetches numbered pages
  # from its own endpoint, and stops at 1000 pages. Validate the entire inventory before any
  # delete. A stated meta.total must agree across pages and with the number of unique domains.
  list_cleanup_domains() {
    local page=1 path="/domains?per_page=200" total="" received=0 reply page_total next name key
    local -a domains
    local -A seen=()
    names=()
    while :; do
      req GET "$path" || return 1
      [ "$status" = 200 ] || return 1
      reply="$(jq -cse '
        def valid_label: length <= 63 and test("\\A[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?\\z");
        def valid_name: type == "object" and (.name | type == "string" and
          (rtrimstr(".") | length > 0 and length <= 253 and (split(".") | all(.[]; valid_label))));
        def valid_total: type == "number" and . >= 0 and . <= 200000 and . == floor;
        select(length == 1) | .[0] | objects
        | select(.domains | type == "array" and length <= 200 and all(.[]; valid_name))
        | select(if has("links") then .links | type == "object" else true end)
        | select(if (.links // {} | has("pages")) then .links.pages | type == "object" else true end)
        | select(.links.pages.next | . == null or (type == "string" and length > 0))
        | select(if has("meta") then .meta | type == "object" else true end)
        | select(if (.meta // {} | has("total")) then .meta.total | valid_total else true end)
        | {names: [.domains[].name], total: .meta.total, next: (.links.pages.next != null)}
      ' <<<"$body" 2>/dev/null)" || return 1
      page_total="$(jq -r '.total' <<<"$reply")" || return 1
      next="$(jq -r '.next' <<<"$reply")" || return 1
      mapfile -t domains < <(jq -r '.names[]' <<<"$reply")
      if [ "$page_total" != null ]; then
        [ -z "$total" ] || [ "$total" = "$page_total" ] || return 1
        total="$page_total"
      fi
      if [ "$page" -gt 1 ] || [ "$next" = true ]; then
        [ "${#domains[@]}" -gt 0 ] || return 1
      fi
      for name in "${domains[@]}"; do
        key="${name%.}"
        key="${key,,}"
        if [ -n "${seen[$key]+found}" ]; then return 1; fi
        seen["$key"]=1
        if [[ "$name" =~ ^$prefix-p050-[0-9a-f]{8}\.com$ ]]; then names+=("$name"); fi
      done
      received=$((received + ${#domains[@]}))
      if [ "$next" = false ]; then
        [ -z "$total" ] || [ "$received" -eq "$total" ] || return 1
        return 0
      fi
      [ -z "$total" ] || [ "$received" -lt "$total" ] || return 1
      [ "$page" -lt 1000 ] || return 1
      page=$((page + 1))
      path="/domains?per_page=200&page=$page"
    done
  }
  if ! list_cleanup_domains; then
    summary="cleanup: domain listing failed; no domains deleted"
    exit 1
  fi
  listing_note=""
  z=0; unconfirmed=0
  for name in "${names[@]}"; do
    req DELETE "/domains/$name"
    case "$status" in
      204) z=$((z + 1)) ;;
      404) ;; # Already absent.
      *) unconfirmed=$((unconfirmed + 1)) ;;
    esac
  done
  summary="cleanup: $z domains deleted"
  if [ "$unconfirmed" -gt 0 ]; then
    summary+="; $unconfirmed domain deletions unconfirmed"
    exit 1
  fi
  ;;
apex)
  apex="${ZONEWRIGHT_LIVE_DIGITALOCEAN_APEX_ZONE:-$prefix-p050-$hex.com}"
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

  # A create whose answer is lost is settled by a read of the name at exit; a domain of that name
  # there before the create would be taken for this run's.
  say ""; say "# P7a: no domain named $apex in the account yet"
  req GET "/domains/$apex"
  [ "$status" = 404 ] || die "a domain named $apex is in the account already, or the read failed ($status): refused"

  say ""; say "# P7a: create the domain $apex"
  newname="$apex"; zone_pending=1
  req POST "/domains" "$(jq -cn --arg n "$apex" '{name:$n}')"
  # A 4xx answer created nothing; any other answer that is not a success (none, a timeout, a 5xx)
  # leaves the domain to the read at exit.
  case "$status" in
    200 | 201) newzone="$apex"; zone_pending=0 ;;
    4[0-9][0-9]) zone_pending=0; summary="apex: the domain was not created: $status"; exit 0 ;;
    *) summary="apex: the create got no clear answer ($status)"; exit 0 ;;
  esac
  sleep 5
  req GET "/domains/$apex"
  say "   ZONE FILE: $(jq -r '.domain.zone_file // empty' <<<"$body" | tr '\n' '|' | tr -s ' \t' ' ')"
  records() { req GET "/domains/$apex/records?per_page=200"; }
  records
  rec0="$body"
  mapfile -t assigned < <(jq -r '.domain_records[]? | select(.type == "NS" and .name == "@") | .data' <<<"$rec0" | sed 's/\.$//' | sort)
  say "   the apex NS records (assigned servers): ${assigned[*]}"
  ask() { # <type>: every assigned server directly, without recursion
    local ns
    for ns in "${assigned[@]}"; do
      say "   ASKED $ns $1: $(dig +norec +noall +comments +answer +tries=2 +time=3 "$1" "$apex." "@$ns" 2>&1 \
        | grep -E 'status:|flags:|IN' | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-500)"
    done
  }
  sleep 15
  say ""; say "# the assigned servers, asked for the domain before any change"
  ask SOA
  ask NS
  answers=0
  [ -n "$(dig +norec +short +tries=2 +time=3 SOA "$apex." "@${assigned[0]:-ns1.digitalocean.com}" 2>/dev/null)" ] && answers=1
  say "   the assigned servers answer for the undelegated domain: $([ "$answers" = 1 ] && echo yes || echo no)"
  soa="$(jq -r '.domain_records[]? | select(.type == "SOA") | .id' <<<"$rec0" | head -1)"
  say "   the SOA record: $(jq -c '.domain_records[]? | select(.type == "SOA")' <<<"$rec0")"
  after() { # what the record, the zone file and the servers say after a step
    req GET "/domains/$apex/records/$soa"
    req GET "/domains/$apex"
    say "   ZONE FILE SOA: $(jq -r '.domain.zone_file // empty' <<<"$body" | grep -iE 'SOA' | tr -s ' \t' ' ')"
    [ "$answers" = 1 ] && { sleep 15; ask SOA; }
  }
  if [ -n "$soa" ]; then
    say ""; say "# SOA: PUT with ttl 3600"
    req PUT "/domains/$apex/records/$soa" '{"type":"SOA","ttl":3600}'
    after
    say ""; say "# SOA: PATCH with ttl 7200"
    req PATCH "/domains/$apex/records/$soa" '{"ttl":7200}'
    after
    say ""; say "# SOA: PATCH with ttl 30 (the smallest TTL of a record)"
    req PATCH "/domains/$apex/records/$soa" '{"ttl":30}'
    after
    say ""; say "# SOA: PATCH of data 3600"
    req PATCH "/domains/$apex/records/$soa" '{"data":"3600"}'
    after
    say ""; say "# SOA: PATCH of data as a whole SOA text"
    req PATCH "/domains/$apex/records/$soa" "$(jq -cn --arg d "ns1.digitalocean.com. zw-$hex.$apex. 1 10800 3600 604800 3600" '{data:$d}')"
    after
    say ""; say "# SOA: DELETE"
    req DELETE "/domains/$apex/records/$soa"
    after
    say ""; say "# SOA: PATCH back to ttl 1800"
    req PATCH "/domains/$apex/records/$soa" '{"ttl":1800}'
    after
  fi
  say ""; say "# who moves the serial: an A record created below the apex"
  req POST "/domains/$apex/records" "$(jq -cn --arg n "zw-$hex" '{type:"A", name:$n, data:"192.0.2.1", ttl:30}')"
  after

  say ""; say "# apex NS: an NS record added at @"
  req POST "/domains/$apex/records" "$(jq -cn --arg d "ns-zw-$hex.$apex." '{type:"NS", name:"@", data:$d, ttl:1800}')"
  added="$(jq -r '.domain_record.id // empty' <<<"$body")"
  records
  say "   APEX NS LISTED: $(jq -c '[.domain_records[]? | select(.type == "NS" and .name == "@") | {id, data, ttl}]' <<<"$body")"
  [ "$answers" = 1 ] && { sleep 15; ask NS; }
  if [ -n "$added" ]; then
    req DELETE "/domains/$apex/records/$added"
  fi
  say ""; say "# apex NS: one of the provider's NS records deleted, then created again"
  last="$(jq -c '[.domain_records[]? | select(.type == "NS" and .name == "@")] | sort_by(.data) | last' <<<"$rec0")"
  lid="$(jq -r '.id // empty' <<<"$last")"
  if [ -n "$lid" ]; then
    req DELETE "/domains/$apex/records/$lid"
    records
    say "   APEX NS LISTED: $(jq -c '[.domain_records[]? | select(.type == "NS" and .name == "@") | {id, data, ttl}]' <<<"$body")"
    [ "$answers" = 1 ] && { sleep 15; ask NS; }
    req POST "/domains/$apex/records" "$(jq -c '{type, name, data: (.data | if endswith(".") then . else . + "." end), ttl}' <<<"$last")"
    records
    say "   APEX NS LISTED: $(jq -c '[.domain_records[]? | select(.type == "NS" and .name == "@") | {id, data, ttl}]' <<<"$body")"
  fi
  delete_domain
  summary="apex: the throwaway domain was created, probed and $([ -z "$newzone" ] && echo deleted || echo NOT deleted)"
  ;;
esac
