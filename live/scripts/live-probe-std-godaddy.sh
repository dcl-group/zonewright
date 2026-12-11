#!/usr/bin/env bash
# Standard probes (TESTING_PROVIDERS.md, section 7). The maintainer runs these one at a time.
#   txt | forms | ttl | zone       P1–P4; only zone is read-only
#   soa-shape                     one read-only apex SOA request; only response shape is printed
#   replace                       same-target MX/SRV POST vs. PUT at one fresh owner
#   page make                     P5; keep 105 records for live_godaddy_read_only
#   page drop <ledger>             P5; recheck and remove the exact IDs in the printed ledger
#   rate [burst|sustain|resume]    P6, reads only; run last, respect Retry-After or RateLimit-Reset
# A rate refusal stops every request, including cleanup. Never use set -x with credentials.
set -euo pipefail
export LC_ALL=C
umask 077

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
submode="${2:-}"
die() { printf 'godaddy probe: %s\n' "$*" >&2; exit 2; }
case "$mode:$submode:$#" in
  txt::1|forms::1|ttl::1|zone::1|soa-shape::1|replace::1|page:make:2|page:drop:3|rate::1|rate:burst:2|rate:sustain:2|rate:resume:2) ;;
  *) die 'usage: txt|forms|ttl|zone|soa-shape|replace|page make|page drop <ledger>|rate [burst|sustain|resume]' ;;
esac
[ -f "$envfile" ] && [ "$(stat -c %a "$envfile")" = 600 ] || die 'live environment file must exist and be mode 600'

# Read only the fields this script needs; do not evaluate shell code from the file.
read_var() {
  local key="ZONEWRIGHT_LIVE_GODADDY_$1"
  local lines
  mapfile -t lines < <(grep -E "^$key='[^']*'\$" "$envfile")
  [ "${#lines[@]}" = 1 ] || die "set exactly one single-quoted $key line"
  local value="${lines[0]#*=\'}"
  printf '%s' "${value%\'}"
}
zone="$(read_var ZONE)"; zone="${zone%.}"; zone="${zone,,}"
token="$(read_var CREDENTIALS | jq -er '.api_token | strings | select(test("\\A[A-Za-z0-9._~+/-]+=*\\z"))' 2>/dev/null)" || die 'missing or malformed GoDaddy api_token'
[[ "$zone" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] && [ "${#zone}" -le 253 ] || die 'ZONE must be a DNS zone name in ASCII'
collection="/v3/domains/zones/$zone/dns-records"
origin='https://api.godaddy.com'

# This diagnostic bypasses the normal request logger and does not create probe labels,
# log files, or cleanup ledgers. Only fixed field names, types and counts can leave it.
if [ "$mode" = soa-shape ]; then
  result="$(printf 'header = "Authorization: Bearer %s"\n' "$token" \
    | curl -q -sS --max-time 30 --max-filesize 4194304 -K - -X GET -w '\n%{http_code}' \
      "$origin$collection?page=1&pageSize=100&name=%40&type=SOA" 2>/dev/null)" \
    || die 'SOA request did not complete'
  status="${result##*$'\n'}"
  [[ "$status" =~ ^[0-9]{3}$ ]] || die 'SOA request has no HTTP status'
  printf 'HTTP %s\n' "$status"
  [ "$status" = 200 ] || exit 1
  jq -cse '
    def fields($keys):
      . as $obj | {
        fields: ([$keys[] | select(. as $key | $obj | has($key))
                          | {key: ., value: ($obj[.] | type)}] | from_entries),
        fieldCount: length
      };
    def soaKeys: ["recordId", "name", "type", "data", "ttl"];
    select(length == 1) | .[0] | select(type == "object")
    | fields(["items", "links", "page", "pageSize", "totalPages", "totalItems", "totalCount"]) + {
        linkCount: (.links | if type == "array" then length else null end),
        nextLinkCount: (.links | if type == "array" then
          [.[] | objects | select(.rel == "next")] | length else null end),
        itemCount: (.items | if type == "array" then length else null end),
        apexSoaCount: (.items | if type == "array" then
          [.[] | objects | select(.name == "@" and .type == "SOA")] | length else null end),
        positiveTtlCount: (.items | if type == "array" then
          [.[] | objects | .ttl | numbers | select(. > 0 and . <= 2147483647)] | length
          else null end),
        items: (.items | if type == "array" then map(
          if type == "object" then fields(soaKeys) + {
            dataLength: (.data | if type == "string" then length else null end)
          } else {type: type} end
        ) else null end)
      }
  ' <<<"${result%$'\n'*}" 2>/dev/null || die 'SOA response was not a JSON object'
  exit
fi

prefix="$(read_var PREFIX)"
[[ "$prefix" =~ ^zw([a-z0-9-]{0,29}[a-z0-9])?$ ]] || die 'PREFIX must be a DNS label starting with zw'
dns_timeout="${PROBE_DNS_TIMEOUT:-600}"
[[ "$dns_timeout" =~ ^[0-9]{1,4}$ ]] || die 'PROBE_DNS_TIMEOUT must be seconds'
dns_timeout=$((10#$dns_timeout))

mkdir -p "$logdir"
work="$(mktemp -d)"
headers="$work/headers"
label="$prefix-gdp-$(openssl rand -hex 8)"
[[ "$label" =~ ^$prefix-gdp-[0-9a-f]{16}$ ]] || die 'could not generate a probe label'
log="$(mktemp "$logdir/$(date -u +%Y%m%dT%H%M%SZ)-godaddy-$mode.XXXXXX.log")"
ledger="${log%.log}.ids"
status=000 body='' rate_refused=0 keep=0 attempted=0
page_sent=0
replace_unverified=0
ids=() owners=() types=()

# Even a response that echoes the Authorization header must not reach logs unredacted.
say() { local text="$*"; printf '%s\n' "${text//"$token"/<api_token>}" | tee -a "$log"; }
req() {
  [ "$rate_refused" = 0 ] || return 1
  # Page setup and removal can each issue hundreds of requests. Pace every request
  # after the first, including recovery reads, ledger checks, and cleanup deletes.
  if [ "$mode" = page ]; then
    if [ "$page_sent" = 1 ]; then sleep 1 || return 1; fi
    page_sent=1
  fi
  local method="$1" path="$2" result
  local args=(-q -sS --max-time 30 --max-filesize 4194304 -D "$headers" -K - -X "$method" -w '\n%{http_code}')
  [ "$#" = 2 ] || args+=(-H 'Content-Type: application/json' --data-binary "$3")
  : >"$headers"
  if result="$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl "${args[@]}" "$origin$path" 2>&1)"; then
    status="${result##*$'\n'}"
    body="${result%$'\n'*}"
  else
    status=000
    body="$result"
    # curl can receive the status before failing to finish reading the response.
    # A recorded refusal forbids reconciliation and cleanup just like a complete 429.
    if grep -Eq '^HTTP/[0-9.]+[[:blank:]]+429([[:space:]]|$)' "$headers"; then status=429; fi
  fi
  if [ "$status" = 429 ]; then rate_refused=1; fi
  say "$method $path: $status"
  if [ -n "$body" ]; then say "$body"; fi
  if [ "$status" = 429 ]; then
    say "$(grep -Ei '^(retry-after|ratelimit-[a-z-]+):' "$headers" || true)"
    say 'RATE REFUSED: no more requests, including cleanup; wait before resuming manually'
  fi
}

# Never use URLs returned in `links` or `Location` as request targets. Page numbers, names and
# IDs used in paths are constructed locally; record identifiers must be a single safe segment.
filtered() { req GET "$collection?name=$1&type=$2&page=1&pageSize=2"; }
items() {
  [ "$status" = 200 ] && jq -se '
    length == 1 and (.[0] | type == "object" and (.items | type) == "array"
      and (.links | type) == "array" and all(.links[]; (.rel | type) == "string" and .rel != "next")
      and ((.totalPages // 1) <= 1))
  ' <<<"$body" >/dev/null 2>&1
}
valid_id() { [[ "$1" =~ ^[A-Za-z0-9_-]+$ && ${#1} -le 200 && "$1" != *"$token"* ]]; }
owned_name() { [[ "$1" =~ ^([A-Za-z0-9_*-]+\.)*$label$ && ${#1} -le 253 ]]; }
record_id() {
  jq -er --arg name "$1" --arg type "$2" '
    select(.name == $name and .type == $type) | .recordId | strings
  ' 2>/dev/null
}
remember() {
  valid_id "$1" || return 1
  local id
  for id in "${ids[@]}"; do
    [ "$id" != "$1" ] || return 1
  done
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$ledger"
  ids+=("$1"); owners+=("$2"); types+=("$3")
}

# POST is attempted once. An ambiguous response authorizes deletion only if an exact read of
# the previously empty owner/type identifies the one submitted value with a stable record ID.
create() {
  local name="$1" type="$2" data="$3" fields="$4" id='' payload
  owned_name "$name" || die "refusing an owner outside $label"
  payload="$(jq -cn --arg name "$name" --arg type "$type" --arg data "$data" --argjson fields "$fields" \
    '{name:$name,type:$type,data:$data} + $fields')"
  filtered "$name" "$type"
  if ! items || ! jq -e '.items == []' <<<"$body" >/dev/null; then
    die "cannot confirm an empty owner/type: $name $type"
  fi
  attempted=$((attempted + 1))
  say "writes at $name.$zone $type"
  req POST "$collection" "$payload"
  case "$status" in
    201)
      id="$(record_id "$name" "$type" <<<"$body" || true)"
      if valid_id "$id" && remember "$id" "$name" "$type"; then return; fi
      ;;
    429) return 1 ;;
    000|5??) ;;
    4??) return 0 ;; # Its refusal is the observation, not an instruction to retry.
  esac
  say "NOTE: uncertain create of $name.$zone $type; not replaying POST"
  filtered "$name" "$type"
  items || die "could not reconcile $name.$zone $type; inspect the announced owner manually"
  if jq -e '.items == []' <<<"$body" >/dev/null; then return 1; fi
  id="$(jq -ec --argjson sent "$payload" '
      select(.items | length == 1) | .items[0]
      | select(. as $record | $sent | to_entries | all(.[]; . as $field | $record[$field.key] == $field.value))
    ' <<<"$body" 2>/dev/null \
    | record_id "$name" "$type" || true)"
  remember "$id" "$name" "$type" || die "create outcome not confirmed; inspect $name.$zone $type manually"
}

cleanup() {
  local exit_code="$?" i id remaining=0
  if [ "$keep" = 0 ]; then
    for i in "${!ids[@]}"; do
      id="${ids[i]}"
      if [ "$rate_refused" = 1 ]; then
        say "CLEANUP NOT SENT: ${owners[i]}.$zone ${types[i]} ($id)"
        remaining=$((remaining + 1)); continue
      fi
      req DELETE "$collection/$id"
      if [ "$status" != 204 ] && [ "$status" != 404 ]; then
        say "CLEANUP FAILED: ${owners[i]}.$zone ${types[i]} ($id)"
        remaining=$((remaining + 1))
      fi
    done
  fi
  if [ "$mode" = replace ] && [ "$rate_refused" = 0 ] && [ "$attempted" -gt 0 ]; then
    req GET "$collection?name=$label&page=1&pageSize=4"
    if items && jq -e '.items == []' <<<"$body" >/dev/null; then
      replace_unverified=0
      say 'replace cleanup verified: generated owner empty'
    else
      say "CLEANUP NOT VERIFIED: inspect the generated owner in $ledger"
    fi
  fi
  rm -rf "$work"
  if [ "$keep" = validating ]; then
    say "No deletions authorized; original ledger retained: $source_ledger"
  fi
  if [ "$replace_unverified" = 1 ]; then
    say "Keep this ledger for manual verification: $ledger"
  elif [ "$keep" = 1 ] || [ "$remaining" -gt 0 ]; then
    say "Drop exact IDs later: $0 page drop $ledger"
  else
    rm -f -- "$ledger"
  fi
  say "summary: $mode ${submode:-}: $attempted create attempts, ${#ids[@]} IDs tracked, $remaining cleanup failures; log $log"
  if [ "$remaining" -gt 0 ] || [ "$rate_refused" = 1 ] || [ "$replace_unverified" = 1 ]; then exit 1; fi
  exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
say "# GoDaddy $mode ${submode:-}, zone $zone, probe label $label"
printf '%s\t%s\n' "$zone" "$label" >"$ledger"

served() {
  local name="$1" type="$2" ns now answer start limit nss
  [ "$rate_refused" = 0 ] || return 1
  nss="$(dig +short NS "$zone." @1.1.1.1)"
  [ -n "$nss" ] || die 'no authoritative name servers found'
  start="$(date +%s)"; limit=$((start + dns_timeout))
  for ns in $nss; do
    while :; do
      answer="$(dig +norecurse +noall +answer +authority +time=2 +tries=1 "$type" "$name.$zone." "@$ns")"
      now="$(date +%s)"
      # An authority section with only SOA is a negative answer, not the created record.
      if grep -Eq "[[:space:]]IN[[:space:]]+${type}[[:space:]]" <<<"$answer"; then
        say "served by $ns after $((now - start))s: $answer"
        break
      fi
      if [ "$now" -ge "$limit" ]; then say "not served by $ns: $answer"; break; fi
      sleep 4
    done
  done
}

try_record() {
  local name="$1" type="$2" before="${#ids[@]}"
  create "$@"
  if [ "${#ids[@]}" -gt "$before" ]; then
    filtered "$name" "$type"
    items || die "cannot read back $name $type"
    if [[ "$name" == '*.'* ]]; then name="wildcard-answer.${name#*.}"; fi
    if [ "$type" = SRV ]; then name="_svc._tcp.$name"; fi
    served "$name" "$type"
  fi
}

try_replace() {
  local type="$1" data="$2" before="$3" after="$4" count="${#ids[@]}" id added payload
  create "$label" "$type" "$data" "$before"
  [ "${#ids[@]}" -eq "$((count + 1))" ] || die "$type initial POST did not return a stable ID"
  id="${ids[count]}"
  payload="$(jq -cn --arg name "$label" --arg type "$type" --arg data "$data" --argjson fields "$after" \
    '{name:$name,type:$type,data:$data} + $fields')"
  attempted=$((attempted + 1))
  req POST "$collection" "$payload"
  say "replace $type: same-target POST HTTP $status"
  case "$status" in
    429) return 1 ;;
    422) ;;
    4??) die "$type same-target POST had an unexpected refusal" ;;
    *)
      # Never replay a POST. Verify any second ID before authorizing its deletion.
      added="$(record_id "$label" "$type" <<<"$body" || true)"
      if [ "$status" = 201 ] && valid_id "$added" && remember "$added" "$label" "$type"; then
        return
      fi
      filtered "$label" "$type"
      items || die "$type same-target POST outcome uncertain"
      added="$(jq -er --arg old "$id" --argjson sent "$payload" '
        [.items[] | select(.recordId != $old)
          | select(. as $row | $sent | to_entries | all(.[]; . as $field | $row[$field.key] == $field.value))]
        | select(length == 1) | .[0].recordId | strings
      ' <<<"$body" 2>/dev/null || true)"
      remember "$added" "$label" "$type" || die "$type same-target POST outcome uncertain"
      die "$type same-target POST required reconciliation; not testing PUT"
      ;;
  esac

  req PUT "$collection/$id" "$payload"
  say "replace $type: same-target PUT HTTP $status"
  case "$status" in
    429) return 1 ;;
    200) [ "$(record_id "$label" "$type" <<<"$body" || true)" = "$id" ] || die "$type PUT returned a different ID" ;;
    *) die "$type PUT was not accepted; not replaying it" ;;
  esac
  filtered "$label" "$type"
  items && jq -e --arg id "$id" --argjson sent "$payload" '
    .items | length == 1 and (.[0] | .recordId == $id
      and (. as $row | $sent | to_entries | all(.[]; . as $field | $row[$field.key] == $field.value)))
  ' <<<"$body" >/dev/null || die "$type replacement did not read back by its original ID"
  say "replace $type: requested fields verified under original ID"
}

case "$mode" in
  replace)
    req GET "$collection?name=$label&page=1&pageSize=4"
    items && jq -e '.items == []' <<<"$body" >/dev/null || die 'cannot confirm the generated owner is empty'
    replace_unverified=1
    try_replace MX 'mx.example.net.' '{"ttl":600,"priority":10}' '{"ttl":600,"priority":15}'
    try_replace SRV 'svc.example.net.' \
      '{"ttl":600,"priority":10,"weight":5,"port":8443,"service":"_svc","protocol":"_tcp"}' \
      '{"ttl":600,"priority":10,"weight":5,"port":9443,"service":"_svc","protocol":"_tcp"}'
    ;;
  txt)
    long="$(printf '%0255d' 0)"
    texts=('plain' 'has space' 'two  spaces' ' leading' 'trailing ' 'a;b' 'a"b' 'a"' '"a"' 'a\b' 'a\065' 'café' $'a\tb' "$long" "${long}z" '"a" "b"' '')
    for i in "${!texts[@]}"; do try_record "txt-$i.$label" TXT "${texts[i]}" '{"ttl":600}'; done
    ;;
  forms)
    try_record "$label" A '192.0.2.10' '{"ttl":600}'
    try_record "*.$label" AAAA '2001:db8::10' '{"ttl":600}'
    for target in 'ns.example.net.' "$label.$zone." "$zone."; do
      case "$target" in
        "ns.example.net.") suffix=outside ;;
        "$zone.") suffix=apex ;;
        *) suffix=inside ;;
      esac
      try_record "alias-$suffix.deep.$label" CNAME "$target" '{"ttl":600}'
      try_record "mx-$suffix.$label" MX "$target" '{"ttl":600,"priority":10}'
      try_record "ns-$suffix.$label" NS "$target" '{"ttl":600}'
      try_record "srv-$suffix.$label" SRV "$target" \
        '{"ttl":600,"priority":10,"weight":10,"port":443,"service":"_svc","protocol":"_tcp"}'
    done
    ;;
  ttl)
    for seconds in none 0 1 599 600 86400 86401; do
      fields='{}'; [ "$seconds" = none ] || fields="{\"ttl\":$seconds}"
      if [ "$seconds" = 600 ]; then
        try_record "ttl-$seconds.$label" A '192.0.2.20' "$fields"
      else
        before="${#ids[@]}"
        create "ttl-$seconds.$label" A '192.0.2.20' "$fields"
        if [ "${#ids[@]}" -gt "$before" ]; then
          filtered "ttl-$seconds.$label" A
          items || die "cannot read back TTL $seconds"
        fi
      fi
    done
    ;;
  zone)
    req GET "/v3/domains/zones/$label.invalid/dns-records?page=1&pageSize=1"
    ;;
  page)
    if [ "$submode" = make ]; then
      for ((i=1; i<=105; i++)); do create "page-$i.$label" TXT "zw-page-$i" '{"ttl":600}'; done
      [ "${#ids[@]}" = 105 ] || die 'did not obtain all 105 stable IDs'
      keep=1
      say 'Run live_godaddy_read_only before page drop. Compare the record count with the baseline.'
    else
      source_ledger="$3"
      [ -f "$source_ledger" ] && [ "$(stat -c %a "$source_ledger")" = 600 ] || die 'ledger must be a mode-600 file made by this probe'
      keep=validating
      {
        IFS=$'\t' read -r ledger_zone label extra
        [ "$ledger_zone" = "$zone" ] && [[ "$label" =~ ^$prefix-gdp-[0-9a-f]{16}$ ]] && [ -z "$extra" ] || die 'ledger zone or probe label does not match'
        printf '%s\t%s\n' "$zone" "$label" >"$ledger"
        while IFS=$'\t' read -r id name type extra; do
          valid_id "$id" && owned_name "$name" && [[ "$type" =~ ^(A|AAAA|CNAME|MX|NS|SRV|TXT)$ ]] && [ -z "$extra" ] || die 'ledger contains an invalid entry'
          filtered "$name" "$type"
          items || die "cannot safely verify ledger entry for $name $type"
          if jq -e '.items == []' <<<"$body" >/dev/null; then continue; fi
          found="$(jq -ec --arg id "$id" 'select(.items | length == 1) | .items[0] | select(.recordId == $id)' \
            <<<"$body" | record_id "$name" "$type" || true)"
          [ "$found" = "$id" ] || die "ledger ID does not match the record at $name $type"
          remember "$id" "$name" "$type" || die 'duplicate ledger ID'
        done
      } <"$source_ledger"
      keep=0
    fi
    ;;
  rate)
    cap=300
    case "$submode" in sustain) cap=100 ;; resume) cap=1 ;; esac
    start="$(date +%s)"
    for ((i=1; i<=cap; i++)); do
      req GET "$collection?page=1&pageSize=1"
      [ "$status" = 200 ] || break
      if [ "$submode" = sustain ] && [ "$i" -lt "$cap" ]; then sleep 1; fi
    done
    say "rate: $((i > cap ? cap : i)) reads in $(($(date +%s) - start))s, last status $status"
    [ "$status" = 200 ]
    ;;
esac
