#!/usr/bin/env bash
# Probes of release 0.5.0 for Yandex Cloud: the kept TXT forms of design item 45 and the apex probe
# P7 of TESTING_PROVIDERS.md section 14 (design item 47), by plain requests whose answer bodies are
# kept in the log (the crate never logs a body).
#
# Run by the maintainer only, one mode at a time.
#
#   live/scripts/live-probe-050-yandex_cloud.sh kept     the kept TXT forms not yet observed, each a
#                                                  record set of its own under the label: `"a" "" "b"`,
#                                                  a quoted string of 255 and one of 256, and `"ab"`
#                                                  with `"a" "b"` in one `data` list; created (or the
#                                                  refusal), read, listed, and the strings every name
#                                                  server serves
#   live/scripts/live-probe-050-yandex_cloud.sh apex     P7 in a throwaway public zone that no parent
#                                                  delegates (ZONEWRIGHT_LIVE_YANDEX_CLOUD_APEX_ZONE, or
#                                                  `<prefix>-p050-<hex>.com` when unset; refused when it
#                                                  equals, contains or lies within the test zone, or when
#                                                  the public DNS delegates it or the folder already
#                                                  contains that DNS name): created; its SOA and
#                                                  apex NS read and asked at the assigned servers; each
#                                                  SOA field changed by `updateRecordSets` (the SOA as
#                                                  read deleted, the new one added) and read back; the
#                                                  same through `upsertRecordSets`; a second SOA added;
#                                                  a record written below the apex (who moves the
#                                                  serial); the apex NS set widened by one target, set
#                                                  without the provider's servers, and put back; then
#                                                  the zone deleted and read by its old identifier
#   live/scripts/live-probe-050-yandex_cloud.sh cleanup  deletes every record set of the test zone whose
#                                                  name holds, as one whole label, exactly
#                                                  `<prefix>-p050-<8 hex digits>`, and every zone of
#                                                  the folder with the DNS name exactly
#                                                  `<prefix>-p050-<8 hex digits>.com.` and the resource
#                                                  name `zw-p050-<the same 8 hex digits>`
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_YANDEX_CLOUD_SETTINGS,
# _CREDENTIALS, _ZONE, _PREFIX, and optionally _APEX_ZONE. In the test zone every name is below one
# label `<prefix>-p050-<8 hex digits>`, never at the zone itself; everything below the label is
# deleted at exit (a failed listing of the label names every record set the run tried as `MAY
# EXIST`, never reads as nothing), and a throwaway zone this run created is deleted at exit
# whatever happened; one whose create got no answer is looked up in the folder's listing by its
# DNS name and resource name. Before use, the zone is read by ID to confirm both names, the folder,
# public visibility and this run's marker in the description (`MAY EXIST` in the log when ownership
# is uncertain). The exit cleanup sends to the DNS API's host even when it
# interrupts the polling of an operation, and a throwaway zone is gone only on a 404 for its old
# identifier: otherwise the log names it as `LEFT`. After a rate refusal (429 without a quota
# detail) nothing more is sent, not even the cleanup: the log lists what is left for removal by
# hand. The log (in $ZW_LIVE_LOGS, default
# live-logs/) holds zone names and provider answers, never the key, a JWT or the IAM token.
#
# Never add `set -x` here: it would print the credentials.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
case "$mode" in kept | apex | cleanup) ;; *) sed -n '2,33p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac

die() { echo "probe: $*" >&2; exit 2; }
[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_YANDEX_CLOUD_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_YANDEX_CLOUD_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines
prefix="${ZONEWRIGHT_LIVE_YANDEX_CLOUD_PREFIX:-}"
[[ "$prefix" =~ ^zw[a-z0-9-]{0,30}$ ]] || die "ZONEWRIGHT_LIVE_YANDEX_CLOUD_PREFIX must be one label that begins with zw"

mkdir -p "$logdir"
hex="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
[[ "$hex" =~ ^[0-9a-f]{8}$ ]] || die "could not generate the probe label"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-yandex_cloud-probe-050-$mode.log"
say() { echo "$*" | tee -a "$log"; }

S="$ZONEWRIGHT_LIVE_YANDEX_CLOUD_SETTINGS"
jq -e '[keys[]|select(test("_url$"))]|length==0' <<<"$S" >/dev/null \
  || die "the settings override an endpoint URL; the probe sends credentials only to the provider's own endpoints"
folder="$(jq -r '.folder_id // empty' <<<"$S")"
[ -n "$folder" ] || die "the probe needs folder_id in the settings"
dnsbase="https://dns.api.cloud.yandex.net/dns/v1"
iam="https://iam.api.cloud.yandex.net/iam/v1/tokens"
opbase="https://operation.api.cloud.yandex.net/operations"
host=""   # empty: `req` sends to $dnsbase; only a function's local `host` changes that (see `req`)
zone="${ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE%.}"
L="$prefix-p050-$hex"
say "# yandex_cloud probe 0.5.0 $mode, zone $zone, label $L, $(date -u +%FT%TZ)"

# The private key goes to a private file for openssl; it and every JWT and token stay out of the
# log, and the file is removed at exit.
rundir="${XDG_RUNTIME_DIR:-/tmp}"
keyfile="$(mktemp "$rundir/zwprobe.XXXXXX")"; chmod 600 "$keyfile"
remove_secrets() { rm -f "$keyfile"; }
trap remove_secrets EXIT
key_field() { jq -r "(.authorized_key | if type==\"string\" then fromjson else . end).$1" <<<"$ZONEWRIGHT_LIVE_YANDEX_CLOUD_CREDENTIALS"; }
key_field private_key | sed -n '/-----BEGIN /,$p' >"$keyfile"
kid="$(key_field id)"
sa="$(key_field service_account_id)"
b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
jwt() { # a PS256 JWT for the IAM token exchange, valid for 3300 s
  local now h p
  now="$(date +%s)"
  h="$(jq -cn --arg k "$kid" '{typ:"JWT",alg:"PS256",kid:$k}' | tr -d '\n' | b64)"
  p="$(jq -cn --arg s "$sa" --arg a "$iam" --argjson i "$now" --argjson e "$((now + 3300))" '{iss:$s,aud:$a,iat:$i,exp:$e}' | tr -d '\n' | b64)"
  printf '%s.%s.%s' "$h" "$p" "$(printf '%s.%s' "$h" "$p" \
    | openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -sign "$keyfile" | b64)"
}
# The JWT goes to jq and curl on standard input, never as an argument.
out="$(jwt | jq -Rc '{jwt:.}' \
  | curl -sS --max-time 40 -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}' "$iam" 2>&1)"
tstatus="${out##*$'\n'}"
token="$(jq -r '.iamToken // empty' <<<"${out%$'\n'*}" 2>/dev/null)"
unset out
remove_secrets
[ -n "$token" ] || die "no IAM token: status $tstatus (check the key)"
say "IAM token obtained (not logged): status $tstatus"

# Answers are logged without the identifiers of the folder and of the account's principals.
scrub() { jq -c --arg f "$folder" 'walk(if type == "object" then del(.createdBy, .requestId) else . end) | tostring | gsub($f; "<folder>") | fromjson' 2>/dev/null; }

# A rate refusal ends the run (TESTING_PROVIDERS.md, section 10, rule 4): `req` sends nothing after
# it, not even the cleanup, which prints instead what is left for removal by hand. The flag is set
# in this shell; the marker file carries a refusal met in a command substitution (a subshell, whose
# variables never reach this shell). The key file is gone by now; the exit trap removes the marker.
ratedir="$(mktemp -d "$rundir/zwprobe.XXXXXX")"
trap 'rm -rf "$ratedir"' EXIT
rate_stop=0
exiting=0
rate_refused() { [ "$rate_stop" = 1 ] || { [ -e "$ratedir/refused" ] && rate_stop=1; }; }
refuse() { rate_stop=1; : >"$ratedir/refused"; say "   RATE REFUSED: no further request" >&2; }
# A 429 with a `QuotaFailure` detail is an exhausted quota, a refusal of that one request and no
# rate limit (observed on 2026-12-07; see `quota_exceeded` in the crate's `yandex_cloud/api.rs`).
quota() { jq -e '[.details[]?["@type"]] | index("type.googleapis.com/yandex.cloud.quota.QuotaFailure") != null' <<<"$body" >/dev/null 2>&1; }

# req <METHOD> <path> [json body]: one request; the body goes to $body, the status to $status,
# both to the log. The host is the DNS API's, unless the caller has a local `host` (`op_wait`
# polls the operation API that way; no global ever switches the host, so the exit cleanup, which
# may run while an operation is polled, sets its own `host` to the DNS API's). The Authorization
# header goes to curl on stdin. After a rate refusal it sends nothing: the run ends there, or,
# inside the exit cleanup, the call returns 1 with $status empty.
req() {
  local method="$1" path="$2" data="${3:-}" out transport=0
  if rate_refused; then status=""; body=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
  say ""
  say "## $method ${path//$folder/<folder>}"
  [ -z "$data" ] || say "   body: $(cut -c1-3000 <<<"${data//$folder/<folder>}")"
  local args=(-sS --max-time 40 -K - -X "$method" -w '\n%{http_code}')
  [ -z "$data" ] || args+=(-H 'Content-Type: application/json' --data-binary "$data")
  out="$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl "${args[@]}" "${host:-$dnsbase}$path" 2>&1)" || transport=$?
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
  [ "$status" = "$out" ] && body=""
  say "   status: $status"
  if [ -n "$body" ]; then
    { scrub <<<"$body" || echo "$body"; } | cut -c1-4000 | sed 's/^/   /' | tee -a "$log"
  fi
  if [ "$status" = 429 ] && ! quota; then refuse; [ "$exiting" = 1 ] || exit 3; return 1; fi
  if [ "$transport" != 0 ]; then status=000; body=""; return 1; fi
  sleep 0.4
}

# op_wait: when $body is an operation that is not done, polls it (at most 60 s) at the operation
# API, through a local `host`; $body is then the finished operation.
op_wait() {
  local op _i host="$opbase"
  op="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
  [ -n "$op" ] || return 0
  [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" = true ] && return 0
  for _i in $(seq 1 30); do
    req GET "/$op" || break
    [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" = true ] && break
    sleep 2
  done
}

# strings: the TXT records of `dig +short` on stdin, each as its character-strings with their
# lengths in octets (`[3]'abc'`; a long string as its length and its first characters).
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

# The test zone's name servers, as a public resolver states the delegation.
servers() { dig +short NS "$zone." @1.1.1.1 | sort; }
served_txt() { # <fqdn>: waits up to 180 s for every name server, then each one's strings
  local deadline=$(( $(date +%s) + 180 )) missing ns
  while :; do
    missing=0
    for ns in $(servers); do dig +norecurse +short TXT "$1." "@$ns" | grep -q . || missing=$((missing + 1)); done
    [ "$missing" -eq 0 ] && break
    [ "$(date +%s)" -ge "$deadline" ] && break
    sleep 10
  done
  for ns in $(servers); do
    say "   SERVED by $ns: $(dig +norecurse +short TXT "$1." "@$ns" | strings | tr '\n' ';' | cut -c1-900)"
  done
}

# DnsZone.list and listRecordSets use an opaque nextPageToken. Buffer every page until the
# last so a bad later page cannot authorize a deletion or make a partial lookup look complete.
list_pages() {
  local path="$1" field="$2" token="" page rows
  local -a pages=()
  local -A seen=()
  for ((page=0; page<10; page++)); do
    req GET "$path${token:+&pageToken=$token}" >/dev/null || return 1
    [ "$status" = 200 ] || return 1
    rows="$(jq -ces --arg k "$field" --arg f "$folder" '
      def dns_label: length <= 63 and test("\\A[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?\\z");
      def zone_name:
        type == "string" and (. == "." or
          (rtrimstr(".") | length > 0 and length <= 253 and (split(".") | all(.[]; dns_label))));
      # Proto3 omits an empty repeated field and an empty token.
      select(length == 1) | .[0] | select(type == "object" and (has("error")|not)
        and (has("code")|not) and (has($k) or del(.nextPageToken) == {}))
      | select((has("nextPageToken")|not) or (.nextPageToken | type == "string" and
          (explode | all(.[]; . >= 32 and . != 127))))
      | (if has($k) then .[$k] else [] end) | select(type == "array")
      | select(if $k == "dnsZones" then all(.[];
          (.id | type == "string" and test("\\A[A-Za-z0-9_-]+\\z")) and (.zone | zone_name)
          and ((has("folderId")|not) or .folderId == $f)
          and ((has("name")|not) or (.name | type) == "string")
          and ((has("publicVisibility")|not) or (.publicVisibility | type) == "object"))
        else all(.[]; (.name | type == "string" and length > 0) and (.type | type == "string" and length > 0))
        end)' <<<"$body" 2>/dev/null)" || return 1
    pages+=("$rows")
    token="$(jq -r '.nextPageToken // "" | @uri' <<<"$body")" || return 1
    if [ -z "$token" ]; then
      printf '%s\n' "${pages[@]}" | jq -ces --arg k "$field" 'add
        | select(length == (if $k == "dnsZones" then unique_by(.id)
          else unique_by((.name | ascii_downcase | rtrimstr(".")), (.type | ascii_upcase)) end | length))'
      return $?
    fi
    [ -z "${seen[$token]:-}" ] || return 1
    seen[$token]=1
  done
  return 1
}

folder_zones() { list_pages "/zones?folderId=$folder&pageSize=1000" dnsZones; }

# Only return matches from a complete, validated listing.
sets_matching() {
  local all
  all="$(list_pages "/zones/$1:listRecordSets?pageSize=1000" recordSets)" || return 1
  jq -c --arg r "$2" 'map(select(.name | test($r)))' <<<"$all"
}
zre="$(sed 's/\./\\./g' <<<"$zone")"

newzone=""    # the identifier of a throwaway zone this run created, until it is deleted
newname=""    # its DNS name, set before the create
zone_pending=0  # 1 while a create of $newname may have been applied and its identifier is unknown
tried=()      # "name type" of every record set the mode `kept` tried to add to the test zone
summary=""

# Include private zones when checking whether the throwaway DNS name already exists.
apex_zones() {
  local all
  all="$(folder_zones)" || return 1
  jq -c --arg z "$newname" 'map(select((.zone | ascii_downcase | rtrimstr(".")) == ($z | rtrimstr("."))))' <<<"$all"
}

# Only a successful read of this run's public zone can arm the record writes and both deletes.
confirm_zone() {
  local id="$1"
  [[ "$id" =~ ^[a-zA-Z0-9_-]+$ ]] || return 1
  req GET "/zones/$id" || return 1
  [ "$status" = 200 ] && jq -e --arg id "$id" --arg f "$folder" --arg z "$newname" \
    --arg n "zw-p050-$hex" --arg d "$description" '.id == $id and .folderId == $f
    and .zone == $z and .name == $n and .description == $d and (.publicVisibility | type) == "object"' \
    <<<"$body" >/dev/null 2>&1 || return 1
  newzone="$id"; zone_pending=0
}

# A missing or ambiguous match leaves the create pending. A lost operation may still finish.
lookup_zone() {
  say ""; say "# the create of $newname got no clear answer: the zone looked up by its exact names"
  local matches id
  matches="$(apex_zones)" || return 1
  id="$(jq -er --arg n "zw-p050-$hex" 'map(select(.name == $n)) | select(length == 1)
    | .[0].id | select(type == "string")' <<<"$matches")" || return 1
  confirm_zone "$id"
}

cleanup() {
  exiting=1
  # The DNS API's host for every request here, whatever function the exit interrupted (`op_wait`
  # polls through a local `host` of its own, which a request of this function must not inherit).
  local host="$dnsbase"
  local leftover="" i left=() list
  if [ "$mode" = kept ] && [ -n "$zid" ] && ! rate_refused; then
    say ""; say "# cleanup: every record set below $L"
    local mine ok=1
    mine="$(sets_matching "$zid" "\\.$L\\.$zre\\.\$")" || ok=0
    if [ "$ok" = 1 ] && [ "$mine" != "[]" ] && ! rate_refused; then
      req POST "/zones/$zid:updateRecordSets" "$(jq -c '{deletions: .}' <<<"$mine")" && op_wait; sleep 2
      rate_refused || { mine="$(sets_matching "$zid" "\\.$L\\.$zre\\.\$")" || ok=0; }
    fi
    if rate_refused; then
      :
    elif [ "$ok" = 1 ]; then
      tried=(); say "   left below $L: $(jq -r 'if length == 0 then "nothing" else [.[] | "\(.name) \(.type)"] | join(", ") end' <<<"$mine")"
    else
      # Every record set the run tried may be there: each is named, never reported as nothing.
      say "   left below $L: CANNOT TELL, the listing failed"
      for i in "${tried[@]}"; do
        say "   MAY EXIST: $i (if it was created; delete it by hand)"
        leftover+="; MAY EXIST: $i (delete it by hand)"
      done
      [ "${#tried[@]}" -gt 0 ] || leftover+="; what is left below $L cannot be told (the listing failed)"
      tried=()
    fi
  fi
  if ! rate_refused && [ -z "$newzone" ] && [ "$zone_pending" = 1 ]; then lookup_zone; fi
  if ! rate_refused && [ -n "$newzone" ]; then
    say ""; say "# cleanup: the throwaway zone $newname is still there: delete it"
    if req DELETE "/zones/$newzone"; then op_wait; fi
    if req GET "/zones/$newzone"; then
      say "   the throwaway zone by its old identifier: $status"
      [ "$status" = 404 ] && newzone=""
    fi
  fi
  # The zone is gone only on a 404 for its old identifier; anything else names it as left.
  if ! rate_refused && [ -n "$newzone" ]; then
    say "   LEFT: the throwaway zone $newname id $newzone (its deletion was not confirmed; delete it by hand)"
  fi
  if rate_refused; then
    say ""; say "# STOPPED BY A RATE REFUSAL: nothing more is sent; remove by hand once the refusal has ended:"
    for i in "${tried[@]}"; do left+=("$i (if it was created)"); done
    [ -z "$newzone" ] || left+=("the throwaway zone $newname id $newzone (its record sets go with it)")
    for i in "${left[@]}"; do say "   LEFT: $i"; done
    [ "$mode" != cleanup ] || summary="stopped after ${n:-0} record sets and ${z:-0} zones confirmed deleted; run it again once the refusal has ended${listing_note:-}"
    list="nothing listed"
    [ "${#left[@]}" = 0 ] || { list="$(printf '%s, ' "${left[@]}")"; list="${list%, }"; }
    leftover+="; stopped by a rate refusal; left for removal by hand: $list"
  elif [ -n "$newzone" ]; then
    leftover+="; THE THROWAWAY ZONE $newname (id $newzone) WAS NOT DELETED"
  fi
  if [ -z "$newzone" ] && [ "$zone_pending" = 1 ]; then
    say "   MAY EXIST: $newname (check for the public zone named zw-p050-$hex with description '$description')"
    leftover+="; MAY EXIST: $newname (resource name zw-p050-$hex)"
  fi
  say "summary: $mode: ${summary:-did not finish}$leftover"
  rm -rf "$ratedir"
}
zid=""
trap cleanup EXIT

listing_note="; zone listing failed; no record sets or zones deleted"
if ! initial_zones="$(folder_zones)"; then
  summary="zone listing failed; no record sets or zones deleted"
  rate_refused && exit 3
  exit 1
fi
zid="$(jq -er --arg z "${zone,,}" 'map(select((.zone | ascii_downcase | rtrimstr(".")) == $z and has("publicVisibility")))
  | select(length == 1) | .[0].id' <<<"$initial_zones")" || die "the folder listing has no unique public zone named $zone"
unset initial_zones
listing_note=""

if [ "$mode" = cleanup ]; then
  # The prefix is one label of [a-z0-9-] (checked above): it holds no regex metacharacter, and `-`
  # is literal outside brackets. A name matches only with the exact label of a probe run, as a
  # whole label below the zone.
  say ""; say "# cleanup mode: record sets whose name holds the label $prefix-p050-<8 hex digits> in the test zone"
  # Only a successfully finished operation confirms a deletion. A lost or refused
  # request still has its HTTP status and operation in the log.
  deletion_done() {
    [[ "$status" == 2[0-9][0-9] ]] || return 1
    op_wait
    [[ "$status" == 2[0-9][0-9] ]] && jq -e '.done == true and .error == null' <<<"$body" >/dev/null 2>&1
  }
  n=0; z=0; unknown=0
  listing_note="; record set listing failed; no record sets deleted"
  if ! found="$(sets_matching "$zid" "(^|\\.)$prefix-p050-[0-9a-f]{8}\\.(.*\\.)?$zre\\.\$")"; then
    rate_refused && exit 3
    summary="cleanup: record set listing failed; no record sets or zones deleted"
    exit 1
  fi
  say ""; say "# cleanup mode: zones of the folder named exactly $prefix-p050-<8 hex digits>.com. with the resource name zw-p050-<the same digits>"
  listing_note="; zone listing failed; no zones deleted"
  if ! rows="$(folder_zones)" || ! zones="$(jq -ce --arg r "^$prefix-p050-(?<h>[0-9a-f]{8})\\.com\\.\\z" '
      [.[] | select(has("publicVisibility") and (.zone | test($r)) and .name == "zw-p050-" + (.zone | capture($r).h))]' <<<"$rows" 2>/dev/null)"; then
    rate_refused && exit 3
    summary="cleanup: zone listing failed; no record sets or zones deleted"
    exit 1
  fi
  listing_note=""
  matched="$(jq length <<<"$found")"
  if [ "$matched" -gt 0 ]; then
    req POST "/zones/$zid:updateRecordSets" "$(jq -c '{deletions: .}' <<<"$found")"
    if deletion_done; then n="$matched"; else unknown="$matched"; fi
  fi
  while read -r id zn; do
    [ -n "$id" ] || continue
    say "   deleting the zone $zn"
    req DELETE "/zones/$id"
    if deletion_done; then z=$((z + 1)); else say "   deletion unconfirmed: zone $zn"; unknown=$((unknown + 1)); fi
  done < <(jq -r '.[] | "\(.id) \(.zone)"' <<<"$zones")
  summary="cleanup: $n record sets and $z zones deleted"
  if [ "$unknown" -gt 0 ]; then summary+="; $unknown deletions unconfirmed"; exit 1; fi
  exit 0
fi

add() { # <zone id> <name> <ttl> <type> <data>...: a strict create of one record set
  local z="$1" n="$2" ttl="$3" t="$4"; shift 4
  req POST "/zones/$z:updateRecordSets" "$(jq -cn --arg n "$n" --arg t "$t" --arg ttl "$ttl" \
    '{additions:[{name:$n,type:$t,ttl:$ttl,data:$ARGS.positional}]}' --args "$@")"
  op_wait
}

if [ "$mode" = kept ]; then
  x255="$(printf 'a%.0s' $(seq 1 255))"
  say ""; say "# design 6.1: kept TXT forms, each a record set of its own, TTL 60"
  made=()
  try() { # <relative name> <data>...
    local n="$1.$L.$zone."; shift
    tried+=("$n TXT")
    add "$zid" "$n" 60 TXT "$@"
    if [ "$status" = 200 ] && [ "$(jq -r '.error // empty' <<<"$body")" = "" ]; then
      made+=("$n")
      req GET "/zones/$zid:getRecordSet?name=$n&type=TXT"
      say "   READ $n: $(jq -c '{ttl, data}' <<<"$body" | cut -c1-1500)"
    else
      say "   REFUSED $n: $status $(jq -c '.error // .' <<<"$body" | cut -c1-600)"
    fi
  }
  try k-empty-mid '"a" "" "b"'
  try k-q255 "\"$x255\""
  try k-q256 "\"${x255}b\""
  try k-two-spellings '"ab"' '"a" "b"'
  say ""; say "# as the listing states them"
  listing="$(sets_matching "$zid" "\\.$L\\.$zre\\.\$")" || { rate_refused && exit 3; say "   THE LISTING FAILED"; listing="[]"; }
  jq -c '.[] | {name, ttl, data}' <<<"$listing" | cut -c1-1500 | sed 's/^/   LISTED /' | tee -a "$log"
  rate_refused && exit 3
  say ""; say "# what every name server serves (strings with their lengths in octets)"
  for n in "${made[@]}"; do say "   $n"; served_txt "${n%.}"; done
  summary="kept: ${#made[@]} of 4 record sets created; per form above"
  exit 0
fi

# ---- apex: P7 in a throwaway zone ----------------------------------------------------------------
apex="${ZONEWRIGHT_LIVE_YANDEX_CLOUD_APEX_ZONE:-$prefix-p050-$hex.com}"
apex="${apex%.}"; apex="${apex,,}"
case "$apex" in "$zone" | *".$zone") die "the throwaway zone equals or lies within the test zone" ;; esac
case "$zone" in *".$apex") die "the throwaway zone contains the test zone" ;; esac

# Refuses a name the public DNS delegates: an NS answer for it at two public resolvers, or a
# referral to it at its parent's servers.
say ""; say "# P7a: is $apex delegated?"
for r in 1.1.1.1 8.8.8.8; do
  a="$(dig +noall +comments +answer +authority NS "$apex." "@$r" 2>&1)"
  say "   at $r: $(grep -E 'status:|IN' <<<"$a" | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-400)"
  grep -qiE "^$apex\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+NS" <<<"$a" && die "the public DNS delegates $apex: refused"
done
parent="${apex#*.}"
pns="$(dig +short NS "$parent." @1.1.1.1 | head -1)"
[ -n "$pns" ] || die "no name server of $parent found: cannot tell whether $apex is delegated"
a="$(dig +norec +noall +comments +authority NS "$apex." "@$pns" 2>&1)"
say "   at the parent's server $pns: $(grep -E 'status:|IN' <<<"$a" | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-400)"
grep -qiE "^$apex\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+NS" <<<"$a" && die "the parent of $apex delegates it: refused"
say "   not delegated"

say ""; say "# P7a: create the public zone $apex."
# The DNS name and the resource name are recorded before the create: a create whose answer is
# lost is settled by a lookup of both at exit. The resource name holds this run's random digits.
newname="$apex."
existing="$(apex_zones)" || { rate_refused && exit 3; die "could not check every page of the folder's zone listing"; }
[ "$existing" = "[]" ] || die "the folder already contains a zone with DNS name $newname"
marker="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
[[ "$marker" =~ ^[0-9a-f]{32}$ ]] || die "could not generate the throwaway zone's ownership marker"
description="zonewright probe 0.5.0, deleted by the probe ($marker)"
zone_pending=1
req POST "/zones" "$(jq -cn --arg f "$folder" --arg n "zw-p050-$hex" --arg z "$newname" --arg d "$description" \
  '{folderId:$f, name:$n, description:$d, zone:$z, publicVisibility:{}}')"
if [[ "$status" == 4[0-9][0-9] ]]; then
  zone_pending=0; summary="apex: the create was refused ($status)"; exit 0
fi
[[ "$status" == 2[0-9][0-9] ]] || { summary="apex: the create got no clear answer ($status)"; exit 0; }
op_wait
if [[ "$status" == 2[0-9][0-9] ]] && jq -e '.done == true and .error != null' <<<"$body" >/dev/null 2>&1; then
  zone_pending=0; summary="apex: the create operation failed"; exit 0
fi
[[ "$status" == 2[0-9][0-9] ]] && candidate="$(jq -er 'select(.done == true and .error == null)
  | (.response.id // .metadata.dnsZoneId) | select(type == "string")' <<<"$body" 2>/dev/null)" \
  && confirm_zone "$candidate" || { summary="apex: could not confirm the zone from the create operation"; exit 0; }
say "   created (the answer holds no price or plan; billing is the folder's)"

getset() { req GET "/zones/$newzone:getRecordSet?name=$apex.&type=$1"; }
getset SOA; soa0="$body"
getset NS; ns0="$body"
mapfile -t assigned < <(jq -r '.data[]? | rtrimstr(".")' <<<"$ns0" | sort)
say "   assigned name servers (the apex NS set): ${assigned[*]}"

# ask <type>: every assigned server, directly, without recursion: status, flags, answer.
ask() {
  local ns
  for ns in "${assigned[@]}"; do
    say "   ASKED $ns $1 $apex: $(dig +norec +noall +comments +answer +tries=2 +time=3 "$1" "$apex." "@$ns" 2>&1 \
      | grep -E 'status:|flags:|IN' | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-500)"
  done
}
# soa_served <serial>: polls every assigned server up to 60 s until it serves that serial (asks
# once when the servers did not answer for the zone at the start).
soa_served() {
  local ns start now got
  for ns in "${assigned[@]}"; do
    if [ "$answers" = 0 ]; then
      say "   ASKED $ns: $(dig +norec +noall +comments +answer +tries=1 +time=3 SOA "$apex." "@$ns" 2>&1 | grep -E 'status:|IN' | tr -s ' \t' ' ' | tr '\n' '|' | cut -c1-300)"
      continue
    fi
    start="$(date +%s)"
    while :; do
      got="$(dig +norec +short +tries=1 +time=3 SOA "$apex." "@$ns" 2>/dev/null | awk '{print $3}')"
      now="$(date +%s)"
      [ "$got" = "$1" ] && break
      [ $((now - start)) -ge 60 ] && break
      sleep 5
    done
    say "   SERVED $ns after $((now - start)) s: $(dig +norec +noall +answer +tries=1 +time=3 SOA "$apex." "@$ns" 2>/dev/null | tr -s ' \t' ' ' | cut -c1-300)"
  done
}
say ""; say "# what the assigned servers answer for the zone before any change"
ask SOA
ask NS
answers=0
[ -n "$(dig +norec +short +tries=2 +time=3 SOA "$apex." "@${assigned[0]}" 2>/dev/null)" ] && answers=1
say "   the assigned servers answer for the undelegated zone: $([ "$answers" = 1 ] && echo yes || echo no)"

soa_cur="$soa0"
# soa_step <what> <jq on the SOA record set as read, giving the new one>: deletes the SOA as read
# and adds the new one in one `updateRecordSets`; reads it back and asks the servers.
soa_step() {
  local new
  new="$(jq -c "{name, type, ttl, data} | $2" <<<"$soa_cur")"
  say ""; say "# SOA: $1"
  req POST "/zones/$newzone:updateRecordSets" "$(jq -cn --argjson o "$(jq -c '{name, type, ttl, data}' <<<"$soa_cur")" --argjson n "$new" '{deletions:[$o], additions:[$n]}')"
  op_wait
  say "   answer: $status $(jq -c '{done, error}' <<<"$body" 2>/dev/null)"
  getset SOA
  say "   READ BACK: $(jq -c '{ttl, data}' <<<"$body")"
  soa_cur="$body"
  soa_served "$(jq -r '.data[0]' <<<"$body" | awk '{print $3}')"
}
# The SOA data is `mname rname serial refresh retry expire minimum`.
field() { # <index 1..7> <new value>: the jq that sets one field of the data
  printf '.data = [(.data[0] | split(" ") | .[%d] = "%s" | join(" "))]' "$(($1 - 1))" "$2"
}
f() { jq -r '.data[0]' <<<"$soa_cur" | awk -v i="$1" '{print $i}'; }
soa_step "SERIAL + 1" "$(field 3 "$(( $(f 3) + 1 ))")"
soa_step "REFRESH + 3600" "$(field 4 "$(( $(f 4) + 3600 ))")"
soa_step "RETRY + 3600" "$(field 5 "$(( $(f 5) + 3600 ))")"
soa_step "EXPIRE + 3600" "$(field 6 "$(( $(f 6) + 3600 ))")"
soa_step "MINIMUM + 3600" "$(field 7 "$(( $(f 7) + 3600 ))")"
soa_step "RNAME to zw-$hex.$apex." "$(field 2 "zw-$hex.$apex.")"
soa_step "MNAME to ns-zw-$hex.$apex." "$(field 1 "ns-zw-$hex.$apex.")"
soa_step "the TTL of the SOA + 3600" ".ttl = ((.ttl | tonumber) + 3600 | tostring)"
soa_step "SERIAL - 1 (smaller than the one read)" "$(field 3 "$(( $(f 3) - 1 ))")"

say ""; say "# SOA: the same change through upsertRecordSets (replacements), REFRESH + 60"
new="$(jq -c "{name, type, ttl, data} | $(field 4 "$(( $(f 4) + 60 ))")" <<<"$soa_cur")"
req POST "/zones/$newzone:upsertRecordSets" "$(jq -cn --argjson n "$new" '{replacements:[$n]}')"
op_wait
getset SOA; say "   READ BACK: $(jq -c '{ttl, data}' <<<"$body")"; soa_cur="$body"

say ""; say "# SOA: a second SOA record added next to the one there"
second="$(jq -c "{name, type, ttl, data} | $(field 3 "$(( $(f 3) + 5 ))")" <<<"$soa_cur")"
req POST "/zones/$newzone:updateRecordSets" "$(jq -cn --argjson n "$second" '{additions:[$n]}')"
op_wait
getset SOA; say "   READ BACK: $(jq -c '{ttl, data}' <<<"$body")"; soa_cur="$body"

say ""; say "# who moves the serial: an A record written below the apex, then the SOA read and served"
s_before="$(f 3)"
add "$newzone" "zw-$hex.$apex." 60 A 192.0.2.1
getset SOA; soa_cur="$body"
say "   serial before $s_before, after the record write $(f 3)"
soa_served "$(f 3)"
ask SOA

say ""; say "# apex NS: the set as read widened by ns-zw-$hex.$apex."
ns_set() { # <what> <data JSON array>: deletes the NS set as read, adds the new one
  local cur new
  getset NS; cur="$(jq -c '{name, type, ttl, data}' <<<"$body")"
  new="$(jq -c --argjson d "$2" '.data = $d' <<<"$cur")"
  say ""; say "# apex NS: $1"
  req POST "/zones/$newzone:updateRecordSets" "$(jq -cn --argjson o "$cur" --argjson n "$new" '{deletions:[$o], additions:[$n]}')"
  op_wait
  say "   answer: $status $(jq -c '{done, error}' <<<"$body" 2>/dev/null)"
  getset NS; say "   READ BACK: $(jq -c '{ttl, data}' <<<"$body")"
  sleep 10
  ask NS
}
orig_ns="$(jq -c '.data' <<<"$ns0")"
ns_set "widened by one target" "$(jq -c --arg x "ns-zw-$hex.$apex." '. + [$x]' <<<"$orig_ns")"
ns_set "without the provider's servers (the extra target alone)" "$(jq -cn --arg x "ns-zw-$hex.$apex." '[$x]')"
ns_set "put back as read" "$orig_ns"

say ""; say "# P7b: delete the zone and read it by its old identifier"
req DELETE "/zones/$newzone"; op_wait
req GET "/zones/$newzone"
gone="$status"
req GET "/zones/$newzone:listRecordSets?pageSize=10"
if [ "$gone" = 404 ]; then newzone=""; fi
summary="apex: the throwaway zone was created, probed and $([ -z "$newzone" ] && echo deleted || echo NOT deleted)"
