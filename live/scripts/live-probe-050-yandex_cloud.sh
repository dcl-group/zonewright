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
#                                                  the public DNS delegates it): created; its SOA and
#                                                  apex NS read and asked at the assigned servers; each
#                                                  SOA field changed by `updateRecordSets` (the SOA as
#                                                  read deleted, the new one added) and read back; the
#                                                  same through `upsertRecordSets`; a second SOA added;
#                                                  a record written below the apex (who moves the
#                                                  serial); the apex NS set widened by one target, set
#                                                  without the provider's servers, and put back; then
#                                                  the zone deleted and read by its old identifier
#   live/scripts/live-probe-050-yandex_cloud.sh cleanup  deletes every record set of the test zone with
#                                                  a label that begins with `<prefix>-p050-`, and every
#                                                  zone of the folder named `<prefix>-p050-<hex>.com.`
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_YANDEX_CLOUD_SETTINGS,
# _CREDENTIALS, _ZONE, _PREFIX, and optionally _APEX_ZONE. In the test zone every name is below one
# label `<prefix>-p050-<8 hex digits>`, never at the zone itself; everything below the label is
# deleted at exit, and a throwaway zone this run created is deleted at exit whatever happened. The
# log (in $ZW_LIVE_LOGS, default live-logs/) holds zone names and provider answers, never the key,
# a JWT or the IAM token.
#
# Never add `set -x` here: it would print the credentials.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
case "$mode" in kept | apex | cleanup) ;; *) sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac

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
base="$dnsbase"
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

# req <METHOD> <path> [json body]: one request; the body goes to $body, the status to $status,
# both to the log. The Authorization header goes to curl on stdin.
req() {
  local method="$1" path="$2" data="${3:-}" out
  say ""
  say "## $method ${path//$folder/<folder>}"
  [ -z "$data" ] || say "   body: $(cut -c1-3000 <<<"${data//$folder/<folder>}")"
  local args=(-sS --max-time 40 -K - -X "$method" -w '\n%{http_code}')
  [ -z "$data" ] || args+=(-H 'Content-Type: application/json' --data-binary "$data")
  out="$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl "${args[@]}" "$base$path" 2>&1)"
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
  [ "$status" = "$out" ] && body=""
  say "   status: $status"
  if [ -n "$body" ]; then
    { scrub <<<"$body" || echo "$body"; } | cut -c1-4000 | sed 's/^/   /' | tee -a "$log"
  fi
  sleep 0.4
}

# op_wait: when $body is an operation that is not done, polls it (at most 60 s); $body is then the
# finished operation.
op_wait() {
  local op _i
  op="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
  [ -n "$op" ] || return 0
  [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" = true ] && return 0
  base="$opbase"
  for _i in $(seq 1 30); do
    req GET "/$op"
    [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" = true ] && break
    sleep 2
  done
  base="$dnsbase"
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

req GET "/zones?folderId=$folder&pageSize=1000"
zid="$(jq -r --arg z "$zone." '.dnsZones[]? | select(.zone==$z and has("publicVisibility")) | .id' <<<"$body" 2>/dev/null | head -1)"
[ -n "$zid" ] || die "the public zone $zone is not in the folder's zone listing"

# The record sets of zone $1 whose name ends with $2 (a regex), all pages, as a JSON array.
sets_matching() {
  local tok="" _page all="[]"
  for _page in 1 2 3 4 5 6 7 8 9 10; do
    req GET "/zones/$1:listRecordSets?pageSize=1000${tok:+&pageToken=$tok}" >/dev/null
    all="$(jq -c --argjson a "$all" --arg r "$2" '$a + [.recordSets[]? | select(.name|test($r))]' <<<"$body" 2>/dev/null || echo "$all")"
    tok="$(jq -rj '.nextPageToken // empty' <<<"$body" 2>/dev/null | jq -sRr @uri)"
    [ -n "$tok" ] || break
  done
  printf '%s' "$all"
}
zre="$(sed 's/\./\\./g' <<<"$zone")"

newzone=""    # the identifier of a throwaway zone this run created, until it is deleted
newname=""
summary=""
cleanup() {
  if [ "$mode" = kept ]; then
    say ""; say "# cleanup: every record set below $L"
    local mine; mine="$(sets_matching "$zid" "\\.$L\\.$zre\\.\$")"
    if [ "$mine" != "[]" ]; then
      req POST "/zones/$zid:updateRecordSets" "$(jq -c '{deletions: .}' <<<"$mine")"
      op_wait; sleep 2
      mine="$(sets_matching "$zid" "\\.$L\\.$zre\\.\$")"
    fi
    say "   left below $L: $(jq -r 'if length == 0 then "nothing" else [.[] | "\(.name) \(.type)"] | join(", ") end' <<<"$mine")"
  fi
  if [ -n "$newzone" ]; then
    say ""; say "# cleanup: the throwaway zone $newname is still there: delete it"
    req DELETE "/zones/$newzone"; op_wait
    req GET "/zones/$newzone"
    say "   the throwaway zone by its old identifier: $status"
    [ "$status" = 404 ] && newzone=""
  fi
  say "summary: $mode: ${summary:-did not finish}${newzone:+; THE THROWAWAY ZONE $newname WAS NOT DELETED}"
}
trap cleanup EXIT

if [ "$mode" = cleanup ]; then
  say ""; say "# cleanup mode: record sets with a label that begins with $prefix-p050- in the test zone"
  found="$(sets_matching "$zid" "(^|\\.)$prefix-p050-[0-9a-f]+\\.(.*\\.)?$zre\\.\$")"
  n="$(jq length <<<"$found")"
  [ "$n" = 0 ] || { req POST "/zones/$zid:updateRecordSets" "$(jq -c '{deletions: .}' <<<"$found")"; op_wait; }
  say ""; say "# cleanup mode: zones of the folder named $prefix-p050-<hex>.com."
  req GET "/zones?folderId=$folder&pageSize=1000"
  zones="$(jq -r --arg r "^$prefix-p050-[0-9a-f]+\\.com\\.\$" '.dnsZones[]? | select(.zone|test($r)) | "\(.id) \(.zone)"' <<<"$body")"
  z=0
  while read -r id zn; do
    [ -n "$id" ] || continue
    say "   deleting the zone $zn"
    req DELETE "/zones/$id"; op_wait; z=$((z + 1))
  done <<<"$zones"
  summary="cleanup: $n record sets and $z zones deleted"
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
  jq -c '.[] | {name, ttl, data}' <<<"$(sets_matching "$zid" "\\.$L\\.$zre\\.\$")" | cut -c1-1500 | sed 's/^/   LISTED /' | tee -a "$log"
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
req POST "/zones" "$(jq -cn --arg f "$folder" --arg n "zw-p050-$hex" --arg z "$apex." \
  '{folderId:$f, name:$n, description:"zonewright probe 0.5.0, deleted by the probe", zone:$z, publicVisibility:{}}')"
newzone="$(jq -r '.metadata.dnsZoneId // .response.id // empty' <<<"$body" 2>/dev/null)"
op_wait
[ -n "$newzone" ] || newzone="$(jq -r '.metadata.dnsZoneId // .response.id // empty' <<<"$body" 2>/dev/null)"
if [ -z "$newzone" ]; then summary="apex: the zone was not created (answer above)"; exit 0; fi
newname="$apex."
say "   created (the answer holds no price or plan; billing is the folder's)"
req GET "/zones/$newzone"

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
