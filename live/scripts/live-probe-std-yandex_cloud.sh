#!/usr/bin/env bash
# Standard probes of TESTING_PROVIDERS.md (section 6) for Yandex Cloud that the probes of
# 2026-12-06 left open: plain requests whose answer bodies are kept, outside the client.
#
# Run by the maintainer only, one mode per run, with a
# pause between runs; `rate` last of everything (it can block the account for a while).
#
#   live/scripts/live-probe-std-yandex_cloud.sh forms   P1: TXT forms with a space at the start and the end,
#                                                  two spaces in a row, and the other forms again, each
#                                                  read back, listed and asked at every name server
#                                                  (the octets served); about 2 minutes
#   live/scripts/live-probe-std-yandex_cloud.sh ttl     P3: an A record set with no TTL, 1, 59, 604801,
#                                                  2147483648 and -1; read back, listed, and the TTL
#                                                  each name server serves (also for 0 and 2147483647);
#                                                  about 1 minute
#   live/scripts/live-probe-std-yandex_cloud.sh zone    P4: a zone the account creates for the purpose
#                                                  (a public zone `zwprobe-<hex>.<zone>`, not
#                                                  delegated), deleted, then asked for by its old
#                                                  identifier; and an identifier that never existed
#   live/scripts/live-probe-std-yandex_cloud.sh zone dup   two public zones and one private zone of the
#                                                  same name `zwprobe-<hex>.<zone>` (not delegated):
#                                                  accepted or refused, what the folder lists; all
#                                                  deleted
#   live/scripts/live-probe-std-yandex_cloud.sh jwt     token exchanges only: a JWT with an altered
#                                                  signature, a wrong `kid`, a wrong `iss`, a wrong
#                                                  `aud`, an expired `exp`; and a DNS read with an
#                                                  invalid IAM token. Writes nothing
#   live/scripts/live-probe-std-yandex_cloud.sh page make   1001 A record sets `pg<N>.zwprobe-<hex>` in one
#                                                  `updateRecordSets` (in chunks if refused): is the
#                                                  operation done in its answer; the listing by plain
#                                                  requests, pageSize=1000 and the token. KEEPS them
#                                                  for `live_yandex_cloud_read_only`
#   live/scripts/live-probe-std-yandex_cloud.sh page drop   deletes every `pg<N>.zwprobe-<hex>` record set
#   live/scripts/live-probe-std-yandex_cloud.sh foreign make   record sets in forms the client never sends
#                                                  (`ff-*.zwprobe-<hex>`): targets without the dot,
#                                                  `@` in values, a CAA value with an escaped quote;
#                                                  listed and asked at both name servers (authority
#                                                  section for NS; A and AAAA for ANAME). KEEPS them
#                                                  for `live_yandex_cloud_foreign_forms`
#   live/scripts/live-probe-std-yandex_cloud.sh foreign drop   deletes every `ff-*.zwprobe-<hex>` set
#   live/scripts/live-probe-std-yandex_cloud.sh values  forms the client refuses or reads as non-canonical:
#                                                  CAA with `\`, outside ASCII, tag `tbs`; HTTPS and
#                                                  SVCB `ech`, `echconfig`, `key65000`; a label with an
#                                                  escaped dot; TXT `"a"b`, `a"b"`, `"abc`, `a"b`, a
#                                                  600-octet value with `\DDD` and `\"`; deleted
#   live/scripts/live-probe-std-yandex_cloud.sh answers what the mock invents: getRecordSet outside the
#                                                  zone, a CNAME next to an A, a bad AAAA and TLSA, a
#                                                  `filter`, the listing order, no pageSize, an
#                                                  unknown method, deletions that differ; deleted
#   live/scripts/live-probe-std-yandex_cloud.sh zoneid  prints the identifier of the test zone (no secret),
#                                                  for ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE_ID of
#                                                  `live_yandex_cloud_zone_ids`; writes nothing
#   live/scripts/live-probe-std-yandex_cloud.sh rate [N]    P6: reads only (listRecordSets, pageSize=1), 16 at
#                                                  a time, up to N (default 1600), stopped at the first
#                                                  refusal; prints the count, the time, the refusal's
#                                                  status, headers and body, and exits without another
#                                                  call
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_YANDEX_CLOUD_*.
# Records are written only below a random label `zwprobe-<hex>` of the zone, never at its apex;
# everything below the label is deleted at exit, and what is left is printed. The log (in
# $ZW_LIVE_LOGS, default live-logs/) holds zone names and provider answers, never the key, a JWT
# or the IAM token.
#
# Never add `set -x` here: it would print the credentials.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
sub="${2:-}"
case "$mode" in forms | ttl | zone | rate | jwt | page | foreign | values | answers | zoneid) ;; *) echo "usage: $0 forms|ttl|zone [dup]|jwt|page make|drop|foreign make|drop|values|answers|rate [N]" >&2; exit 2 ;; esac
case "$mode" in page | foreign) case "$sub" in make | drop) ;; *) echo "usage: $0 $mode make|drop" >&2; exit 2 ;; esac ;; esac

die() { echo "probe: $*" >&2; exit 2; }
[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_YANDEX_CLOUD_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_YANDEX_CLOUD_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines

mkdir -p "$logdir"
hex="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-yandex_cloud-std-$mode${sub:+-$sub}-probe.log"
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
L="zwprobe-$hex"
say "# yandex_cloud standard probe $mode, zone $zone, label $L, $(date -u +%FT%TZ)"

# The private key goes to a private file for openssl; it, the header file of `rate` and every
# JWT and token stay out of the log, and the files are removed at exit.
rundir="${XDG_RUNTIME_DIR:-/tmp}"
keyfile="$(mktemp "$rundir/zwprobe.XXXXXX")"; chmod 600 "$keyfile"
hdrfile=""
remove_secrets() { rm -f "$keyfile"; [ -z "$hdrfile" ] || rm -f "$hdrfile"; }
trap remove_secrets EXIT
key_field() { jq -r "(.authorized_key | if type==\"string\" then fromjson else . end).$1" <<<"$ZONEWRIGHT_LIVE_YANDEX_CLOUD_CREDENTIALS"; }
key_field private_key | sed -n '/-----BEGIN /,$p' >"$keyfile"
kid="$(key_field id)"
sa="$(key_field service_account_id)"
b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
jwt_with() { # <kid> <iss> <aud> <iat offset> <lifetime>: a PS256 JWT, signed with the key
  local now h p
  now="$(date +%s)"
  h="$(jq -cn --arg k "$1" '{typ:"JWT",alg:"PS256",kid:$k}' | tr -d '\n' | b64)"
  p="$(jq -cn --arg s "$2" --arg a "$3" --argjson i "$((now + $4))" --argjson e "$((now + $4 + $5))" '{iss:$s,aud:$a,iat:$i,exp:$e}' | tr -d '\n' | b64)"
  printf '%s.%s.%s' "$h" "$p" "$(printf '%s.%s' "$h" "$p" \
    | openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -sign "$keyfile" | b64)"
}
jwt() { jwt_with "$kid" "$sa" "$iam" 0 3300; } # the JWT the client sends, valid for 3300 s
# The JWT goes to jq and curl on standard input, never as an argument (`ps` shows arguments).
out="$(jwt | jq -Rc '{jwt:.}' \
  | curl -sS --max-time 40 -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}' "$iam" 2>&1)"
tstatus="${out##*$'\n'}"
token="$(jq -r '.iamToken // empty' <<<"${out%$'\n'*}" 2>/dev/null)"
unset out
[ -n "$token" ] || die "no IAM token: status $tstatus (check the key)"
say "IAM token obtained (not logged): status $tstatus"
auth="Bearer $token"

# req <METHOD> <path> [json body]: one request; the body goes to $body, the status to $status,
# both to the log. The Authorization header goes to curl on stdin.
req() {
  local method="$1" path="$2" data="${3:-}" out
  say ""
  say "## $method $path"
  [ -z "$data" ] || say "   body: $(cut -c1-3000 <<<"$data")"
  local args=(-sS --max-time 40 -K - -X "$method" -w '\n%{http_code}')
  [ -z "$data" ] || args+=(-H 'Content-Type: application/json' --data-binary "$data")
  out="$(printf 'header = "Authorization: %s"\n' "$auth" | curl "${args[@]}" "$base$path" 2>&1)"
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
  [ "$status" = "$out" ] && body=""
  say "   status: $status"
  if [ -n "$body" ]; then
    { jq -c . <<<"$body" 2>/dev/null || echo "$body"; } | cut -c1-4000 | sed 's/^/   /' | tee -a "$log"
  fi
  sleep "${pause:-0.4}"
}

# The delegation as a public resolver states it: the name servers every question goes to.
servers() { dig +short NS "$zone." @1.1.1.1 | sort; }
ask_dns() { # <name> <type> [authority]: the answer of every name server of the zone, TTL included
  local ns sections=(+answer)
  [ "${3:-}" = authority ] && sections+=(+authority)
  for ns in $(servers); do
    say "   served by $ns: $(dig +norecurse +noall "${sections[@]}" +comments "$2" "$1." "@$ns" | grep -E 'status:|IN' | tr '\n' ' ' | cut -c1-1200)"
  done
}
summary=""

req GET "/zones?folderId=$folder&pageSize=1000"
zid="$(jq -r --arg z "$zone." '.dnsZones[]? | select(.zone==$z and has("publicVisibility")) | .id' <<<"$body" 2>/dev/null | head -1)"
[ -n "$zid" ] || die "the public zone $zone is not in the folder's zone listing"

if [ "$mode" = zoneid ]; then
  say "summary: ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE_ID=$zid"
  exit 0
fi

# ---- P6: reads only; nothing written, so no cleanup and no call after the refusal ----
if [ "$mode" = rate ]; then
  hdrfile="$(mktemp "$rundir/zwprobe-h.XXXXXX")"; chmod 600 "$hdrfile"
  printf 'header = "Authorization: %s"\n' "$auth" >"$hdrfile"
  tmpd="$(mktemp -d /var/tmp/zwprobe-rate.XXXXXX)"
  url="$dnsbase/zones/$zid:listRecordSets?pageSize=1"
  start=$(date +%s); n=0; hit=""
  cap="${sub:-1600}"; [[ "$cap" =~ ^[0-9]+$ ]] || die "rate: N must be a number"
  while [ $n -lt "$cap" ] && [ -z "$hit" ]; do
    for i in $(seq 1 16); do
      (
        code="$(curl -sS --max-time 30 -K "$hdrfile" -D "$tmpd/hd.$i" -o "$tmpd/b.$i" -w '%{http_code}' "$url" 2>/dev/null)"
        echo "$code" >>"$tmpd/codes"
        case "$code" in 2??) ;; *) [ -f "$tmpd/hit.h" ] || { cp "$tmpd/hd.$i" "$tmpd/hit.h"; cp "$tmpd/b.$i" "$tmpd/hit.b"; echo "$code" >"$tmpd/hit.code"; } ;; esac
      ) &
    done
    wait
    n=$((n + 16)); [ -f "$tmpd/hit.code" ] && hit=1
  done
  elapsed=$(($(date +%s) - start))
  rm -f "$hdrfile"
  say "requests sent: $n in $elapsed s; statuses: $(sort "$tmpd/codes" | uniq -c | tr '\n' ' ')"
  if [ -n "$hit" ]; then
    say "first refusal: status $(cat "$tmpd/hit.code")"
    say "refusal headers: $(grep -viE '^(set-cookie|x-request-id|x-server-trace-id):' "$tmpd/hit.h" | tr -d '\r' | tr '\n' '|')"
    say "refusal body: $(cut -c1-600 "$tmpd/hit.b")"
    say "stopped at the first refusal; no further request. Wait before any other run."
    say "summary: first refusal after $n requests in $elapsed s, status $(cat "$tmpd/hit.code")"
  else
    say "no refusal within $n requests"
    say "summary: no rate refusal within $n reads in $elapsed s"
  fi
  rm -rf "$tmpd"
  exit 0
fi

# ---- The token exchange: writes nothing; no JWT or token is printed ----
if [ "$mode" = jwt ]; then
  exchange() { # <what> <jwt on stdin>: one POST to the IAM endpoint; status and refusal text
    local out st
    out="$(jq -Rc '{jwt:.}' | curl -sS --max-time 40 -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}' "$iam" 2>&1)"
    st="${out##*$'\n'}"
    say ""; say "## POST /iam/v1/tokens: $1"
    say "   status: $st"
    if [ "$st" = 200 ]; then
      say "   a token was issued (not logged)"
    else
      say "   $(jq -c '{code, message, details: [.details[]? | del(.requestId)]}' <<<"${out%$'\n'*}" 2>/dev/null | cut -c1-1500)"
    fi
    results+=("$1=$st")
  }
  results=()
  good="$(jwt)"
  sig="${good##*.}"; mid=$(( ${#sig} / 2 ))
  flip="A"; [ "${sig:$mid:1}" = A ] && flip="B"
  printf '%s' "${good%.*}.${sig:0:$mid}$flip${sig:$((mid + 1))}" | exchange "an altered signature"
  unset good sig
  jwt_with "ajezwprobe0000000000" "$sa" "$iam" 0 3300 | exchange "a kid that does not exist"
  jwt_with "$kid" "ajezwprobe0000000000" "$iam" 0 3300 | exchange "an iss that does not exist"
  jwt_with "$kid" "$sa" "https://iam.api.example.invalid/iam/v1/tokens" 0 3300 | exchange "a wrong aud"
  jwt_with "$kid" "$sa" "$iam" -7200 3600 | exchange "an exp an hour in the past"
  auth="Bearer zwprobe-invalid-token"
  req GET "/zones?folderId=$folder&pageSize=1"
  results+=("invalid IAM token=$status")
  say ""
  say "summary: ${results[*]}"
  exit 0
fi

# ---- The modes that write: every record set below the label is deleted at exit ----
add() { # <name> <ttl, or - for none> <type> <data>...: a strict create of one record set
  local n="$1" ttl="$2" t="$3"; shift 3
  req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg n "$n" --arg t "$t" --arg ttl "$ttl" \
    '{additions:[{name:$n,type:$t,data:$ARGS.positional} + (if $ttl == "-" then {} else {ttl:$ttl} end)]}' --args "$@")"
}
get() { req GET "/zones/$zid:getRecordSet?name=$1&type=$2"; }
listed() {
  local tok="" _page all="[]"
  for _page in 1 2 3 4 5 6 7 8 9 10; do
    req GET "/zones/$zid:listRecordSets?pageSize=1000${tok:+&pageToken=$tok}"
    all="$(jq -c --argjson a "$all" --arg l ".$L.$zone." '$a + [.recordSets[]? | select(.name|endswith($l))]' <<<"$body" 2>/dev/null || echo "$all")"
    tok="$(jq -rj '.nextPageToken // empty' <<<"$body" 2>/dev/null | jq -sRr @uri)"
    [ -n "$tok" ] || break
  done
  mine="$all"
}
keep=""
cleanup() {
  auth="Bearer $token"; base="$dnsbase"; pause=0.4
  if [ -n "$keep" ]; then
    say ""; say "# kept by design below $L for the client's test: run '$mode drop' afterwards"
    remove_secrets
    say "${summary:-summary: see above}"
    return
  fi
  say ""; say "# cleanup: every record set below $L"
  listed
  if [ "$mine" != "[]" ]; then
    req POST "/zones/$zid:updateRecordSets" "$(jq -c '{deletions: .}' <<<"$mine")"
    sleep 3
    listed
  fi
  say "   left below $L: $(jq -r 'if length == 0 then "nothing" else [.[] | "\(.name) \(.type)"] | join(", ") end' <<<"$mine")"
  for tz in ${tmpzone:-} ${tmpzones:-}; do
    req GET "/zones/$tz"
    if [ "$status" = 200 ]; then
      req DELETE "/zones/$tz"
      say "   a temporary zone was still there; delete: $status"
    fi
  done
  remove_secrets
  say "${summary:-summary: see above}"
}
# Deletes, by their exact objects as listed, every record set whose name matches the regex $1,
# in chunks of 500; prints what is left.
drop_matching() {
  local tok="" _page found="[]" n
  for _page in $(seq 1 20); do
    req GET "/zones/$zid:listRecordSets?pageSize=1000${tok:+&pageToken=$tok}"
    found="$(jq -c --argjson a "$found" --arg r "$1" '$a + [.recordSets[]? | select(.name|test($r))]' <<<"$body" 2>/dev/null || echo "$found")"
    tok="$(jq -rj '.nextPageToken // empty' <<<"$body" 2>/dev/null | jq -sRr @uri)"
    [ -n "$tok" ] || break
  done
  n="$(jq length <<<"$found")"
  say "   found $n record sets to delete"
  for off in $(seq 0 500 $((n > 0 ? n - 1 : 0))); do
    [ "$n" = 0 ] && break
    req POST "/zones/$zid:updateRecordSets" "$(jq -c --argjson o "$off" '{deletions: .[$o:$o+500]}' <<<"$found")"
  done
  summary="summary: deleted $n record sets matching $1"
}
create_zone() { # <json body>: sets $newzone to the identifier of the created zone, or empty
  req POST "/zones" "$1"
  local op; op="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
  newzone="$(jq -r '.metadata.dnsZoneId // .response.id // empty' <<<"$body" 2>/dev/null)"
  if [ -n "$op" ] && [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" != true ]; then
    base="$opbase"
    for _i in 1 2 3 4 5 6 7 8 9 10; do
      req GET "/$op"
      [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" = true ] && break
      sleep 2
    done
    base="$dnsbase"
  fi
}
trap cleanup EXIT

zre="$(sed 's/\./\\./g' <<<"$zone")"
say "delegation of $zone at 1.1.1.1: $(servers | tr '\n' ' ')"

case "$mode" in
  forms)
    say ""; say "# P1. TXT forms: write, read, list, serve (name servers asked after the writes)"
    long="$(printf 'a%.0s' $(seq 1 300))"
    names=()
    i=0
    while IFS= read -r data; do
      i=$((i + 1)); n="f$i.$L.$zone."; names+=("$n")
      say ""; say "# form f$i: $data" | cut -c1-400
      add "$n" 60 TXT "$data"
      get "$n" TXT
    done <<VALUES
" lead and trail "
"two  spaces"
two  spaces
 lead
"  "
"a b"
"semi;colon"
"say \"hi\""
"back\\\\slash"
"caf\\195\\169"
"\"wrapped\""
"$long"
"one" "two"
VALUES
    sleep 3
    listed
    jq -c '.[] | {name,type,ttl,data}' <<<"$mine" | cut -c1-1200 | sed 's/^/   LISTED /' | tee -a "$log"
    sleep 10
    for n in "${names[@]}"; do say ""; say "# served $n"; ask_dns "${n%.}" TXT; done
    ;;

  ttl)
    say ""; say "# P3. TTL bounds: one A record set each"
    for t in - 1 59 604801 2147483648 -1 0 2147483647; do
      label="${t//-/m}"; [ "$t" = - ] && label=none
      n="ttl-$label.$L.$zone."
      say ""; say "# TTL $t"
      add "$n" "$t" A 192.0.2.40
      get "$n" A
      say "   read back with ttl: $(jq -r 'if has("ttl") then .ttl else "absent" end' <<<"$body" 2>/dev/null)"
    done
    sleep 3
    listed
    jq -c '.[] | {name,type,ttl:(.ttl // "absent"),data}' <<<"$mine" | sed 's/^/   LISTED /' | tee -a "$log"
    sleep 10
    for t in none 1 59 604801 2147483648 m1 0 2147483647; do
      say ""; say "# served ttl-$t (the second column of an answer is the TTL)"
      ask_dns "ttl-$t.$L.$zone" A
    done
    ;;

  zone)
    if [ "$sub" = dup ]; then
      say ""; say "# two public zones and one private zone of one name, none delegated"
      tmpzones=""
      for v in public public private; do
        if [ "$v" = public ]; then vis='{publicVisibility:{}}'; else vis='{privateVisibility:{}}'; fi
        create_zone "$(jq -cn --arg f "$folder" --arg n "$L-$v-$RANDOM" --arg z "$L.$zone." \
          "{folderId:\$f,name:\$n,description:\"zonewright probe, deleted by the probe\",zone:\$z} + $vis")"
        say "   create a $v zone of the name $L.$zone.: status $status, zone ${newzone:+created}"
        tmpzones="$tmpzones $newzone"
      done
      req GET "/zones?folderId=$folder&pageSize=1000"
      listedzones="$(jq -c --arg z "$L.$zone." '[.dnsZones[]? | select(.zone==$z) | {public: has("publicVisibility"), private: has("privateVisibility")}]' <<<"$body")"
      say "   the folder lists for $L.$zone.: $listedzones"
      for tz in $tmpzones; do req DELETE "/zones/$tz"; done
      sleep 3
      for tz in $tmpzones; do req GET "/zones/$tz"; done
      tmpzones=""
      summary="summary: zones of one name listed as $listedzones; all deleted"
      exit 0
    fi
    say ""; say "# P4. an identifier that never existed"
    fake="dns$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n' | cut -c1-17)"
    req GET "/zones/$fake"
    req GET "/zones/$fake:getRecordSet?name=$L.$zone.&type=A"
    req GET "/zones/$fake:listRecordSets?pageSize=1"
    say ""; say "# P4. a zone created for the purpose, deleted, then asked for by its old identifier"
    # Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/create and .../DnsZone/delete
    # (`POST /dns/v1/zones` with folderId, name, zone, publicVisibility; `DELETE
    # /dns/v1/zones/{dnsZoneId}`; both answer an Operation).
    req POST "/zones" "$(jq -cn --arg f "$folder" --arg n "$L" --arg z "$L.$zone." \
      '{folderId:$f,name:$n,description:"zonewright probe, deleted by the probe",zone:$z,publicVisibility:{}}')"
    op="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
    tmpzone="$(jq -r '.metadata.dnsZoneId // .response.id // empty' <<<"$body" 2>/dev/null)"
    if [ -n "$op" ] && [ -z "$tmpzone" ]; then
      base="$opbase"
      for i in 1 2 3 4 5 6 7 8 9 10; do
        req GET "/$op"
        tmpzone="$(jq -r '.metadata.dnsZoneId // .response.id // empty' <<<"$body" 2>/dev/null)"
        [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" = true ] && break
        sleep 2
      done
      base="$dnsbase"
    fi
    if [ -z "$tmpzone" ]; then
      say "   no zone was created (the account may lack the right in the folder): see the status above"
      exit 0
    fi
    say "   created zone $L.$zone. (identifier kept in the log of this run only)"
    req GET "/zones/$tmpzone"
    req GET "/zones/$tmpzone:listRecordSets?pageSize=1000"
    req DELETE "/zones/$tmpzone"
    op="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
    if [ -n "$op" ] && [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" != true ]; then
      base="$opbase"
      for i in 1 2 3 4 5 6 7 8 9 10; do
        req GET "/$op"
        [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" = true ] && break
        sleep 2
      done
      base="$dnsbase"
    fi
    sleep 3
    say ""; say "# the deleted zone by its old identifier"
    req GET "/zones/$tmpzone"
    req GET "/zones/$tmpzone:getRecordSet?name=$L.$zone.&type=SOA"
    req GET "/zones/$tmpzone:listRecordSets?pageSize=1"
    req POST "/zones/$tmpzone:updateRecordSets" "$(jq -cn --arg n "x.$L.$zone." '{additions:[{name:$n,type:"A",ttl:"60",data:["192.0.2.1"]}]}')"
    say "   (a 200 here would mean a write went to a deleted zone: check the folder by hand)"
    req GET "/zones?folderId=$folder&pageSize=1000"
    say "   the folder lists the deleted zone: $(jq -r --arg z "$L.$zone." '[.dnsZones[]? | select(.zone==$z)] | length > 0' <<<"$body" 2>/dev/null)"
    ;;
  page)
    if [ "$sub" = drop ]; then
      drop_matching "^pg[0-9]+\\.zwprobe-[0-9a-f]{8}\\.$zre\\.$"
      exit 0
    fi
    keep=1
    say ""; say "# 1001 A record sets in one updateRecordSets"
    adds() { jq -cn --arg b "$L.$zone." --argjson from "$1" --argjson to "$2" \
      '{additions:[range($from;$to) | {name:("pg\(.).\($b)"),type:"A",ttl:"60",data:["192.0.2.1"]}]}'; }
    pause=0 req POST "/zones/$zid:updateRecordSets" "$(adds 0 1001)"
    done_at="$(jq -r '.done // "no answer"' <<<"$body" 2>/dev/null)"; first="$status"
    if [ "$status" != 200 ]; then
      say "   refused in one call: written in chunks of 500 instead"
      for from in 0 500 1000; do
        to=$((from + 500)); [ $to -gt 1001 ] && to=1001
        req POST "/zones/$zid:updateRecordSets" "$(adds $from $to)"
        say "   chunk $from..$to: status $status, done in its answer: $(jq -r '.done // "?"' <<<"$body" 2>/dev/null)"
      done
    fi
    op="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
    if [ "$(jq -r '.done // false' <<<"$body" 2>/dev/null)" != true ] && [ -n "$op" ]; then
      base="$opbase"
      for i in $(seq 1 30); do
        req GET "/$op"; [ "$(jq -r '.done // false' <<<"$body")" = true ] && { say "   done after $i polls"; break; }
        sleep 1
      done
      base="$dnsbase"
    fi
    sleep 3
    say ""; say "# the listing by plain requests, pageSize=1000, following the token"
    tok=""; pages=0; pnames="[]"
    for _p in $(seq 1 10); do
      req GET "/zones/$zid:listRecordSets?pageSize=1000${tok:+&pageToken=$tok}"
      pages=$((pages + 1))
      say "   page $pages: $(jq -r '.recordSets|length' <<<"$body") record sets, nextPageToken $(jq -r 'if .nextPageToken then "present" else "absent" end' <<<"$body")"
      pnames="$(jq -c --argjson a "$pnames" --arg l ".$L.$zone." '$a + [.recordSets[]? | select(.name|endswith($l)) | .name]' <<<"$body")"
      tok="$(jq -rj '.nextPageToken // empty' <<<"$body" | jq -sRr @uri)"
      [ -n "$tok" ] || break
    done
    total="$(jq length <<<"$pnames")"; uniq="$(jq "unique|length" <<<"$pnames")"
    say "   ours listed: $total, distinct: $uniq, pages: $pages"
    say ""; say "NEXT: run live_yandex_cloud_read_only, then: $0 page drop"
    summary="summary: one call of 1001 additions: status $first, done in its answer: $done_at; listing: $pages pages, $total of ours, $uniq distinct (1001 written)"
    ;;

  foreign)
    if [ "$sub" = drop ]; then
      drop_matching "^ff-[a-z0-9-]+\\.zwprobe-[0-9a-f]{8}\\.$zre\\.$"
      exit 0
    fi
    keep=1
    say ""; say "# forms the client never sends, by plain requests (kept for the client's read)"
    f() { add "$1.$L.$zone." 60 "$2" "$3"; say "   $1 $2 $3 -> $status"; results+=("$1=$status"); }
    results=()
    f ff-host A 192.0.2.50
    f ff-cname CNAME 'target.example.net'
    f ff-mx MX '10 mx.example.net'
    f ff-mx-at MX '10 @'
    f ff-srv SRV '10 20 5060 sip.example.net'
    f ff-srv-at SRV '10 20 5060 @'
    f ff-https HTTPS '1 svc.example.net alpn=h2'
    f ff-svcb SVCB '1 svc.example.net alpn=h2'
    f ff-svcb-at SVCB '1 @ alpn=h2'
    f ff-ns NS 'ns.example.net'
    f ff-ns-dot NS 'ns.example.net.'
    f ff-ns-at NS '@'
    f ff-ptr PTR 'ptr.example.net'
    f ff-ptr-at PTR '@'
    f ff-aname-abs ANAME "ff-host.$L.$zone"
    f ff-aname-rel ANAME "ff-host.$L"
    f ff-aname-at ANAME '@'
    f ff-caa CAA '0 issue "ca.example.net; account=\"x\""'
    sleep 3
    listed
    jq -c '.[] | {name,type,data}' <<<"$mine" | sed 's/^/   LISTED /' | tee -a "$log"
    say ""; say "# what the name servers serve (after 20 s)"
    sleep 20
    for q in "ff-cname CNAME" "ff-mx MX" "ff-mx-at MX" "ff-srv SRV" "ff-srv-at SRV" "ff-https HTTPS" "ff-svcb SVCB" "ff-svcb-at SVCB" "ff-ptr PTR" "ff-ptr-at PTR" "ff-caa CAA"; do
      set -- $q; say "# served $1 $2"; ask_dns "$1.$L.$zone" "$2"
    done
    for n in ff-ns ff-ns-dot ff-ns-at; do say "# served $n NS (the referral is in the authority section)"; ask_dns "$n.$L.$zone" NS authority; done
    for n in ff-aname-abs ff-aname-rel ff-aname-at; do
      for t in A AAAA; do say "# served $n $t"; ask_dns "$n.$L.$zone" "$t"; done
    done
    say ""; say "NEXT: ZONEWRIGHT_LIVE_YANDEX_CLOUD_FOREIGN=$L, run live_yandex_cloud_foreign_forms, then: $0 foreign drop"
    summary="summary: label $L; writes: ${results[*]}"
    ;;

  values)
    say ""; say "# forms the client refuses or reads as non-canonical: accepted or refused, stored, served"
    results=()
    v() { add "$1.$L.$zone." 60 "$2" "$3"; say "   $1 $2 -> $status"; results+=("$1=$status"); [ "$status" = 200 ] && accepted+=("$1 $2"); }
    accepted=()
    long600="$(printf 'q%.0s' $(seq 1 280))\\\"$(printf 'r%.0s' $(seq 1 280))\\195\\169"
    v vv-caa-bs CAA '0 issue "ca\\example.net"'
    v vv-caa-utf CAA '0 issue "cé.example.net"'
    v vv-caa-tbs CAA '0 tbs "x"'
    v vv-https-ech HTTPS '1 . ech=AAAA'
    v vv-https-echconfig HTTPS '1 . echconfig=AAAA'
    v vv-https-key HTTPS '1 . key65000=abc'
    v vv-svcb-ech SVCB '1 . ech=AAAA'
    v vv-svcb-echconfig SVCB '1 . echconfig=AAAA'
    v vv-svcb-key SVCB '1 . key65000=abc'
    v vv-cname-esc CNAME 'a\.b.example.net.'
    v vv-txt-qu TXT '"a"b'
    v vv-txt-uq TXT 'a"b"'
    v vv-txt-open TXT '"abc'
    v vv-txt-mid TXT 'a"b'
    v vv-txt-600 TXT "\"$long600\""
    sleep 3
    listed
    jq -c '.[] | {name,type,data}' <<<"$mine" | cut -c1-1500 | sed 's/^/   LISTED /' | tee -a "$log"
    sleep 20
    for a in "${accepted[@]}"; do set -- $a; say "# served $1 $2"; ask_dns "$1.$L.$zone" "$2"; done
    summary="summary: ${results[*]}"
    ;;

  answers)
    say ""; say "# answers the mock invents"
    results=()
    get "x.$L.example.net." A; results+=("getRecordSet outside the zone=$status")
    get "x.$L.example.net" A; results+=("getRecordSet outside the zone, no dot=$status")
    add "mix.$L.$zone." 60 A 192.0.2.1
    add "mix.$L.$zone." 60 CNAME target.example.net.; results+=("CNAME next to A=$status")
    add "aaaa.$L.$zone." 60 AAAA 2001:db8::zz; results+=("bad AAAA=$status")
    add "tlsa1.$L.$zone." 60 TLSA '3 1 1 xyz'; results+=("TLSA bad hex=$status")
    add "tlsa2.$L.$zone." 60 TLSA '3 1'; results+=("TLSA two fields=$status")
    add "ord-b.$L.$zone." 60 A 192.0.2.2
    add "ord-a.$L.$zone." 60 A 192.0.2.3
    add "two.$L.$zone." 60 A 192.0.2.4 192.0.2.5
    filter="$(jq -rn --arg n "ord-a.$L.$zone." '"name=\"\($n)\""|@uri')"
    req GET "/zones/$zid:listRecordSets?filter=$filter"; results+=("filter=$status $(jq -r '.recordSets|length' <<<"$body" 2>/dev/null) sets")
    req GET "/zones/$zid:listRecordSets"
    results+=("no pageSize=$status $(jq -r '.recordSets|length' <<<"$body" 2>/dev/null) sets, token $(jq -r 'if .nextPageToken then "present" else "absent" end' <<<"$body" 2>/dev/null)")
    order="$(jq -r --arg l ".$L.$zone." '[.recordSets[]? | select(.name|endswith($l)) | .name | split(".")[0]] | join(",")' <<<"$body" 2>/dev/null)"
    results+=("listing order=$order (created: mix, ord-b, ord-a, two)")
    req GET "/zones/$zid:fooBar"; results+=("unknown method=$status")
    req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg n "two.$L.$zone." '{deletions:[{name:$n,type:"A",ttl:"61",data:["192.0.2.4","192.0.2.5"]}]}')"
    results+=("deletion with another TTL=$status")
    req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg n "two.$L.$zone." '{deletions:[{name:$n,type:"A",ttl:"60",data:["192.0.2.5","192.0.2.4"]}]}')"
    results+=("deletion with the data in another order=$status")
    summary="summary: ${results[*]}"
    ;;
esac
