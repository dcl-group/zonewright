#!/usr/bin/env bash
# Probes of release 0.5.0 for Selectel v2: the kept TXT forms of design item 45 (open point 45),
# by plain requests whose answer bodies are kept in the log (the crate never logs a body).
#
# Run by the maintainer only, one mode at a time.
#
#   live/scripts/live-probe-050-selectel_v2.sh kept      the kept TXT forms not yet observed, each in
#                                                  an rrset of its own: `"a" "" "b"`, `"" "x"`, one
#                                                  string of 255 alone, `"<255>" "<255>" "x"`,
#                                                  `"a " "b"`; created (or the refusal), read by id,
#                                                  listed, and the strings every name server serves
#   live/scripts/live-probe-050-selectel_v2.sh cleanup   deletes every rrset whose name holds, as one
#                                                  whole label, exactly `<prefix>-p050-<8 hex digits>`
#                                                  (what an interrupted run of this script left), and
#                                                  prints what is left
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS,
# _CREDENTIALS, _ZONE and _PREFIX. Every name is below one label `<prefix>-p050-<8 hex digits>` of
# the zone, never at the zone itself; what a run creates is deleted by the ID the create answered,
# also when the run stops, and what is left under the label is printed. After a rate refusal (429)
# nothing more is sent, not even the cleanup: the log lists what is left for removal by hand. The
# log (in $ZW_LIVE_LOGS, default live-logs/) holds zone names and provider answers, never the
# password or the token.
#
# Never add `set -x` here: it would print the credentials.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"

die() { echo "probe: $*" >&2; exit 2; }
case "$mode" in kept | cleanup) ;; *) sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac

[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_SELECTEL_V2_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_SELECTEL_V2_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines
prefix="${ZONEWRIGHT_LIVE_SELECTEL_V2_PREFIX:-}"
[[ "$prefix" =~ ^zw[a-z0-9-]{0,30}$ ]] || die "ZONEWRIGHT_LIVE_SELECTEL_V2_PREFIX must be one label that begins with zw"

mkdir -p "$logdir"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-selectel_v2-probe-050-$mode.log"
say() { echo "$*" | tee -a "$log"; }

S="$ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS"
base="$(jq -r '.base_url // "https://api.selectel.ru/domains/v2"' <<<"$S")"
idurl="$(jq -r '.auth_url // "https://cloud.api.selcloud.ru/identity/v3"' <<<"$S")"
[ "$base" = "https://api.selectel.ru/domains/v2" ] && [ "$idurl" = "https://cloud.api.selcloud.ru/identity/v3" ] \
  || die "the settings override an endpoint URL; the probe sends credentials only to the provider's own endpoints"
zone="${ZONEWRIGHT_LIVE_SELECTEL_V2_ZONE%.}"
L="$prefix-p050-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
say "# selectel_v2 probe 0.5.0 $mode, zone $zone, label $L, $(date -u +%FT%TZ)"

# The token request: its body holds the password and its answer the token, so neither is logged.
tokenreq="$(jq -cn '($ENV.ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_SELECTEL_V2_CREDENTIALS|fromjson) as $c |
  {auth:{identity:{methods:["password"],password:{user:{name:$s.username,domain:{name:($s.user_domain_name // $s.account_id)},password:$c.password}}},
         scope:{project:(if $s.project_id then {id:$s.project_id} else {name:$s.project_name,domain:{name:$s.account_id}} end)}}}')"
auth="$(curl -sS --max-time 40 -o /dev/null -D - -H 'Content-Type: application/json' --data-binary @- "$idurl/auth/tokens" <<<"$tokenreq" \
  | tr -d '\r' | awk 'tolower($1)=="x-subject-token:"{print $2}')"
unset tokenreq
[ -n "$auth" ] || die "no token from the identity service (check the settings and the password)"
say "   token obtained (not logged)"

# Answers are logged without identifiers of the project or the account.
scrub() { jq -c 'walk(if type == "object" then del(.project_id, .account_id, .project, .user) else . end)' 2>/dev/null; }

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

# req <METHOD> <path> [json body]: one request; the answer body goes to $body, the status to
# $status, both to the log. The token goes to curl on stdin, never on its command line. After a
# rate refusal it sends nothing: the run ends there, or, inside the exit cleanup, the call returns
# 1 with $status empty.
req() {
  local method="$1" path="$2" data="${3:-}" out
  if rate_refused; then status=""; body=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
  say ""
  say "## $method $path"
  [ -z "$data" ] || say "   body: $(cut -c1-1500 <<<"$data")"
  local args=(-sS --max-time 40 -K - -X "$method" -w '\n%{http_code}')
  [ -z "$data" ] || args+=(-H 'Content-Type: application/json' --data-binary "$data")
  out="$( { printf 'header = "X-Auth-Token: %s"\n' "$auth"
            [ -z "${extra:-}" ] || printf 'header = "%s"\n' "$extra"; } | curl "${args[@]}" "$base$path" 2>&1)"
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
  [ "$status" = "$out" ] && body=""
  say "   status: $status"
  if [ -n "$body" ]; then
    { scrub <<<"$body" || echo "$body"; } | cut -c1-6000 | sed 's/^/   /' | tee -a "$log"
  fi
  if [ "$status" = 429 ]; then refuse; [ "$exiting" = 1 ] || exit 3; return 1; fi
  sleep 0.4
}

# The delegation as a public resolver states it.
servers() { dig +short NS "$zone." @1.1.1.1 | sort; }

# strings: the TXT records of `dig +short` on stdin, each as its character-strings with their
# lengths in octets (`[3]"abc"`; a long string as its length and its first characters).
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

# served <fqdn>: waits up to 180 s until every name server answers the name, then prints each
# server's records as strings.
served() {
  local deadline=$(( $(date +%s) + 180 )) missing ns
  while :; do
    missing=0
    for ns in $(servers); do
      dig +norecurse +short TXT "$1." "@$ns" | grep -q . || missing=$((missing + 1))
    done
    [ "$missing" -eq 0 ] && break
    [ "$(date +%s)" -ge "$deadline" ] && break
    sleep 10
  done
  for ns in $(servers); do
    say "   SERVED by $ns: $(dig +norecurse +short TXT "$1." "@$ns" | strings | tr '\n' ';' | cut -c1-900)"
  done
}

req GET "/zones?filter=$zone&limit=1000&offset=0"
zid="$(jq -r --arg z "$zone." '.result[]? | select(.name==$z) | .id' <<<"$body" 2>/dev/null | head -1)"
[ -n "$zid" ] || die "the zone $zone is not in the project's zone listing"

ids=()
names=()   # "name type" of each rrset in `ids`, for a list of what is left by hand
created=0
refused=0
managed_uuid="5d3c1e2a-7b4f-4c1d-9a8e-0f1e2d3c4b5a"

# del_id <id>: deletes one rrset; an rrset the provider marks as managed needs the header.
del_id() {
  extra="" req DELETE "/zones/$zid/rrset/$1" || return 1
  case "$status" in
    2?? | 404) ;;
    *) extra="X-Managed-By: $managed_uuid" req DELETE "/zones/$zid/rrset/$1" || return 1 ;;
  esac
}

# The rrsets whose name holds a label below the zone that matches the regex $1 as a whole
# (`^...$`), as `id name type` lines.
matching() {
  local offset=0 out="" page
  while :; do
    req GET "/zones/$zid/rrset?limit=1000&offset=$offset" >/dev/null || break
    page="$(jq -r --arg re "$1" --arg z "${zone,,}" '
      def labels: ascii_downcase | rtrimstr(".") | if . == $z then [] else rtrimstr("." + $z) | split(".") end;
      .result[]? | select(.name | labels | any(test($re))) | "\(.id) \(.name) \(.type)"' <<<"$body" 2>/dev/null)"
    out+="$page"$'\n'
    [ "$(jq -r '.next_offset // 0' <<<"$body" 2>/dev/null)" -gt 0 ] 2>/dev/null || break
    offset="$(jq -r '.next_offset' <<<"$body")"
  done
  sed '/^$/d' <<<"$out"
}

cleanup() {
  exiting=1
  local id i k=0 left="" byhand=() list
  if [ "$mode" = cleanup ]; then
    rate_refused && say "summary: cleanup: stopped by a rate refusal after ${n:-0} rrsets deleted; run it again once the refusal has ended"
    rm -rf "$ratedir"
    return
  fi
  if ! rate_refused; then
    say ""; say "# cleanup: delete by the ID each create answered"
    for id in "${ids[@]}"; do del_id "$id" || break; k=$((k + 1)); done
    ids=("${ids[@]:k}"); names=("${names[@]:k}")
  fi
  if ! rate_refused; then
    left="$(matching "^$L\$" | cut -d' ' -f2- | tr '\n' ',')"
    rate_refused || say "   left under $L: ${left:-nothing}"
  fi
  if rate_refused; then
    say ""; say "# STOPPED BY A RATE REFUSAL: nothing more is sent; remove by hand once the refusal has ended:"
    for ((i = 0; i < ${#ids[@]}; i++)); do byhand+=("${names[$i]} id ${ids[$i]}"); done
    for i in "${byhand[@]}"; do say "   LEFT: $i"; done
    list="nothing listed"
    [ "${#byhand[@]}" = 0 ] || { list="$(printf '%s, ' "${byhand[@]}")"; list="${list%, }"; }
    say "summary: $mode: created $created, refused $refused; stopped by a rate refusal; left for removal by hand: $list"
  else
    say "summary: $mode: created $created, refused $refused, left under the label: ${left:-none}"
  fi
  rm -rf "$ratedir"
}
trap cleanup EXIT

if [ "$mode" = cleanup ]; then
  # The prefix is one label of [a-z0-9-] (checked above): it holds no regex metacharacter, and `-`
  # is literal outside brackets. A name matches only with the exact label of a probe run.
  say ""; say "# cleanup mode: every rrset whose name holds the label $prefix-p050-<8 hex digits>"
  found="$(matching "^$prefix-p050-[0-9a-f]{8}\$")"
  rate_refused && exit 3
  n=0
  while read -r id name type; do
    [ -n "$id" ] || continue
    say "   deleting $name $type"
    del_id "$id"; n=$((n + 1))
  done <<<"$found"
  left="$(matching "^$prefix-p050-[0-9a-f]{8}\$" | cut -d' ' -f2- | tr '\n' ',')"
  rate_refused && exit 3
  say "summary: cleanup: $n rrsets deleted; left: ${left:-nothing}"
  exit 0
fi

mk() { # <relative name> <content>...: one TXT rrset, TTL 60; its ID kept for the cleanup
  local n="$1"; shift
  local recs; recs="$(jq -cn '$ARGS.positional | map({content:., disabled:false})' --args "$@")"
  local fqdn="$n.$L.$zone."
  req POST "/zones/$zid/rrset" "$(jq -cn --arg n "$fqdn" --argjson r "$recs" '{name:$n,type:"TXT",ttl:60,records:$r}')"
  local id; id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
  if [ -n "$id" ]; then
    ids+=("$id"); names+=("$fqdn TXT"); created=$((created + 1))
    say "   CREATED $n: stored records $(jq -c '[.records[].content]' <<<"$body" | cut -c1-900)"
    req GET "/zones/$zid/rrset/$id"
    say "   READ BY ID $n: $(jq -c '[.records[].content]' <<<"$body" | cut -c1-900)"
    made+=("$n")
  else
    refused=$((refused + 1))
    say "   REFUSED $n: $status $(jq -c '.' <<<"$body" 2>/dev/null | cut -c1-500)"
  fi
}

case "$mode" in
  kept)
    x255="$(printf 'a%.0s' $(seq 1 255))"
    made=()
    say ""; say "# design 6.1: kept TXT forms, each in an rrset of its own, TTL 60"
    mk k-empty-mid '"a" "" "b"'
    mk k-empty-first '"" "x"'
    mk k-255-alone "\"$x255\""
    mk k-255-255-x "\"$x255\" \"$x255\" \"x\""
    mk k-space-end '"a " "b"'
    say ""; say "# as the listing states them"
    req GET "/zones/$zid/rrset?limit=1000&offset=0" >/dev/null
    jq -c --arg l ".$L.$zone." '.result[]? | select(.name|ascii_downcase|endswith($l)) | {name,type,ttl,records:[.records[]|.content]}' <<<"$body" 2>/dev/null \
      | cut -c1-1500 | sed 's/^/   LISTED /' | tee -a "$log"
    say ""; say "# what every name server serves (strings with their lengths in octets)"
    for n in "${made[@]}"; do
      say "   $n:"
      served "$n.$L.$zone"
    done
    ;;
esac
