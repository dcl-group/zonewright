#!/usr/bin/env bash
# Probes of release 0.5.0 for Porkbun: the kept TXT forms of design item 45 and the DS question of
# design item 55, by plain requests whose answer bodies are kept in the log (the crate never logs a
# body).
#
# Run by the maintainer only, one mode at a time.
#
#   live/scripts/live-probe-050-porkbun.sh kept      the kept TXT forms not yet observed, each a record at
#                                              a name of its own under the label: `"a" "" "b"`,
#                                              `"a""b"`, three strings of exactly 255 octets; created
#                                              (or the refusal), read by id, listed, and the strings
#                                              every name server serves
#   live/scripts/live-probe-050-porkbun.sh ds        a DS record at a name below the label without an NS
#                                              set there, then an NS record and a DS record at another
#                                              name below the label (a delegation): the answers, the
#                                              record as read and listed, the referral and the DS each
#                                              name server serves
#   live/scripts/live-probe-050-porkbun.sh cleanup   deletes every record of the zone whose name holds,
#                                              as one whole label, exactly
#                                              `<prefix>-p050-<8 hex digits>`
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS,
# _ZONE and _PREFIX. Every write is below one label `<prefix>-p050-<8 hex digits>`, never at the
# zone itself, and is deleted by id (also when the script is interrupted). One request a second at
# most. After a rate refusal nothing more is sent, not even the cleanup: the log lists what is
# left for removal by hand. The keys go into the JSON body through `jq` and stdin only, and every
# line written passes `mask`. PROBE_DNS_TIMEOUT (seconds, default 300) bounds each wait for a name
# server.
#
# Never add `set -x` here: it would print the keys.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
case "$mode" in kept | ds | cleanup) ;; *) sed -n '2,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
die() { echo "probe: $*" >&2; exit 2; }
[ "$(stat -c %a "$envfile")" = 600 ] || die "env file must be mode 600"
eval "$(grep -E "^ZONEWRIGHT_LIVE_PORKBUN_[A-Z_]+='.*'\$" "$envfile" | sed 's/^/export /')"
zone="${ZONEWRIGHT_LIVE_PORKBUN_ZONE%.}"
[ -n "$zone" ] || die "ZONEWRIGHT_LIVE_PORKBUN_ZONE is not set"
prefix="${ZONEWRIGHT_LIVE_PORKBUN_PREFIX:-}"
[[ "$prefix" =~ ^zw[a-z0-9-]{0,30}$ ]] || die "ZONEWRIGHT_LIVE_PORKBUN_PREFIX must be one label that begins with zw"
api="https://api.porkbun.com/api/json/v3"
dns_timeout="${PROBE_DNS_TIMEOUT:-300}"
mkdir -p "$logdir"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-porkbun-probe-050-$mode.log"
label="$prefix-p050-$(openssl rand -hex 4)"

# Replaces both keys wherever they appear (an answer that echoes them).
mask() {
  jq -Rr '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $c
    | split($c.api_key) | join("<api_key>") | split($c.secret_api_key) | join("<secret_api_key>")'
}
say() { printf '%s\n' "$*" | mask | tee -a "$log"; }

# The keys and the extra members as one JSON object, on standard output (piped, never printed).
keys() {
  local extra="${1-}"
  [ -n "$extra" ] || extra='{}'
  jq -cn --argjson x "$extra" \
    '($ENV.ZONEWRIGHT_LIVE_PORKBUN_CREDENTIALS|fromjson) as $c | {apikey:$c.api_key, secretapikey:$c.secret_api_key} + $x'
}

# A rate refusal ends the run (TESTING_PROVIDERS.md, section 10, rule 4): `post` sends nothing
# after it, not even the cleanup, which prints instead what is left for removal by hand. The flag
# is set in this shell; the marker file carries a refusal met in a command substitution (a
# subshell, whose variables never reach this shell).
ratedir="$(mktemp -d "${TMPDIR:-/tmp}/zwprobe.XXXXXX")"
trap 'rm -rf "$ratedir"' EXIT
rate_stop=0
exiting=0
rate_refused() { [ "$rate_stop" = 1 ] || { [ -e "$ratedir/refused" ] && rate_stop=1; }; }
refuse() { rate_stop=1; : >"$ratedir/refused"; say "   RATE REFUSED: no further request" >&2; }
# A rate refusal: 429, or the code `RATE_LIMIT_EXCEEDED` (the spec), or a 503 with the HTML page of
# the provider's proxy (observed on 2026-12-07; see `throttled` in the crate's `porkbun/api.rs`).
throttled() {
  [ "$status" = 429 ] && return 0
  [ "$(jq -r '.code // empty' <<<"$body" 2>/dev/null)" = RATE_LIMIT_EXCEEDED ] && return 0
  [ "$status" = 503 ] && [[ "$body" =~ ^[[:space:]]*"<" ]]
}

# post <path> [extra JSON]: sets $status and $body; one request a second at most. After a rate
# refusal it sends nothing: the run ends there, or, inside the exit cleanup, the call returns 1
# with $status empty.
post() {
  local out
  if rate_refused; then status=""; body=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
  sleep 1.1
  out="$(keys "${2-}" | curl -sS --max-time 40 -H 'Content-Type: application/json' -d @- \
    -w '\n%{http_code}' "$api$1" 2>&1)"
  status="$(tail -n1 <<<"$out")"
  body="$(sed '$d' <<<"$out")"
  if throttled; then refuse; [ "$exiting" = 1 ] || exit 3; return 1; fi
}

mapfile -t nss < <(dig +short NS "$zone." @1.1.1.1 | sed 's/\.$//' | sort)
say "# porkbun probe 0.5.0 $mode, label $label, ${#nss[@]} name servers, $(date -u +%FT%TZ)"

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
# timeout has passed; TXT as strings.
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
      sleep 10
    done
    say "   SERVED by $ns after $((now - start)) s: $(cut -c1-900 <<<"${ans:-nothing}")"
  done
}

ids=()
what=()   # "name type" of each record in `ids`, for a list of what is left by hand
# mk <relative name> <type> <content> [ttl]: one create, TTL 600 (the smallest the API takes);
# on success its id is in $id and in `ids`.
mk() {
  local extra
  extra="$(jq -cn --arg n "$1" --arg t "$2" --arg c "$3" --arg l "${4:-600}" '{name:$n, type:$t, content:$c, ttl:$l}')"
  post "/dns/create/$zone" "$extra"
  id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
  say ""
  if [ -n "$id" ]; then
    ids+=("$id"); what+=("$1.$zone $2")
    say "CREATE $(jq -c . <<<"$extra" | cut -c1-300): accepted, id $id"
  else
    say "CREATE $(jq -c . <<<"$extra" | cut -c1-300): REFUSED $status $(cut -c1-500 <<<"$body")"
  fi
}
show() { # <id>: the record as `/dns/retrieve/<zone>/<id>` states it
  post "/dns/retrieve/$zone/$1"
  say "   READ BY ID: $(jq -c '.records[0] | {name, type, content, prio, ttl}' <<<"$body" 2>/dev/null | cut -c1-1200)"
  [ "$(jq -r '.records[0].type' <<<"$body" 2>/dev/null)" = TXT ] && say "      as strings: $(jq -r '.records[0].content' <<<"$body" | strings)"
}
listed() { # every record under the label as the listing states it
  post "/dns/retrieve/$zone"
  jq -c --arg l "$label" '.records[]? | select(.name|contains($l)) | {name, type, content, ttl}' <<<"$body" 2>/dev/null \
    | cut -c1-1200 | while IFS= read -r r; do say "   LISTED $r"; done
}
# The ids of the records whose name holds a label below the zone that matches the regex $1 as a
# whole (`^...$`), as `id name type`, DS first.
matching() {
  post "/dns/retrieve/$zone"
  jq -r --arg re "$1" --arg z "${zone,,}" '
    def labels: ascii_downcase | rtrimstr(".") | if . == $z then [] else rtrimstr("." + $z) | split(".") end;
    .records[]? | select(.name | labels | any(test($re))) | "\(if .type == "DS" then 0 else 1 end) \(.id) \(.name) \(.type)"' <<<"$body" 2>/dev/null | sort -n | cut -d' ' -f2-
}
summary="$mode: did not finish"
cleanup() {
  exiting=1
  local i gone=0 total="${#ids[@]}" left=() list leftover=""
  if [ "${#ids[@]}" -gt 0 ] && ! rate_refused; then
    for ((i = ${#ids[@]} - 1; i >= 0; i--)); do
      post "/dns/delete/$zone/${ids[$i]}" || break
      if [ "$(jq -r '.status // empty' <<<"$body" 2>/dev/null)" = SUCCESS ]; then gone=$((gone + 1)); else say "   delete ${ids[$i]}: $status $(cut -c1-200 <<<"$body")"; fi
      ids=("${ids[@]:0:i}"); what=("${what[@]:0:i}")
    done
    if ! rate_refused; then
      list="$(matching "^$label\$" | cut -d' ' -f2- | tr '\n' ',')"
      rate_refused || say "# deleted $gone of $total; left under the label: $list"
    fi
  fi
  if rate_refused; then
    say ""; say "# STOPPED BY A RATE REFUSAL: nothing more is sent; remove by hand once the refusal has ended:"
    for ((i = ${#ids[@]} - 1; i >= 0; i--)); do left+=("${what[$i]} id ${ids[$i]}"); done
    for i in "${left[@]}"; do say "   LEFT: $i"; done
    [ "$mode" != cleanup ] || summary="cleanup: stopped after ${n:-0} records deleted; run it again once the refusal has ended"
    list="nothing listed"
    [ "${#left[@]}" = 0 ] || { list="$(printf '%s, ' "${left[@]}")"; list="${list%, }"; }
    leftover="; stopped by a rate refusal; left for removal by hand: $list"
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
  say "# cleanup mode: records whose name holds the label $prefix-p050-<8 hex digits>"
  n=0
  found="$(matching "^$prefix-p050-[0-9a-f]{8}\$")"
  while read -r id name type; do
    [ -n "$id" ] || continue
    post "/dns/delete/$zone/$id"
    say "   deleted $name $type: $(jq -r '.status // empty' <<<"$body")"; n=$((n + 1))
  done <<<"$found"
  remaining="$(matching "^$prefix-p050-[0-9a-f]{8}\$" | cut -d' ' -f2- | tr '\n' ',')"
  summary="cleanup: $n records deleted; left: $remaining"
  ;;
kept)
  x255="$(printf 'a%.0s' $(seq 1 255))"
  made=()
  i=0
  while IFS='|' read -r what content; do
    [ -n "$what" ] || continue
    i=$((i + 1))
    content="${content//@X255@/$x255}"
    say ""; say "# k$i: $what"
    mk "k$i.$label" TXT "$content"
    [ -n "$id" ] && { show "$id"; made+=("k$i"); }
  done <<'FORMS'
an empty string between two others|"a" "" "b"
two quoted strings with no space between|"a""b"
three strings of exactly 255 octets|"@X255@" "@X255@" "@X255@"
FORMS
  say ""; say "# as the listing states them"
  listed
  say ""; say "# what every name server serves (strings with their lengths in octets)"
  for n in "${made[@]}"; do say "   $n:"; served "$n.$label.$zone" TXT; done
  summary="kept: ${#made[@]} of $i forms accepted; per form above"
  ;;
ds)
  digest="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  say ""; say "# DS at a name with no NS record (ds-alone.<label>)"
  mk "ds-alone.$label" DS "12345 13 2 $digest"
  [ -n "$id" ] && show "$id"
  say ""; say "# an NS record at deleg.<label>, then a DS record there"
  mk "deleg.$label" NS "ns1.example.net"
  mk "deleg.$label" DS "12345 13 2 $digest"
  if [ -n "$id" ]; then
    show "$id"
    say ""; say "# as the listing states them"
    listed
    post "/dns/retrieveByNameType/$zone/DS/deleg.$label"
    say "   BY NAME AND TYPE: $(jq -c '.records' <<<"$body" 2>/dev/null | cut -c1-600)"
    say ""; say "# DS at each name server"
    served "deleg.$label.$zone" DS
    say "# the referral (authority section) at each name server"
    served "deleg.$label.$zone" NS "+authority"
    summary="ds: DS at a delegation created, read, listed and served; DS without NS above"
  else
    summary="ds: DS at a delegation refused (above)"
  fi
  ;;
esac
