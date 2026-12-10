#!/usr/bin/env bash
# Probes of release 0.5.0 for nic.ru: the kept TXT forms of design item 45, by plain requests whose
# answer bodies are kept in the log (the crate never logs a body).
#
# Run by the maintainer only, one mode at a time.
#
#   live/scripts/live-probe-050-nicru.sh kept      the kept TXT forms not yet observed, each a record at
#                                            a name of its own under the label, one PUT each (so a
#                                            refusal is its own): strings of 255, 255 and `x`; one
#                                            string of 510; strings of 254 and `x`; `x` and a string
#                                            of 255 (a string of 255 last); then one commit, the
#                                            listing, and the strings every name server serves
#   live/scripts/live-probe-050-nicru.sh cleanup   deletes every record whose name holds, as one
#                                            whole label, exactly `<prefix>-p050-<8 hex digits>`,
#                                            and commits
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_NICRU_SETTINGS,
# _CREDENTIALS, _ZONE and _PREFIX. Every name is below one label `<prefix>-p050-<8 hex digits>`,
# never the zone itself. A mode refuses to start when the zone has staged changes, and at its end
# (also on an error) rolls back whatever is still staged, deletes its own records by id, commits
# that and prints `has-changes`. After a rate refusal (429) nothing more is sent, not even that
# cleanup: the log lists what is left for removal by hand. The log holds zone names and provider
# answers, never the credential.
#
# Never add `set -x` here: it would print the credentials.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
die() { echo "probe: $*" >&2; exit 2; }
cmd="${1:-}"
case "$cmd" in kept | cleanup) ;; *) sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_NICRU_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_NICRU_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines
prefix="${ZONEWRIGHT_LIVE_NICRU_PREFIX:-}"
[[ "$prefix" =~ ^zw[a-z0-9-]{0,30}$ ]] || die "ZONEWRIGHT_LIVE_NICRU_PREFIX must be one label that begins with zw"
mkdir -p "$logdir"
hex="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-nicru-probe-050-$cmd.log"
say() { echo "$*" | tee -a "$log"; }
base="https://api.nic.ru/dns-master"
zone="${ZONEWRIGHT_LIVE_NICRU_ZONE%.}"
L="$prefix-p050-$hex"
# What the cleanup at exit deletes: the records whose name holds a label that matches the regex
# `match` as a whole: this run's label, or in `cleanup` mode the exact form of a probe run's label.
# The prefix is one label of [a-z0-9-] (checked above): it holds no regex metacharacter, and `-` is
# literal outside brackets.
match="^$L\$"; match_what="$L"
if [ "$cmd" = cleanup ]; then match="^$prefix-p050-[0-9a-f]{8}\$"; match_what="$prefix-p050-<8 hex digits>"; fi
say "# nicru probe 0.5.0 $cmd, zone $zone, label $L, $(date -u +%FT%TZ)"

# The token: the OAuth password grant, every secret passed to curl on stdin, never printed.
grant() {
  jq -rn '($ENV.ZONEWRIGHT_LIVE_NICRU_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_NICRU_CREDENTIALS|fromjson) as $c
    | def q: gsub("\\\\";"\\\\") | gsub("\"";"\\\"");
      "data-urlencode = \"grant_type=password\"\ndata-urlencode = \"username=\($s.username|q)\"\ndata-urlencode = \"password=\($c.password|q)\"\ndata-urlencode = \"client_id=\($c.client_id|q)\"\ndata-urlencode = \"client_secret=\($c.client_secret|q)\"\ndata-urlencode = \"scope=\($s.scope // ".+:/dns-master/.+"|q)\""'
}
auth="Bearer $(grant | curl -sS --max-time 40 -K - -X POST "https://api.nic.ru/oauth/token" | jq -r '.access_token // empty' 2>/dev/null)"
[ "$auth" != "Bearer " ] || die "no token from nic.ru"
say "   token obtained (not logged)"

# A rate refusal ends the run (TESTING_PROVIDERS.md, section 10, rule 4): `xreq` and `put` send
# nothing after it, not even the cleanup, which prints instead what is left for removal by hand.
# No request is sent from a subshell here; the marker file would carry a refusal met in one.
ratedir="$(mktemp -d "${TMPDIR:-/tmp}/zwprobe.XXXXXX")"
trap 'rm -rf "$ratedir"' EXIT
rate_stop=0
exiting=0
rate_refused() { [ "$rate_stop" = 1 ] || { [ -e "$ratedir/refused" ] && rate_stop=1; }; }
refuse() { rate_stop=1; : >"$ratedir/refused"; say "   RATE REFUSED: no further request" >&2; }

# xreq and put: after a rate refusal they send nothing; the run ends there, or, inside the exit
# cleanup, the call returns 1 with $status empty.
xreq() { # <METHOD> <path>: one request, XML answer to the log
  local method="$1" path="$2" out
  if rate_refused; then status=""; body=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
  say ""; say "## $method $path"
  out="$(printf 'header = "Authorization: %s"\n' "$auth" | curl -sS --max-time 60 -K - -X "$method" -w '\n%{http_code}' "$base$path" 2>&1)"
  status="${out##*$'\n'}"; body="${out%$'\n'*}"
  say "   status: $status"
  printf '%s\n' "$body" | tr -d '\r' | sed 's/></>\n</g' | grep -vE '^\s*$' | grep -vE '<(rr|name|idn-name|ttl|type|a|aaaa|string|txt|ns|soa|mname|rname|serial|refresh|retry|expire|minimum|cname|mx|preference|exchange|srv|priority|weight|port|target)[ >]|</' | cut -c1-400 | sed 's/^/   /' | tee -a "$log"
  if [ "$status" = 429 ]; then refuse; [ "$exiting" = 1 ] || exit 3; return 1; fi
  sleep 1
}
errors_of() {
  printf '%s %s' "$status" "$(printf '%s' "$body" | tr -d '\r\n' | grep -oE '<(status|error)[^>]*>[^<]*' | tr '\n' '|' | cut -c1-400)"
}
put() { # <xml of one rr>: one PUT of it
  local out request
  if rate_refused; then status=""; body=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
  say ""; say "## PUT $recs/records"; say "   body: $(printf '%s' "$1" | sed -E 's/(a{12})a+/\1.../g; s/(b{12})b+/\1.../g' | cut -c1-600)"
  request="$(mktemp)"
  printf '<?xml version="1.0" encoding="UTF-8"?><request><rr-list>%s</rr-list></request>' "$1" >"$request"
  out="$(printf 'header = "Authorization: %s"\nheader = "Content-Type: text/xml"\n' "$auth" \
    | curl -sS --max-time 60 -K - -X PUT --data-binary @"$request" -w '\n%{http_code}' "$base$recs/records" 2>&1)"
  rm -f "$request"
  status="${out##*$'\n'}"; body="${out%$'\n'*}"
  say "   answer: $(errors_of)"
  if [ "$status" = 429 ]; then refuse; [ "$exiting" = 1 ] || exit 3; return 1; fi
  sleep 1
}
# has_changes: `has-changes` of the test zone, selected by its name (as the service is above), in
# the `/zones` listing in $body; `?` when the zone is not in it.
has_changes() {
  python3 -I -c 'import sys,xml.etree.ElementTree as E
z = sys.argv[1]
print(next((n.get("has-changes") for n in E.fromstring(sys.stdin.read()).iter("zone") if n.get("name") == z), "?"))' "$zone" <<<"$body" 2>/dev/null || echo "?"
}
listed() { # the records under the label in the listing in $body: name, ttl, strings with lengths
  python3 -I -c '
import sys, xml.etree.ElementTree as E
H = sys.argv[1]
for rr in E.fromstring(sys.stdin.read()).iter("rr"):
    n = rr.findtext("name") or ""
    if H not in n.lower(): continue
    strings = ["[%d]%r" % (len((s.text or "").encode()), (s.text or "")[:12] + ("..." if len(s.text or "") > 12 else "")) for s in rr.iter("string")]
    print("   LISTED", repr(n), "ttl", rr.findtext("ttl"), rr.findtext("type"), "%d strings:" % len(strings), " ".join(strings))' "$L" <<<"$body" | tee -a "$log"
}
strings() { # the TXT records of `dig +short` on stdin as their strings with lengths in octets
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
servers() { dig +short NS "$zone." @1.1.1.1 | sort; }

say ""; say "# the delegation, as a public resolver sees it: $(servers | tr '\n' ' ')"
xreq GET "/zones"
svc="$(python3 -I -c '
import sys, xml.etree.ElementTree as E
z = sys.argv[1]
for n in E.fromstring(sys.stdin.read()).iter("zone"):
    if n.get("name") == z: print(n.get("service") or ""); break' "$zone" <<<"$body")"
[ -n "$svc" ] || die "the zone $zone is not in the listing"
[ "$(has_changes)" = false ] || die "the zone holds staged changes already: discard them first"
recs="/services/$svc/zones/$zone"

summary=""
tried=()   # "name type" of every record the mode `kept` sent a PUT for
cleanup() {
  exiting=1
  local ids id i list left
  if ! rate_refused; then
    say ""; say "# cleanup: roll back what is staged, delete the records whose name holds the label $match_what, commit"
    if xreq POST "$recs/rollback" && xreq GET "$recs/records" && [ "$status" = 200 ] && ids="$(python3 -I -c '
import re, sys, xml.etree.ElementTree as E
H, Z = re.compile(sys.argv[1]), sys.argv[2].lower()
for n in E.fromstring(sys.stdin.read()).iter("rr"):
    name = (n.findtext("name") or "").lower().rstrip(".")
    if name == Z or name == "@": continue
    if name.endswith("." + Z): name = name[:-len(Z) - 1]
    if any(H.fullmatch(l) for l in name.split(".")): print(n.get("id"))' "$match" "$zone" <<<"$body")"; then
      for id in $ids; do xreq DELETE "$recs/records/$id" || break; done
      if [ -n "$ids" ] && ! rate_refused; then xreq POST "$recs/commit"; fi
      if ! rate_refused && xreq GET "/zones"; then
        left="$(has_changes)"
        say "# deleted $(wc -w <<<"$ids") records; has-changes after the cleanup: $left"
        say "summary: $cmd: ${summary:-see above}; has-changes after the cleanup: $left"
      fi
    elif ! rate_refused; then
      # A failed rollback answer is no failure here (the records are read next); a failed or
      # malformed listing is: it never reads as "nothing".
      say "# the record listing failed ($status): what is left under the label $match_what cannot be told"
      for i in "${tried[@]}"; do say "   MAY EXIST: $i (if it was committed; delete it by hand)"; done
      list="the records of the label $match_what cannot be told"
      [ "${#tried[@]}" = 0 ] || list="MAY EXIST: $(printf '%s, ' "${tried[@]}")"; list="${list%, }"
      say "summary: $cmd: ${summary:-did not finish}; THE RECORD LISTING FAILED; $list"
    fi
  fi
  if rate_refused; then
    say ""; say "# STOPPED BY A RATE REFUSAL: nothing more is sent; once the refusal has ended, by hand:"
    say "   the zone may hold staged changes of this run: roll them back (POST $recs/rollback)"
    for i in "${tried[@]}"; do say "   LEFT: $i (if it was committed)"; done
    list="staged changes, if any"
    [ "${#tried[@]}" = 0 ] || list+=", $(printf '%s, ' "${tried[@]}")"; list="${list%, }"
    [ "$cmd" != cleanup ] || list+="; then run the cleanup again"
    say "summary: $cmd: ${summary:-did not finish}; stopped by a rate refusal; left for removal by hand: $list"
  fi
  rm -rf "$ratedir"
}
trap cleanup EXIT

if [ "$cmd" = cleanup ]; then
  summary="cleanup of the records whose name holds the label $match_what"
  exit 0
fi

wait_all() { # <fqdn> <minutes>: until every name server answers it
  local minutes="$2" try ns missing
  say ""; say "# waiting up to $minutes minutes for $1 TXT at every name server"
  for try in $(seq 1 $((minutes * 6))); do
    missing=0
    for ns in $(servers); do [ -n "$(dig +norec +short TXT "$1." "@$ns")" ] || missing=$((missing + 1)); done
    if [ "$missing" = 0 ]; then say "   served everywhere after about $((try * 10)) s"; return 0; fi
    sleep 10
  done
  say "   not served by every name server within $minutes minutes"
}

x255="$(printf 'a%.0s' $(seq 1 255))"
x254="$(printf 'a%.0s' $(seq 1 254))"
x510="$(printf 'b%.0s' $(seq 1 510))"
rr() { printf '<rr><name>%s</name><ttl>60</ttl><type>TXT</type><txt>%s</txt></rr>' "$1.$L" "$2"; }
s() { printf '<string>%s</string>' "$1"; }
say ""; say "# design 6.1: kept TXT forms, one PUT each, TTL 60"
taken=()
for form in "k1|$(s "$x255")$(s "$x255")$(s x)" "k2|$(s "$x510")" "k3|$(s "$x254")$(s x)" "k4|$(s x)$(s "$x255")"; do
  tried+=("${form%%|*}.$L.$zone TXT")
  put "$(rr "${form%%|*}" "${form#*|}")"
  [ "$status" = 200 ] && taken+=("${form%%|*}")
done
say ""; say "# taken: ${taken[*]:-none}"
if [ "${#taken[@]}" -gt 0 ]; then
  xreq POST "$recs/commit"
  say "   commit: $(errors_of)"
  xreq GET "$recs/records"
  say ""; say "# as listed after the commit"
  listed
  wait_all "${taken[0]}.$L.$zone" 15
  for n in "${taken[@]}"; do
    for ns in $(servers); do
      say "   SERVED $n by $ns: $(dig +norec +short TXT "$n.$L.$zone." "@$ns" | strings | tr '\n' ';' | cut -c1-900)"
    done
  done
fi
summary="kept: ${#taken[@]} of 4 forms taken (${taken[*]:-none}); per form above"
