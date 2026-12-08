#!/usr/bin/env bash
# The standard probes of TESTING_PROVIDERS.md (section 6) for nic.ru, and the probes that close the
# open items of the provider. Plain requests whose answer
# bodies are kept (the crate never logs a body).
#
# Run by the maintainer only, one mode at a time, with a
# pause between modes; `wrate` and `rate` last of everything (they can block the account).
#
#   live/scripts/live-probe-std-nicru.sh info     read only: the token answer's numbers, a made-up bearer,
#                                            every zone's service and has-primary, an unknown zone
#                                            and service, the size of the record listing (N2 N7 N23 N24)
#   live/scripts/live-probe-std-nicru.sh expiry   read only: one token, kept until `expires_in` + 60 s
#                                            has passed (about an hour), then used once (N2)
#   live/scripts/live-probe-std-nicru.sh txt      TXT: a space at the start (alone and in a second string),
#                                            & < > ', U+0002, U+001F, U+0080, U+009F, U+FFFE,
#                                            U+FFFF, a string of 1000 octets (N9 N10 N11)
#   live/scripts/live-probe-std-nicru.sh txtlong  one TXT string of 65535 octets: is the zone still published
#                                            afterwards? (it was not on 2026-12-07; run it last)
#   live/scripts/live-probe-std-nicru.sh txtlen   the longest TXT value the zone stays published with: one
#                                            record per length (2000 .. 32000, then bisection to 256
#                                            octets), the value in strings of 255 as the client writes
#                                            it; each committed, waited for (serial and value at every
#                                            name server), deleted and waited for again; stops if
#                                            publication does not come back (1 to 3 hours)
#   live/scripts/live-probe-std-nicru.sh names    SRV names of both forms and outside them, SRV targets
#                                            inside the zone and the zone itself, the SOA element, a
#                                            delegation's referral at every name server (N12 N13 N20 N22)
#   live/scripts/live-probe-std-nicru.sh refusals conflicting edits, each staged, committed, rolled back:
#                                            the answers of the edits and the commits (N5 N6)
#   live/scripts/live-probe-std-nicru.sh errors   unknown record id, a CAA element, an absolute name, a
#                                            field with spaces, XML that is not well formed, a wrong
#                                            password (one attempt) (N17)
#   live/scripts/live-probe-std-nicru.sh types    HINFO, NAPTR and RP in the documented shapes (N18)
#   live/scripts/live-probe-std-nicru.sh p1|p2    TXT forms; literal forms (2026-12-07)
#   live/scripts/live-probe-std-nicru.sh p3       TTL bounds, waiting for every name server, 2147483647
#                                            included (N8)
#   live/scripts/live-probe-std-nicru.sh staged   published versus staged: stages one TXT record and reads
#                                            every view the API offers (zone listing, record listing,
#                                            the current zone file of 4.1.1, the versions of 4.3.2 and
#                                            the latest and next version of 4.3.3), rolls back, reads
#                                            them again; then stages and commits one record and reads
#                                            the versions once more (N3; the conditional commit of
#                                            settle_staged reads the latest version as the published zone)
#   live/scripts/live-probe-std-nicru.sh wrate    writes: a PUT and a rollback in a loop, at most 200 pairs,
#                                            stopping at the first refusal (N1; needs the maintainer's
#                                            go: it can block the contract's account)
#   live/scripts/live-probe-std-nicru.sh rate     P6: `GET /zones` without pauses until the first refusal
#                                            (at most 1000 requests)
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600), as for live-probe.sh. Every
# name a write mode stages holds one random label `zwprobe-<hex>` (the SRV form `_service._protocol`
# holds `<hex>` in its service label), never the zone itself. A write mode asks a public resolver
# for the delegation first, refuses to start when the zone has staged changes, and at its end (also
# on an error) rolls back whatever is still staged, deletes its own records by id (every name that
# holds `<hex>`), commits that and prints `has-changes`. Each mode ends with one line `summary:`.
# The log holds zone names and provider answers, never the credential.
#
# Never add `set -x` here: it would print the credentials.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"

die() { echo "probe: $*" >&2; exit 2; }

load_env() { # <id>
  local ID="${1^^}" mode lines
  [ -f "$envfile" ] || die "$envfile does not exist"
  mode="$(stat -c %a "$envfile")"
  [ "$mode" = 600 ] || die "$envfile must be mode 600 (is $mode)"
  lines="$(grep -E "^ZONEWRIGHT_LIVE_${ID}_[A-Z_]+='.*'\$" "$envfile" || true)"
  [ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_${ID}_* lines in $envfile"
  eval "$(sed 's/^/export /' <<<"$lines")"
}

say() { echo "$*" | tee -a "$log"; }

servers() { dig +short NS "$1." | sort; }

ask_dns() { # <zone> <name> <type>: every authoritative name server, without recursion
  local ns
  for ns in $(servers "$1"); do
    say "   $ns $3 $2: $(dig +norecurse +noall +answer +comments "$3" "$2." "@$ns" | grep -E 'status:|IN' | tr '\n' ' ' | cut -c1-900)"
  done
}

cmd="${1:-}"
case "$cmd" in
  info|expiry|txt|txtlong|txtlen|names|refusals|errors|types|staged|p1|p2|p3|wrate|rate) ;;
  *) sed -n '2,57p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
mkdir -p "$logdir"
hex="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-nicru_std_${cmd}-probe.log"

load_env nicru
base="https://api.nic.ru/dns-master"
zone="${ZONEWRIGHT_LIVE_NICRU_ZONE%.}"
L="zwprobe-$hex"
say "# nicru std probe $cmd, zone $zone, label $L, $(date -u +%FT%TZ)"

# The token: the OAuth password grant, every secret passed to curl on stdin, never printed. The
# whole answer is kept in a variable for `info` and `expiry`, which print only its numbers.
grant() { # [password override]: the -K lines of the grant
  jq -rn --arg pw "${1:-}" '($ENV.ZONEWRIGHT_LIVE_NICRU_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_NICRU_CREDENTIALS|fromjson) as $c
    | def q: gsub("\\\\";"\\\\") | gsub("\"";"\\\"");
      (if $pw == "" then $c.password else $pw end) as $p
      | "data-urlencode = \"grant_type=password\"\ndata-urlencode = \"username=\($s.username|q)\"\ndata-urlencode = \"password=\($p|q)\"\ndata-urlencode = \"client_id=\($c.client_id|q)\"\ndata-urlencode = \"client_secret=\($c.client_secret|q)\"\ndata-urlencode = \"scope=\($s.scope // ".+:/dns-master/.+"|q)\""'
}
token_answer="$(grant | curl -sS --max-time 40 -K - -X POST "https://api.nic.ru/oauth/token")"
auth="Bearer $(jq -r '.access_token // empty' <<<"$token_answer" 2>/dev/null)"
[ "$auth" != "Bearer " ] || die "no token from nic.ru"
say "   token obtained (not logged)"

# ---- Read-only modes -----------------------------------------------------------------------------
plain() { # <METHOD> <url> [bearer]: one request; status and the answer (cut) to the log
  local out bearer="${3:-$auth}"
  say ""; say "## $1 ${2#https://api.nic.ru}"
  out="$(printf 'header = "Authorization: %s"\n' "$bearer" | curl -sS --max-time 60 -K - -X "$1" -w '\n%{http_code}' "$2" 2>&1)"
  status="${out##*$'\n'}"; body="${out%$'\n'*}"
  say "   status: $status"
  printf '%s\n' "$body" | tr -d '\r' | sed 's/></>\n</g' | grep -vE '^\s*$' | cut -c1-300 | head -40 | sed 's/^/   /' | tee -a "$log"
  sleep 1
}

if [ "$cmd" = info ]; then
  # N2: the numbers of the token answer, never the token.
  say ""; say "# info 1. the token answer (numbers and names only)"
  jq -c '{token_type, expires_in, has_refresh_token: (.refresh_token != null), keys: keys}' <<<"$token_answer" | sed 's/^/   /' | tee -a "$log"
  # N2: a bearer the provider never issued.
  plain GET "$base/zones" "Bearer zw-probe-not-a-token-$hex"
  # N7: every zone of the contract: its service, has-primary, enable, has-changes.
  plain GET "$base/zones"
  say ""; say "# info 2. the zones of the contract"
  python3 -c '
import sys, xml.etree.ElementTree as E
for n in E.fromstring(sys.stdin.read()).iter("zone"):
    print("   zone", n.get("name"), "service", n.get("service"), "has-primary", n.get("has-primary"),
          "enable", n.get("enable"), "has-changes", n.get("has-changes"))' <<<"$body" | tee -a "$log"
  svc="$(python3 -c '
import sys, xml.etree.ElementTree as E
z = sys.argv[1]
for n in E.fromstring(sys.stdin.read()).iter("zone"):
    if n.get("name") == z: print(n.get("service") or ""); break' "$zone" <<<"$body")"
  # N23: an unknown zone of the service, and an unknown service.
  plain GET "$base/services/$svc/zones/$L.invalid/records"
  plain GET "$base/services/ZWPROBE-$hex/zones/$zone/records"
  # N24: the size of the zone's record listing, without its content.
  size="$(printf 'header = "Authorization: %s"\n' "$auth" | curl -sS --max-time 60 -K - -o /dev/null -w '%{size_download} %{http_code}' "$base/services/$svc/zones/$zone/records")"
  say ""; say "# info 3. the record listing: ${size% *} bytes (status ${size#* })"
  say "summary: info: token $(jq -c '{expires_in, has_refresh_token: (.refresh_token != null)}' <<<"$token_answer"), listing ${size% *} bytes"
  echo "probe: log kept in $log (holds zone names and provider answers: private)" >&2
  exit 0
fi

if [ "$cmd" = expiry ]; then
  # N2: one token kept until it should have expired, then used once. Nothing else is sent.
  lifetime="$(jq -r '.expires_in // 3600' <<<"$token_answer")"
  plain GET "$base/zones"
  say ""; say "# expiry: expires_in $lifetime s; waiting $((lifetime + 60)) s, then one request with the same token"
  sleep "$((lifetime + 60))"
  plain GET "$base/zones"
  say "summary: expiry: after $((lifetime + 60)) s the token's request was answered $status $(printf '%s' "$body" | tr -d '\r\n' | grep -oE '<error[^>]*>[^<]*' | head -1)"
  echo "probe: log kept in $log (holds zone names and provider answers: private)" >&2
  exit 0
fi

# ---- P6: the rate limit -------------------------------------------------------------------------
if [ "$cmd" = rate ]; then
  # Cheap reads without pauses; the first answer that is not a 200 `success` ends the loop, and
  # nothing is sent after it.
  hdr="$(mktemp)"; trap 'rm -f "$hdr"' EXIT
  max=1000 n=0 start="$(date +%s.%N)"
  say ""; say "# rate: GET /zones without pauses, at most $max, stopping at the first refusal"
  while [ "$n" -lt "$max" ]; do
    out="$(printf 'header = "Authorization: %s"\n' "$auth" \
      | curl -sS --max-time 40 -K - -D "$hdr" -w '\n%{http_code}' "$base/zones" 2>&1)"
    status="${out##*$'\n'}"; body="${out%$'\n'*}"
    if [ "$status" != 200 ] || ! grep -q '<status>success</status>' <<<"$body"; then
      end="$(date +%s.%N)"
      say "   accepted: $n requests in $(awk "BEGIN { printf \"%.1f\", $end - $start }") s"
      say "   refusal after them: status $status"
      say "   headers:"; tr -d '\r' <"$hdr" | sed 's/^/     /' | tee -a "$log"
      say "   body:"; printf '%s\n' "$body" | tr -d '\r' | sed 's/></>\n</g' | cut -c1-400 | sed 's/^/     /' | tee -a "$log"
      say "summary: rate: $n reads accepted, then status $status"
      echo "probe: log kept in $log (holds zone names and provider answers: private)" >&2
      exit 0
    fi
    n=$((n + 1))
  done
  end="$(date +%s.%N)"
  say "   accepted: $n requests in $(awk "BEGIN { printf \"%.1f\", $end - $start }") s, no refusal (stopped at $max)"
  say "summary: rate: $n reads accepted without a refusal"
  echo "probe: log kept in $log (holds zone names and provider answers: private)" >&2
  exit 0
fi

# ---- The write modes -----------------------------------------------------------------------------
summary=""
xreq() { # <METHOD> <path>: one request, XML answer to the log
  local method="$1" path="$2" out
  say ""; say "## $method $path"
  out="$(printf 'header = "Authorization: %s"\n' "$auth" | curl -sS --max-time 60 -K - -X "$method" -w '\n%{http_code}' "$base$path" 2>&1)"
  status="${out##*$'\n'}"; body="${out%$'\n'*}"
  say "   status: $status"
  printf '%s\n' "$body" | tr -d '\r' | sed 's/></>\n</g' | grep -vE '^\s*$' | cut -c1-400 | sed 's/^/   /' | tee -a "$log"
  sleep 1
}

errors_of() { # the status and the errors of the answer in $body, on one line
  printf '%s %s' "$status" "$(printf '%s' "$body" | tr -d '\r\n' | grep -oE '<(status|error)[^>]*>[^<]*' | tr '\n' '|' | cut -c1-400)"
}

put_raw() { # <whole request body>: one PUT; status and the answer's errors to the log
  local out
  say ""; say "## PUT $recs/records"; say "   body: $(printf '%s' "$1" | cut -c1-600)"
  local request; request="$(mktemp)"
  printf '%s' "$1" >"$request"
  out="$(printf 'header = "Authorization: %s"\nheader = "Content-Type: text/xml"\n' "$auth" \
    | curl -sS --max-time 60 -K - -X PUT --data-binary @"$request" -w '\n%{http_code}' "$base$recs/records" 2>&1)"
  rm -f "$request"
  status="${out##*$'\n'}"; body="${out%$'\n'*}"
  say "   status: $(errors_of)"
  sleep 1
}

put() { # <xml of one or more rr>: one PUT of them
  put_raw "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><rr-list>$1</rr-list></request>"
}

has_changes() { # the has-changes attribute of the zone in $body
  python3 -c 'import sys,xml.etree.ElementTree as E
print(next((n.get("has-changes") for n in E.fromstring(sys.stdin.read()).iter("zone")), "?"))' <<<"$body"
}

listed() { # the records of this probe in the listing in $body: name, ttl, type, content (repr)
  python3 -c '
import sys, xml.etree.ElementTree as E
H = sys.argv[1]
for rr in E.fromstring(sys.stdin.read()).iter("rr"):
    n = rr.findtext("name") or ""
    t = rr.findtext("type") or ""
    if H not in n.lower() and t != "SOA": continue
    inner = [c for c in rr if c.tag not in ("name", "idn-name", "ttl", "type")]
    strings = [repr(s.text) for s in rr.iter("string")]
    text = " ".join(E.tostring(c, encoding="unicode").strip() for c in inner)
    print("   listed", repr(n), "ttl", repr(rr.findtext("ttl")), t,
          ("strings " + " ".join(s[:120] + ("...(%d)" % len(s) if len(s) > 120 else "") for s in strings)) if strings else text[:600])' "$hex" <<<"$body" | tee -a "$log"
}

say ""; say "# the delegation, as a public resolver sees it"
say "   $(dig +short NS "$zone." @1.1.1.1 | sort | tr '\n' ' ')"
xreq GET "/zones"
svc="$(python3 -c '
import sys, xml.etree.ElementTree as E
z = sys.argv[1]
for n in E.fromstring(sys.stdin.read()).iter("zone"):
    if n.get("name") == z: print(n.get("service") or ""); break' "$zone" <<<"$body")"
[ -n "$svc" ] || die "the zone $zone is not in the listing"
[ "$(has_changes)" = false ] || die "the zone holds staged changes already: run live/scripts/live-probe.sh nicru_state clean first"
recs="/services/$svc/zones/$zone"

cleanup() {
  say ""; say "# cleanup: roll back what is staged, delete the records of this probe (names holding $hex), commit"
  xreq POST "$recs/rollback"
  xreq GET "$recs/records"
  local ids
  ids="$(python3 -c '
import sys, xml.etree.ElementTree as E
H = sys.argv[1]
for n in E.fromstring(sys.stdin.read()).iter("rr"):
    if H in (n.findtext("name") or "").lower(): print(n.get("id"))' "$hex" <<<"$body")"
  for id in $ids; do xreq DELETE "$recs/records/$id"; done
  [ -z "$ids" ] || xreq POST "$recs/commit"
  xreq GET "/zones"
  local left="$(has_changes)"
  say "# has-changes after the cleanup: $left"
  say "summary: $cmd: ${summary:-see above}; has-changes after the cleanup: $left"
  echo "probe: log kept in $log (holds zone names and provider answers: private)" >&2
}
trap cleanup EXIT

commit_and_list() {
  xreq POST "$recs/commit"
  [ "$status" = 200 ] || say "# the commit was refused: nothing of this probe is published"
  xreq GET "$recs/records"
  say ""; say "# as listed after the commit"
  listed
}

wait_all() { # <name> <type> [minutes]: until every name server answers it (default 15 minutes)
  local minutes="${3:-15}" try ns missing
  say ""; say "# waiting up to $minutes minutes for $1 $2 at every name server"
  for try in $(seq 1 $((minutes * 6))); do
    missing=0
    for ns in $(servers "$zone"); do
      [ -n "$(dig +norec +short "$2" "$1.$zone" "@$ns")" ] || missing=$((missing + 1))
    done
    if [ "$missing" = 0 ]; then say "   served everywhere after about $((try * 10)) s"; return 0; fi
    sleep 10
  done
  say "   not served by every name server within $minutes minutes"
}

rr() { # <relative name> <ttl or -> <type> <inner xml>
  local ttl=""
  [ "$2" = - ] || ttl="<ttl>$2</ttl>"
  printf '<rr><name>%s</name>%s<type>%s</type>%s</rr>' "$1" "$ttl" "$3" "$4"
}

srv() { # <relative name> <port> <target>: an SRV rr
  rr "$1" 60 SRV "<srv><priority>10</priority><weight>20</weight><port>$2</port><target><name>$3</name></target></srv>"
}

case "$cmd" in
  txt)
    # N9 N10 N11: one PUT each, so that a refusal is its own; then the listing and every server.
    x1000="$(printf 'x%.0s' $(seq 1 1000))"
    x255="$(printf 'a%.0s' $(seq 1 255))"
    forms=(
      "lead| leading space"
      "amp|a&amp;b"
      "lt|a&lt;b"
      "gt|a&gt;b"
      "apos|a&apos;b"
      "c02|ctl&#2;two"
      "c1f|ctl&#31;thirty-one"
      "c80|ctl$(printf '\302\200')eighty"
      "c9f|ctl$(printf '\302\237')ninety-nine"
      "fffe|bad&#xFFFE;"
      "ffff|bad&#xFFFF;"
      "o1000|$x1000"
    )
    for f in "${forms[@]}"; do
      put "$(rr "${f%%|*}.$L" 60 TXT "<txt><string>${f#*|}</string></txt>")"
      summary="$summary ${f%%|*}=$status"
    done
    # A space at the start of a second string, after one of 255 octets.
    put "$(rr "lead2.$L" 60 TXT "<txt><string>$x255</string><string> second</string></txt>")"
    summary="$summary lead2=$status"
    commit_and_list
    wait_all "lead.$L" TXT
    say ""; say "# as served by every name server"
    for f in "${forms[@]}" "lead2|"; do ask_dns "$zone" "${f%%|*}.$L.$zone" TXT; done
    ;;

  txtlong)
    # One TXT string of 65535 octets, which no RDATA can hold: whether the zone is still published.
    put "$(rr "ctl.$L" 60 A "<a>192.0.2.9</a>")"
    commit_and_list
    wait_all "ctl.$L" A 10
    put "$(rr "o65535.$L" 60 TXT "<txt><string>$(head -c 65535 /dev/zero | tr '\0' 'y')</string></txt>")"
    put "$(rr "after.$L" 60 A "<a>192.0.2.10</a>")"
    commit_and_list
    wait_all "after.$L" A 15
    summary="after a TXT string of 65535 octets the zone was $(grep -q 'not served by every' "$log" && echo 'NOT published' || echo 'published')"
    ;;

  names)
    # N12 N13 N20 N22: SRV names, SRV targets, the SOA element, a delegation's referral.
    H="host.$L.$zone."
    put "$(rr "host.$L" 60 A "<a>192.0.2.1</a>")"
    for n in "_zw$hex._tcp" "$L._sip._tcp" "$L-u._zw$hex._udp" "$L-n._1._2" "$L-apex._sip._tcp" \
      "$L-bare.sip._tcp" "a.$L._sip._tcp" "_sip._tcp.$L" "$L-x._xmpp-client._tcp" "$L-u2._sip._udp"; do
      if [ "$n" = "$L-apex._sip._tcp" ]; then target="$zone."; else target="$H"; fi
      put "$(srv "$n" 5060 "$target")"
      summary="$summary $n=$status"
    done
    put "$(rr "sub.$L" 60 NS "<ns><name>$H</name></ns>")$(rr "sub.$L" 60 NS "<ns><name>ns.zwprobe.example.net.</name></ns>")"
    summary="$summary ns=$status"
    commit_and_list
    wait_all "host.$L" A
    say ""; say "# SRV records as served by every name server"
    for n in "_zw$hex._tcp" "$L._sip._tcp" "$L-u._zw$hex._udp" "$L-n._1._2" "$L-apex._sip._tcp" \
      "_sip._tcp.$L" "$L-x._xmpp-client._tcp" "$L-u2._sip._udp"; do
      ask_dns "$zone" "$n.$zone" SRV
    done
    say ""; say "# the delegation sub.$L at every name server: the authority section of the referral"
    for ns in $(servers "$zone"); do
      say "   $ns: $(dig +norecurse +noall +comments +authority +additional NS "sub.$L.$zone." "@$ns" | grep -E 'status:|flags:|IN' | tr '\n' ' ' | cut -c1-700)"
    done
    ;;

  refusals)
    # N5 N6: each conflicting change staged, committed (the answer is what is recorded) and
    # rolled back before the next.
    H="host.$L.$zone."
    put "$(rr "host.$L" 60 A "<a>192.0.2.1</a>")$(rr "alias.$L" 60 CNAME "<cname><name>$H</name></cname>")"
    xreq POST "$recs/commit"
    cases=(
      "cname-next-to-a|$(rr "both.$L" 60 A "<a>192.0.2.2</a>")$(rr "both.$L" 60 CNAME "<cname><name>$H</name></cname>")"
      "two-cnames|$(rr "two.$L" 60 CNAME "<cname><name>$H</name></cname>")$(rr "two.$L" 60 CNAME "<cname><name>target.example.net.</name></cname>")"
      "cname-chain|$(rr "chain.$L" 60 CNAME "<cname><name>alias.$L.$zone.</name></cname>")"
      "mx-to-cname|$(rr "mx.$L" 60 MX "<mx><preference>10</preference><exchange><name>alias.$L.$zone.</name></exchange></mx>")"
      "ns-next-to-cname|$(rr "alias.$L" 60 NS "<ns><name>ns.zwprobe.example.net.</name></ns>")"
      "cname-under-wildcard|$(rr "*.w.$L" 60 A "<a>192.0.2.3</a>")$(rr "x.w.$L" 60 CNAME "<cname><name>$H</name></cname>")"
      "cname-loop|$(rr "loop1.$L" 60 CNAME "<cname><name>loop2.$L.$zone.</name></cname>")$(rr "loop2.$L" 60 CNAME "<cname><name>loop1.$L.$zone.</name></cname>")"
      "ns-to-missing|$(rr "del.$L" 60 NS "<ns><name>missing.$L.$zone.</name></ns>")"
    )
    for c in "${cases[@]}"; do
      say ""; say "# refusals: ${c%%|*}"
      put "${c#*|}"
      edit="$status"
      xreq POST "$recs/commit"
      summary="$summary ${c%%|*}=put:$edit,commit:$(errors_of | cut -c1-120)"
      xreq POST "$recs/rollback"
    done
    ;;

  errors)
    # N17: what the API answers to requests the mock answers with invented codes.
    xreq DELETE "$recs/records/999999999999"
    summary="$summary unknown-id=$status"
    put "$(rr "caa.$L" 60 CAA "<caa><flags>0</flags><tag>issue</tag><value>ca.example.net</value></caa>")"
    summary="$summary caa=$status"
    put "$(rr "abs.$L.$zone." 60 A "<a>192.0.2.4</a>")"
    summary="$summary absolute-name=$status"
    put "$(rr "spaces.$L" 60 A "<a> 192.0.2.5 </a>")"
    summary="$summary spaces=$status"
    put "$(rr "nottype.$L" 60 A "")"
    summary="$summary missing-element=$status"
    put_raw "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><rr-list><rr><name>broken.$L</name>"
    summary="$summary not-well-formed=$status"
    xreq GET "$recs/records"
    say ""; say "# as listed while staged"
    listed
    xreq POST "$recs/rollback"
    # One token request with a wrong password: the answer of a refused grant.
    out="$(grant "zw-probe-wrong-password-$hex" | curl -sS --max-time 40 -K - -X POST -w '\n%{http_code}' "https://api.nic.ru/oauth/token")"
    say ""; say "## POST /oauth/token with a wrong password"
    say "   status: ${out##*$'\n'}"
    say "   body: $(printf '%s' "${out%$'\n'*}" | jq -c 'del(.access_token, .refresh_token)' 2>/dev/null || printf '%s' "${out%$'\n'*}" | cut -c1-300)"
    summary="$summary wrong-password=${out##*$'\n'}"
    ;;

  types)
    # N18: the shapes of documentation sections 4.6.11 to 4.6.13 (CAA and TLSA have no
    # documented element; `errors` sends a CAA element of the mock's invention).
    put "$(rr "hinfo.$L" 60 HINFO "<hinfo><hardware>PC-Intel-700mhz</hardware><os>RUEL 6.0</os></hinfo>")"
    summary="$summary hinfo=$status"
    put "$(rr "naptr.$L" 60 NAPTR "<naptr><order>100</order><preference>10</preference><flags>S</flags><service>SIP+D2U</service><regexp></regexp><replacement><name>_sip._udp.example.net.</name></replacement></naptr>")"
    summary="$summary naptr=$status"
    put "$(rr "rp.$L" 60 RP "<rp><mbox-dname><name>admin.example.net.</name></mbox-dname><txt-dname><name>.</name></txt-dname></rp>")"
    summary="$summary rp=$status"
    # CAA in the element a PUT took on 2026-12-07 (undocumented), with each tag and flags 0 and 128.
    put "$(rr "caa.$L" 60 CAA "<caa><flags>0</flags><tag>issue</tag><value>ca.example.net</value></caa>")$(rr "caa.$L" 60 CAA "<caa><flags>128</flags><tag>iodef</tag><value>mailto:security@example.net</value></caa>")$(rr "caa.$L" 60 CAA "<caa><flags>0</flags><tag>issuewild</tag><value>;</value></caa>")"
    summary="$summary caa=$status"
    commit_and_list
    wait_all "hinfo.$L" HINFO 10
    for q in "hinfo HINFO" "naptr NAPTR" "rp RP" "caa CAA"; do
      set -- $q
      ask_dns "$zone" "$1.$L.$zone" "$2"
    done
    ;;

  wrate)
    # N1: a write and its rollback, again and again, until the first refusal or 200 pairs.
    max=200 n=0 start="$(date +%s.%N)"
    say ""; say "# wrate: PUT one A record and roll it back, at most $max times, stopping at the first refusal"
    while [ "$n" -lt "$max" ]; do
      out="$(printf 'header = "Authorization: %s"\nheader = "Content-Type: text/xml"\n' "$auth" \
        | curl -sS --max-time 40 -K - -D /dev/stderr -X PUT --data-binary "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><rr-list>$(rr "w.$L" 60 A "<a>192.0.2.6</a>")</rr-list></request>" -w '\n%{http_code}' "$base$recs/records" 2>"$log.headers")"
      status="${out##*$'\n'}"; body="${out%$'\n'*}"
      if [ "$status" != 200 ] || ! grep -q '<status>success</status>' <<<"$body"; then break; fi
      out="$(printf 'header = "Authorization: %s"\n' "$auth" | curl -sS --max-time 40 -K - -D /dev/stderr -X POST -w '\n%{http_code}' "$base$recs/rollback" 2>"$log.headers")"
      status="${out##*$'\n'}"; body="${out%$'\n'*}"
      if [ "$status" != 200 ] || ! grep -q '<status>success</status>' <<<"$body"; then break; fi
      n=$((n + 1))
    done
    end="$(date +%s.%N)"
    say "   accepted: $n pairs in $(awk "BEGIN { printf \"%.1f\", $end - $start }") s"
    if [ "$n" -lt "$max" ]; then
      say "   refusal: status $status"
      say "   headers:"; tr -d '\r' <"$log.headers" | sed 's/^/     /' | tee -a "$log"
      say "   body:"; printf '%s\n' "$body" | tr -d '\r' | sed 's/></>\n</g' | cut -c1-400 | sed 's/^/     /' | tee -a "$log"
      summary="$n pairs accepted, then status $status"
      # Stop at once: no cleanup request during a refusal (the cleanup trap is cleared).
      trap - EXIT
      say "summary: wrate: $summary; nothing more was sent: run live/scripts/live-probe.sh nicru_state clean once the refusal has ended"
      rm -f "$log.headers"
      exit 0
    fi
    rm -f "$log.headers"
    summary="$n pairs accepted without a refusal"
    ;;

  staged)
    # N3: which views show the staged state and which the published one. One TXT record under
    # the label; every view is searched for the label, so the answer is in the log as "holds the
    # staged record: yes/no".
    ztext() { # <path> <what>: a plain-text answer (zone file); status, size, its directives and the label's lines
      local out
      say ""; say "## GET $1 ($2)"
      out="$(printf 'header = "Authorization: %s"\n' "$auth" | curl -sS --max-time 60 -K - -w '\n%{http_code} %{content_type}' "$base$1" 2>&1)"
      status="${out##*$'\n'}"; body="${out%$'\n'*}"
      say "   status and type: $status; $(printf '%s' "$body" | wc -l) lines"
      printf '%s\n' "$body" | tr -d '\r' | grep -E '^\$|SOA|serial' | head -6 | cut -c1-200 | sed 's/^/   head: /' | tee -a "$log"
      if printf '%s' "$body" | grep -qi "$hex"; then
        say "   holds the staged record: yes"
        printf '%s\n' "$body" | grep -i "$hex" | cut -c1-200 | sed 's/^/   line: /' | tee -a "$log"
      else
        say "   holds the staged record: no"
      fi
      printf '%s\n' "$body" | grep -oE '<error[^>]*>[^<]*' | head -2 | sed 's/^/   /' | tee -a "$log"
      sleep 1
    }
    versions() { # the version numbers, newest first, into $latest
      xreq GET "$recs/revisions"
      latest="$(printf '%s' "$body" | grep -oE 'number="[0-9]+"' | grep -oE '[0-9]+' | sort -n | tail -1)"
      say "   versions: $(printf '%s' "$body" | grep -oE 'number="[0-9]+"' | grep -oE '[0-9]+' | sort -n | tr '\n' ' '); latest ${latest:-none}"
    }
    views() { # <moment>: every view, searched for the label
      say ""; say "# views $1"
      xreq GET "/zones"; say "   has-changes (zones): $(has_changes)"
      xreq GET "$recs/records"; say "   has-changes (records): $(has_changes)"; listed
      ztext "$recs" "4.1.1 current zone file"
      versions
      if [ -n "$latest" ]; then
        ztext "$recs/revisions/$latest" "4.3.3 latest version"
        ztext "$recs/revisions/$((latest + 1))" "4.3.3 the version after the latest"
      fi
    }
    views "before staging"
    before="$latest"
    put "$(rr "staged.$L" 60 TXT "<txt><string>zw-probe staged $hex</string></txt>")"
    summary="staged PUT $status"
    views "with one staged record"
    staged_latest="$latest"
    xreq POST "$recs/rollback"
    summary="$summary, rollback $status"
    views "after the rollback"
    after_rollback="$latest"
    put "$(rr "committed.$L" 60 TXT "<txt><string>zw-probe committed $hex</string></txt>")"
    xreq POST "$recs/commit"
    summary="$summary, commit $status"
    views "after a commit"
    summary="$summary; latest version before ${before:-none}, staged ${staged_latest:-none}, after the rollback ${after_rollback:-none}, after the commit ${latest:-none} (see 'holds the staged record' per view)"
    ;;

  txtlen)
    # The bound between 1000 octets (published, 2026-12-08) and 65535 (stopped publication). Each
    # length is one TXT record under the label whose value is `z` repeated, sent as the client
    # sends it: strings of 255 octets and the rest. Publication is the SOA serial moved at every
    # name server and the value served there in full. The wait is 10 minutes: the longest wait
    # seen for a commit was 139 s.
    WAIT_MIN=10
    serials() { # the SOA serial at every name server, one line
      local ns; for ns in $(servers "$zone"); do dig +norecurse +short SOA "$zone." "@$ns" | awk '{print $3}'; done | tr '\n' ' '
    }
    moved() { # <serials before>: every name server answers a serial other than the one it had
      local now; now="$(serials)"
      [ -n "$now" ] || return 1
      paste <(tr ' ' '\n' <<<"$1" | grep .) <(tr ' ' '\n' <<<"$now" | grep .) | awk '$1 == $2 { bad = 1 } END { exit bad }'
    }
    served_len() { # <name> <ns>: total octets of the TXT value served, and the string lengths
      dig +norecurse +short TXT "$1.$zone." "@$2" | python3 -c '
import sys, re
data = sys.stdin.read()
parts = re.findall(r"\"((?:[^\"\\]|\\.)*)\"", data)
print(sum(len(p) for p in parts), "/".join(str(len(p)) for p in parts) or "-")'
    }
    publish_wait() { # <serials before> <name> <length | 0 for absent>: 0 when published in time
      local before="$1" name="$2" want="$3" try ns ok got
      for try in $(seq 1 $((WAIT_MIN * 6))); do
        sleep 10
        moved "$before" || continue
        ok=1
        for ns in $(servers "$zone"); do
          got="$(served_len "$name" "$ns")"
          [ "${got%% *}" = "$want" ] || ok=0
        done
        if [ "$ok" = 1 ]; then say "   published after about $((try * 10)) s (serials $(serials))"; return 0; fi
      done
      say "   NOT published within $WAIT_MIN minutes (serials before $before, now $(serials))"
      return 1
    }
    record_id() { # <relative name>: the id of its record in the listing
      xreq GET "$recs/records" >/dev/null
      python3 -c '
import sys, xml.etree.ElementTree as E
n = sys.argv[1]
for rr in E.fromstring(sys.stdin.read()).iter("rr"):
    if (rr.findtext("name") or "").lower() == n: print(rr.get("id"))' "$1" <<<"$body"
    }
    try_len() { # <length>: 0 when published; stops the probe if publication does not come back
      local n="$1" name="len$1.$L" value strings before id ns
      value="$(head -c "$n" /dev/zero | tr '\0' 'z')"
      strings="$(python3 -c 'import sys; v=sys.argv[1]; print("".join("<string>%s</string>" % v[i:i+255] for i in range(0, len(v), 255)))' "$value")"
      say ""; say "# length $n: $(( (n + 254) / 255 )) strings"
      before="$(serials)"
      put "$(rr "$name" 60 TXT "<txt>$strings</txt>")"
      [ "$status" = 200 ] || { say "   the PUT was refused: $(errors_of)"; xreq POST "$recs/rollback"; return 2; }
      xreq POST "$recs/commit"
      if publish_wait "$before" "$name" "$n"; then
        result=0
        for ns in $(servers "$zone"); do say "   $ns serves $(served_len "$name" "$ns") (total / string lengths)"; done
      else
        result=1
      fi
      id="$(record_id "$name")"
      before="$(serials)"
      [ -z "$id" ] || xreq DELETE "$recs/records/$id"
      xreq POST "$recs/commit"
      say "   removed; waiting for publication to move on"
      if ! publish_wait "$before" "$name" 0; then
        summary="$summary; STOPPED at $n: publication did not come back within $WAIT_MIN minutes after the record was deleted"
        say "# STOP: publication did not come back after length $n was deleted"
        exit 1
      fi
      return "$result"
    }
    ok=1000 bad=""
    for n in 2000 4000 8000 16000 32000; do
      try_len "$n"; r=$?
      summary="$summary $n=$([ $r = 0 ] && echo published || echo NOT)"
      if [ "$r" = 0 ]; then ok="$n"; else bad="$n"; break; fi
    done
    if [ -n "$bad" ]; then
      while [ $((bad - ok)) -gt 256 ]; do
        mid=$(( (ok + bad) / 2 ))
        try_len "$mid"; r=$?
        summary="$summary $mid=$([ $r = 0 ] && echo published || echo NOT)"
        if [ "$r" = 0 ]; then ok="$mid"; else bad="$mid"; fi
      done
    fi
    summary="$summary; longest published $ok, shortest not published ${bad:-none tried}"
    ;;

  p1)
    # TXT forms not seen on 2026-12-07; one PUT each, so that a refusal is its own.
    x255="$(printf 'x%.0s' $(seq 1 255))"
    x256="$(printf 'y%.0s' $(seq 1 256))"
    forms=(
      "lead| leading space"
      "trail|trailing space "
      "both| both ends "
      "double|two  spaces"
      "o255|$x255"
      "o256|$x256"
      "tab|tab&#9;here"
      "lf|line&#10;break"
      "cr|carriage&#13;return"
      "ctl1|ctl&#1;one"
      "del|del$(printf '\177')end"
      "empty|"
    )
    for f in "${forms[@]}"; do
      put "$(rr "${f%%|*}.$L" 60 TXT "<txt><string>${f#*|}</string></txt>")"
      summary="$summary ${f%%|*}=$status"
    done
    put "$(rr "nostring.$L" 60 TXT "<txt></txt>")"
    say ""; say "# another writer's unquoted form: the API has one form only (each string is literal text), so there is none to probe"
    commit_and_list
    wait_all "double.$L" TXT
    say ""; say "# as served by every name server"
    for f in "${forms[@]}" "nostring|"; do ask_dns "$zone" "${f%%|*}.$L.$zone" TXT; done
    ;;

  p2)
    # Literal forms of names and values. The address record of `host` comes in the same PUT as
    # the records that name it, so that the commit's check of NS targets is not involved (no NS
    # is written here).
    H="host.$L.$zone."
    put "$(rr "host.$L" 60 A "<a>192.0.2.1</a>")$(rr "v6.$L" 60 AAAA "<aaaa>2001:db8::10</aaaa>")"
    put "$(rr "_svc._tcp.$L" 60 SRV "<srv><priority>10</priority><weight>20</weight><port>5060</port><target><name>$H</name></target></srv>")"
    put "$(rr "_apex._tcp.$L" 60 SRV "<srv><priority>10</priority><weight>20</weight><port>5060</port><target><name>$zone.</name></target></srv>")"
    put "$(rr "ptr.$L" 60 PTR "<ptr><name>$H</name></ptr>")"
    put "$(rr "ptr-apex.$L" 60 PTR "<ptr><name>$zone.</name></ptr>")"
    put "$(rr "dname.$L" 60 DNAME "<dname><name>$H</name></dname>")"
    put "$(rr "dname-apex.$L" 60 DNAME "<dname><name>$zone.</name></dname>")"
    put "$(rr "c-apex.$L" 60 CNAME "<cname><name>$zone.</name></cname>")"
    put "$(rr "m-apex.$L" 60 MX "<mx><preference>10</preference><exchange><name>$zone.</name></exchange></mx>")"
    put "$(rr "*.w.$L" 60 A "<a>192.0.2.20</a>")"
    put "$(rr "UPPER.$L" 60 A "<a>192.0.2.21</a>")"
    put "$(rr "c-upper.$L" 60 CNAME "<cname><name>HOST.$L.$zone.</name></cname>")"
    put "$(rr "order.$L" 60 A "<a>192.0.2.3</a>")$(rr "order.$L" 60 A "<a>192.0.2.1</a>")$(rr "order.$L" 60 A "<a>192.0.2.2</a>")"
    put "$(rr "nottl.$L" - A "<a>192.0.2.22</a>")"
    commit_and_list
    wait_all "host.$L" A
    say ""; say "# as served by every name server"
    for q in "v6 AAAA" "_svc._tcp SRV" "_apex._tcp SRV" "ptr PTR" "ptr-apex PTR" "dname DNAME" \
      "dname-apex DNAME" "c-apex CNAME" "m-apex MX" "x.w A" "upper A" "c-upper CNAME" "order A" "nottl A"; do
      set -- $q
      ask_dns "$zone" "$1.$L.$zone" "$2"
    done
    ;;

  p3)
    # TTL bounds; one PUT each, so that a refusal is its own.
    for t in - 0 1 29 30 86400 86401 2147483647; do
      put "$(rr "t${t/-/none}.$L" "$t" A "<a>192.0.2.50</a>")"
      summary="$summary t${t/-/none}=$status"
    done
    commit_and_list
    wait_all "t2147483647.$L" A
    say ""; say "# as served by every name server (the TTL is the second field)"
    for t in none 0 1 29 30 86400 86401 2147483647; do ask_dns "$zone" "t$t.$L.$zone" A; done
    ;;
esac
