#!/usr/bin/env bash
# The standard probes of TESTING_PROVIDERS.md (section 6) for reg.ru that plain requests can show
# and that are still open for it. Never add `set -x`: it would print the
# password.
#
#   live/scripts/live-probe-std-regru.sh txt              P1: TXT forms not tried yet: a space at either end, two spaces,
#                                                    a quote at one end, control characters, several strings, an
#                                                    empty text, the length limit; listed, then served (about 9 min)
#   live/scripts/live-probe-std-regru.sh forms            P2: targets inside the zone, the zone itself, `@`, a relative name,
#                                                    the root (null MX, SRV `.`); the order of values; a deeper owner
#                                                    and a wildcard; listed, then served (about 10 min)
#   live/scripts/live-probe-std-regru.sh ttl              P3: whether an add takes a `ttl` field at all; the zone's `soa`;
#                                                    the TTL the name servers serve (about 7 min)
#   live/scripts/live-probe-std-regru.sh zone             P4: zones the account does not hold, read only (about 30 s)
#   live/scripts/live-probe-std-regru.sh page make [N]    P5: N A records (default 120) under one label, listed; they are
#                                                    KEPT for a listing through the client (`live_regru_read_only`);
#                                                    N * 3.2 s
#   live/scripts/live-probe-std-regru.sh page drop <label>   removes the records of `page make` (N * 6.4 s)
#   live/scripts/live-probe-std-regru.sh clean <label>    removes every record a probe left under <label>
#   live/scripts/live-probe-std-regru.sh https-remove     removes the two HTTPS records the `https` probe left, by forms tried in turn
#   live/scripts/live-probe-std-regru.sh https            R1: HTTPS with a host target, two values, priorities 0-2, parameters (~7 min)
#   live/scripts/live-probe-std-regru.sh txt2             R4-R6: control characters, text outside ASCII, the length limit (~8 min)
#   live/scripts/live-probe-std-regru.sh remove           R7, R8: removal with a blank content, other case, a trailing space (~1 min)
#   live/scripts/live-probe-std-regru.sh ns               R9: NS record numbers 0, 2, 2, 5 (~6 min)
#   live/scripts/live-probe-std-regru.sh srv              R10: SRV owner names (~1 min)
#   live/scripts/live-probe-std-regru.sh caa              R12: CAA tags, flags, values with a quote or a backslash (~7 min)
#   live/scripts/live-probe-std-regru.sh targets          R13: MX, NS, SRV targets without the dot, one label, `@` (~1.5 min)
#   live/scripts/live-probe-std-regru.sh addr             R14, R15: an address added twice; the family check (~1 min)
#   live/scripts/live-probe-std-regru.sh misc             R16: the small answers the mock invents (~1 min)
#   live/scripts/live-probe-std-regru.sh publish          R17: backslashes served, letter-case scope, upper-case subdomain (~7 min)
#   live/scripts/live-probe-std-regru.sh ttl2             R23: a `ttl` field on the other add functions (~7 min)
#   live/scripts/live-probe-std-regru.sh delegation       R25: a delegation's referral at the name servers (~6 min)
#   live/scripts/live-probe-std-regru.sh cert             R21: one `nop` with and one without the client certificate, if
#                                                    the credentials hold one (nothing is sent otherwise)
#   live/scripts/live-probe-std-regru.sh soa              R24: the zone's SOA TTL set to 1h, a record served, then restored
#   live/scripts/live-probe-std-regru.sh rate3            R2: up to 40 adds back to back, to the first refusal (LAST but one)
#   live/scripts/live-probe-std-regru.sh login            R26: a wrong password and a wrong username (maintainer's yes first)
#   live/scripts/live-probe-std-regru.sh rate2            R2, R3, LAST: reads 2.5 s apart to the first refusal, then one read
#                                                    after 15 and 30 minutes
#   live/scripts/live-probe-std-regru.sh rate             P6, LAST of everything: `nop` calls without pauses until the first
#                                                    refusal (at most 300), then exits without another call
#
# Variables: the ZONEWRIGHT_LIVE_REGRU_* lines of $ZW_LIVE_ENV (default ~/.env, mode 600), loaded
# with eval and never printed. Every write is below a random label `zwprobe-<16 hex digits>` of
# the zone, never at the zone itself; a mode deletes what it created by name, type and content
# (and priority for MX, NS and SRV) and prints what is left under its label. One call every 3.2 s;
# a rate refusal stops a mode at once, without its cleanup: run `clean <label>` once the refusal
# has ended (an hour without requests, observed 2026-12-06). The log goes to live-logs/; the
# password is replaced by <redacted> in everything printed.
set -uo pipefail
# A decimal point in every number printed, whatever the locale.
export LC_ALL=C

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
die() { echo "probe: $*" >&2; exit 2; }
[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_REGRU_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_REGRU_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines
zone="${ZONEWRIGHT_LIVE_REGRU_ZONE%.}"
mode="${1:-}"
api="https://api.reg.ru/api/regru2"
mkdir -p "$repo/live-logs"
log="$repo/live-logs/$(date -u +%Y%m%dT%H%M%SZ)-probe-std-regru-${mode:-none}.log"
say() { echo "$*" | tee -a "$log"; }
label="zwprobe-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"

# The password never reaches the command line: curl reads the form fields from its standard input.
form() { # [input JSON]: curl configuration with the form fields
  INPUT="${1:-}" jq -rn '($ENV.ZONEWRIGHT_LIVE_REGRU_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson) as $c
    | def q: gsub("\\\\";"\\\\") | gsub("\"";"\\\"");
      "data-urlencode = \"username=\($s.username|q)\"\ndata-urlencode = \"password=\($c.password|q)\"\ndata-urlencode = \"output_format=json\""
      + (if $ENV.INPUT == "" then "" else "\ndata-urlencode = \"input_format=json\"\ndata-urlencode = \"input_data=\($ENV.INPUT|q)\"" end)'
}
redact() { jq -Rrs '($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson).password as $p | split($p) | join("<redacted>")'; }

# post <function> [input JSON]: one call; sets $headers, $body and $code (ok or the error code)
post() {
  local out
  out="$(form "${2:-}" | curl -sS --max-time 40 -K - -D - -X POST "$api/$1" 2>&1 | tr -d '\r' | redact)"
  headers="$(sed -n '1,/^$/p' <<<"$out" | grep -v '^$')"
  body="$(sed -n '/^$/,$p' <<<"$out" | tail -n +2)"
  code="$(jq -r 'if .result=="success" then ((.answer.domains // [{result:"success"}])[0] | if .result=="success" then "ok" else (.error_code // "?") end) else (.error_code // "?") end' <<<"$body" 2>/dev/null || echo "?")"
}

# call <function> <jq filter on the input> [domain]: a zone call, logged, then the pause. A rate
# refusal ends the probe at once, without any further call.
call() {
  local fn="$1" extra="${2:-.}" z="${3:-$zone}" input
  input="$(jq -cn --arg z "$z" "{domains:[{dname:\$z}]} | $extra")"
  say ""; say "## $fn $(jq -c 'del(.domains)' <<<"$input") ${3:+(domain $3)}"
  post "$fn" "$input"
  say "   -> $code"
  { jq -c . <<<"$body" 2>/dev/null || echo "$body"; } | cut -c1-3000 | sed 's/^/   /' | tee -a "$log"
  case "$code" in
    *EXCEEDED_ALLOWED_CONNECTION_RATE*)
      say "   headers: $(tr '\n' '|' <<<"$headers")"
      say "   RATE REFUSAL: the probe stops without another call, cleanup included."
      say "   Once the refusal has ended: $0 clean $label"
      trap - EXIT; exit 3 ;;
  esac
  sleep 3.2
}

j() { jq -cn --arg v "$1" '$v'; } # a JSON string, newlines included
under() { # the listed records below the label, one JSON object a line
  jq -c --arg l "$1" '.answer.domains[0].rrs // [] | .[] | select((.subname // "") | ascii_downcase | (. == $l or endswith("." + $l)))' <<<"$body" 2>/dev/null
}
listing() { call zone/get_resource_records; }
show() { # prints the listed records below the label
  listing
  say "   under $1: $(under "$1" | wc -l) records"
  under "$1" | cut -c1-600 | sed 's/^/   LISTED /' | tee -a "$log"
}
servers() { dig +short NS "$zone." | sort; }
ask() { # <name relative to the zone> <type>: every name server, without recursion
  local ns
  for ns in $(servers); do
    say "   $ns $2 $1: $(dig +norecurse +noall +answer +comments "$2" "$1.$zone." "@$ns" | grep -E 'status:|IN' | tr '\n' ' ' | cut -c1-1200)"
  done
}
remove_under() { # <label>: removes every listed record below it by its content, with the priority where needed
  local l="$1" rec sub rt content prio
  listing
  while IFS= read -r rec; do
    sub="$(jq -r .subname <<<"$rec")"; rt="$(jq -r .rectype <<<"$rec")"
    content="$(jq -r '.content // ""' <<<"$rec")"; prio="$(jq -r '.prio // 0' <<<"$rec")"
    if [ -z "$(tr -d ' "' <<<"$content")" ]; then
      # Without a content the function removes every record of the type at the name; the name is
      # the probe's own, below its label.
      say "   a blank content: removed by name and type alone: $rec"
      call zone/remove_record ".subdomain=$(j "$sub") | .record_type=$(j "$rt")"; continue
    fi
    case "$rt" in
      HTTPS)
        # The form observed on 2026-12-06: `<target> <value>` without the listing's quotes, and
        # the priority.
        content="$(sed -E 's/^([^ ]+) "(.*)"$/\1 \2/' <<<"$content")"
        call zone/remove_record ".subdomain=$(j "$sub") | .record_type=$(j "$rt") | .content=$(j "$content") | .priority=$prio" ;;
      MX|NS|SRV) call zone/remove_record ".subdomain=$(j "$sub") | .record_type=$(j "$rt") | .content=$(j "$content") | .priority=$prio" ;;
      *) call zone/remove_record ".subdomain=$(j "$sub") | .record_type=$(j "$rt") | .content=$(j "$content")" ;;
    esac
  done < <(under "$l")
  listing
  # What the removals by content did not take (an HTTPS record, whose listed content is not the
  # form a removal takes, or a content the API spells otherwise) goes by name and type alone: every
  # name below the label is the probe's own.
  while IFS=$'\t' read -r sub rt; do
    [ -n "$sub" ] || continue
    say "   left after the removals by content: $sub $rt: removed by name and type"
    call zone/remove_record ".subdomain=$(j "$sub") | .record_type=$(j "$rt")"
  done < <(under "$l" | jq -r '[.subname, .rectype] | @tsv' | sort -u)
  listing
  say "   left under $l: $(under "$l" | jq -rs 'map("\(.subname)/\(.rectype) \(.content)") | join("; ")')"
}
cleanup() { say ""; say "# cleanup of $label"; remove_under "$label"; }
check_label() { [[ "${1:-}" =~ ^zwprobe-[0-9a-f]{16}$ ]] || die "a label of the form zwprobe-<16 hex digits> is needed"; }
wait_ns() { say ""; say "# waiting 300 s for the name servers (observed: 130 to 300 s)"; sleep 300; }

case "$mode" in
  txt)
    say "# P1 TXT forms, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    long() { printf 'zwprobe-%s-' "$1"; head -c "$(($1 - 13))" /dev/zero | tr '\0' 'x'; }
    i=0
    while IFS= read -r -d '' value; do
      i=$((i + 1))
      say ""; say "# t$i: $(j "$value" | cut -c1-120) ($(printf '%s' "$value" | wc -c) octets)"
      call zone/add_txt ".subdomain=$(j "t$i.$label") | .text=$(j "$value")"
    done < <(printf '%s\0' \
      " lead space" "trail space " "two  spaces" '"open quote' 'close quote"' "\"part one\" \"part two\"" \
      $'tab\there' $'ctrl\x01char' "" \
      "$(long 255)" "$(long 256)" "$(long 512)" "$(long 1024)" "$(long 2048)" "$(long 4096)")
    say ""; say "# what the listing states"
    show "$label"
    wait_ns
    for n in $(seq 1 "$i"); do ask "t$n.$label" TXT; done
    ;;

  forms)
    say "# P2 literal forms, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    host="host.$label.$zone."
    call zone/add_alias ".subdomain=$(j "host.$label") | .ipaddr=\"192.0.2.1\""
    say ""; say "# the order of values: three adds at one name, 3, 1, 2"
    for ip in 192.0.2.3 192.0.2.1 192.0.2.2; do call zone/add_alias ".subdomain=$(j "ord.$label") | .ipaddr=$(j "$ip")"; done
    say ""; say "# owners: a deeper name and a wildcard"
    call zone/add_alias ".subdomain=$(j "a.b.$label") | .ipaddr=\"192.0.2.4\""
    call zone/add_alias ".subdomain=$(j "*.$label") | .ipaddr=\"192.0.2.5\""
    say ""; say "# CNAME targets: inside the zone, the zone, @, a name without the trailing dot"
    call zone/add_cname ".subdomain=$(j "c-in.$label") | .canonical_name=$(j "$host")"
    call zone/add_cname ".subdomain=$(j "c-apex.$label") | .canonical_name=$(j "$zone.")"
    call zone/add_cname ".subdomain=$(j "c-at.$label") | .canonical_name=\"@\""
    call zone/add_cname ".subdomain=$(j "c-rel.$label") | .canonical_name=$(j "host.$label")"
    say ""; say "# MX: inside the zone, the zone, the root (a null MX)"
    call zone/add_mx ".subdomain=$(j "m-in.$label") | .mail_server=$(j "$host") | .priority=10"
    call zone/add_mx ".subdomain=$(j "m-apex.$label") | .mail_server=$(j "$zone.") | .priority=10"
    call zone/add_mx ".subdomain=$(j "m-root.$label") | .mail_server=\".\" | .priority=0"
    say ""; say "# NS: inside the zone, the zone"
    call zone/add_ns ".subdomain=$(j "n-in.$label") | .dns_server=$(j "$host") | .record_number=1"
    call zone/add_ns ".subdomain=$(j "n-apex.$label") | .dns_server=$(j "$zone.") | .record_number=1"
    say ""; say "# SRV: the zone, the root"
    call zone/add_srv ".service=$(j "_s._tcp.$label") | .priority=10 | .weight=20 | .port=5060 | .target=$(j "$zone.")"
    call zone/add_srv ".service=$(j "_r._tcp.$label") | .priority=0 | .weight=0 | .port=0 | .target=\".\""
    say ""; say "# what the listing states"
    show "$label"
    wait_ns
    for n in host ord a.b x.y; do ask "$n.$label" A; done
    for n in c-in c-apex c-at c-rel; do ask "$n.$label" CNAME; done
    for n in m-in m-apex m-root; do ask "$n.$label" MX; done
    for n in n-in n-apex; do ask "$n.$label" NS; done
    for n in _s._tcp _r._tcp; do ask "$n.$label" SRV; done
    ;;

  ttl)
    say "# P3 TTL, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    call zone/add_alias ".subdomain=$(j "t-none.$label") | .ipaddr=\"192.0.2.10\""
    call zone/add_alias ".subdomain=$(j "t-60.$label") | .ipaddr=\"192.0.2.11\" | .ttl=60"
    call zone/add_alias ".subdomain=$(j "t-1.$label") | .ipaddr=\"192.0.2.12\" | .ttl=1"
    call zone/add_alias ".subdomain=$(j "t-max.$label") | .ipaddr=\"192.0.2.13\" | .ttl=2147483647"
    say ""; say "# what the listing states, and the zone's soa object"
    show "$label"
    say "   soa: $(jq -c '.answer.domains[0].soa' <<<"$body" 2>/dev/null)"
    wait_ns
    for n in t-none t-60 t-1 t-max; do ask "$n.$label" A; done
    ;;

  zone)
    say "# P4 zones the account does not hold, read only, $(date -u +%FT%TZ)"
    for z in "$label.invalid" "$label.ru" "$label.com" "$zone"; do
      call zone/nop . "$z"
      call zone/get_resource_records . "$z"
    done
    say "   (the last pair is the zone of the tests, for comparison; its records are not printed apart)"
    ;;

  page)
    case "${2:-}" in
      make)
        n="${3:-120}"; [[ "$n" =~ ^[0-9]+$ ]] || die "N must be a number"
        say "# P5 listing of $n added records, zone $zone, label $label, $(date -u +%FT%TZ)"
        say "   the records are kept: list through the client (live_regru_read_only), then: $0 page drop $label"
        for i in $(seq 1 "$n"); do
          call zone/add_alias ".subdomain=$(j "p$i.$label") | .ipaddr=\"192.0.2.$(( (i % 250) + 1 ))\""
          [ "$code" = ok ] || { say "   add $i refused: stopping the adds"; break; }
        done
        listing
        say "   answer: $(printf '%s' "$body" | wc -c) octets; records in the zone: $(jq '.answer.domains[0].rrs | length' <<<"$body" 2>/dev/null)"
        say "   under the label: $(under "$label" | wc -l); distinct names: $(under "$label" | jq -r .subname | sort -u | wc -l)"
        say "   page fields in the answer: $(jq -c '.answer.domains[0] | del(.rrs)' <<<"$body" 2>/dev/null | cut -c1-400)"
        say "   kept: $label"
        ;;
      drop)
        check_label "${3:-}"; label="$3"
        say "# P5 drop, zone $zone, label $label, $(date -u +%FT%TZ)"
        remove_under "$label"
        ;;
      *) die "page make [N] | page drop <label>" ;;
    esac
    ;;

  clean)
    check_label "${2:-}"; label="$2"
    say "# clean, zone $zone, label $label, $(date -u +%FT%TZ)"
    remove_under "$label"
    ;;

  https-remove)
    # The two HTTPS records the `https` probe of 2026-12-07 left at `h1` and `hp` below the label
    # zwprobe-17dcf4c2c59e9daa. Removal forms tried one by one, each checked by a listing, stopping
    # at the first that removes the record; nothing else is touched (every form names the record's
    # own subdomain, the type HTTPS and its priority). `zone/clear` is never called.
    L="zwprobe-17dcf4c2c59e9daa"
    say "# https-remove, zone $zone, label $L, $(date -u +%FT%TZ)"
    gone() { listing; [ "$(under "$L" | jq -r --arg s "$1.$L" 'select(.subname == $s and .rectype == "HTTPS") | .subname' | wc -l)" = 0 ]; }
    show "$L"
    for rec in "h1|2|alpn=h3" "hp|1|alpn=h2,h3 port=8443 ipv4hint=192.0.2.1"; do
      IFS='|' read -r sub prio value <<<"$rec"
      say ""; say "# $sub.$L HTTPS prio $prio value $value"
      if gone "$sub"; then say "   already gone"; continue; fi
      done_form=""
      for form in \
        ".content=$(j ". $value") | .priority=$prio" \
        ".priority=$prio" \
        ".content=$(j "$prio . $value") | .priority=$prio" \
        ".content=$(j "$value") | .priority=$prio" \
        ".content=$(j ".") | .priority=$prio" \
        ".content=$(j ". \"$value\"")"; do
        call zone/remove_record ".subdomain=$(j "$sub.$L") | .record_type=\"HTTPS\" | $form"
        if gone "$sub"; then done_form="$form"; break; fi
      done
      if [ -n "$done_form" ]; then say "   REMOVED by: $done_form"; else say "   NOT REMOVED by any form"; fi
    done
    show "$L"
    say "summary: https-remove: left under $L: $(under "$L" | wc -l) records"
    trap - EXIT; exit 0
    ;;

  https)
    # R1: HTTPS records: a host target, two values, priorities 0, 1, 2, several parameters.
    say "# HTTPS, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    call zone/add_alias ".subdomain=$(j "host.$label") | .ipaddr=\"192.0.2.1\""
    call zone/add_https ".subdomain=$(j "h1.$label") | .priority=1 | .target=$(j "host.$label.$zone.") | .value=\"alpn=h2\""
    call zone/add_https ".subdomain=$(j "h1.$label") | .priority=2 | .target=\".\" | .value=\"alpn=h3\""
    call zone/add_https ".subdomain=$(j "h0.$label") | .priority=0 | .target=$(j "host.$label.$zone.")"
    call zone/add_https ".subdomain=$(j "hp.$label") | .priority=1 | .target=\".\" | .value=\"alpn=h2,h3 port=8443 ipv4hint=192.0.2.1\""
    show "$label"
    wait_ns
    for n in h1 h0 hp; do ask "$n.$label" HTTPS; done
    ;;

  txt2)
    # R4, R5, R6: control characters, text outside ASCII, the length limit between 1025 and 2048.
    say "# TXT forms 2, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    long() { printf 'zwprobe-%s-' "$1"; head -c "$(($1 - ${#1} - 9))" /dev/zero | tr '\0' 'x'; }
    i=0
    while IFS= read -r -d '' value; do
      i=$((i + 1))
      say ""; say "# u$i: $(j "$value" | cut -c1-100) ($(printf '%s' "$value" | wc -c) octets)"
      call zone/add_txt ".subdomain=$(j "u$i.$label") | .text=$(j "$value")"
    done < <(printf '%s\0' \
      $'c\x02two' $'c\x1fone-f' $'c\x7fdel' $'cr\rhere' $'lf\nhere' \
      "café" "漢字" "zw 😀 emoji" \
      "$(long 1100)" "$(long 1500)" "$(long 1800)" "$(long 2000)" "$(long 2047)")
    show "$label"
    wait_ns
    for n in $(seq 1 "$i"); do ask "u$n.$label" TXT; done
    ;;

  remove)
    # R7, R8: what a removal with a blank content, a content in other letter case and a content
    # with a trailing space removes. Only the test's own records at the label are at stake.
    say "# removal matching, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    for t in zwprobeab zwprobecd; do call zone/add_txt ".subdomain=$(j "b.$label") | .text=$(j "$t")"; done
    say ""; say "# R7: content \"\" (the client never sends this)"
    call zone/remove_record ".subdomain=$(j "b.$label") | .record_type=\"TXT\" | .content=\"\""
    show "$label"
    for t in zwprobeab zwprobecd; do call zone/add_txt ".subdomain=$(j "b2.$label") | .text=$(j "$t")"; done
    say ""; say "# R7: content \" \""
    call zone/remove_record ".subdomain=$(j "b2.$label") | .record_type=\"TXT\" | .content=\" \""
    show "$label"
    call zone/add_txt ".subdomain=$(j "c.$label") | .text=\"zwprobeab\""
    say ""; say "# R8: content in upper case"
    call zone/remove_record ".subdomain=$(j "c.$label") | .record_type=\"TXT\" | .content=\"ZWPROBEAB\""
    show "$label"
    say ""; say "# R8: content with a trailing space"
    call zone/remove_record ".subdomain=$(j "c.$label") | .record_type=\"TXT\" | .content=\"zwprobeab \""
    show "$label"
    ;;

  ns)
    # R9: NS record numbers 0, 2, 2 again, 5; what the listing states; removal by each number.
    say "# NS record numbers, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    for nr in 0 2 2 5; do
      call zone/add_ns ".subdomain=$(j "n.$label") | .dns_server=$(j "ns$nr-$RANDOM.zw-live.example.net.") | .record_number=$nr"
    done
    show "$label"
    wait_ns
    ask "n.$label" NS
    ;;

  srv)
    # R10: which SRV owner names `zone/add_srv` takes.
    say "# SRV owners, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    for svc in _a._udp _a._b _x-y._tcp _UP._TCP _a.b _a._b._c a._tcp; do
      call zone/add_srv ".service=$(j "$svc.$label") | .priority=10 | .weight=0 | .port=443 | .target=\"sip.example.net.\""
    done
    show "$label"
    ;;

  caa)
    # R12: other tags, other flags, values with a quote or a backslash.
    say "# CAA, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    call zone/add_caa ".subdomain=$(j "a1.$label") | .flags=0 | .tag=\"issuemail\" | .value=\"ca.example.net\""
    call zone/add_caa ".subdomain=$(j "a2.$label") | .flags=0 | .tag=\"contactemail\" | .value=\"security@example.net\""
    for fl in 1 64 255; do call zone/add_caa ".subdomain=$(j "f$fl.$label") | .flags=$fl | .tag=\"issue\" | .value=\"ca.example.net\""; done
    call zone/add_caa ".subdomain=$(j "q.$label") | .flags=0 | .tag=\"issue\" | .value=$(j 'ca.example.net; note="x"')"
    call zone/add_caa ".subdomain=$(j "b.$label") | .flags=0 | .tag=\"issue\" | .value=$(j 'ca.example.net\x')"
    show "$label"
    wait_ns
    for n in a1 a2 f1 f64 f255 q b; do ask "$n.$label" CAA; done
    ;;

  targets)
    # R13: MX, NS and SRV targets without the trailing dot, of one label, and `@`.
    say "# targets without the dot, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    k=0
    for t in "host.$label" "host" "@" "mx.example.net"; do
      k=$((k + 1)); say ""; say "# target $k: $t"
      call zone/add_mx ".subdomain=$(j "m-$k.$label") | .mail_server=$(j "$t") | .priority=10"
      call zone/add_ns ".subdomain=$(j "n-$k.$label") | .dns_server=$(j "$t") | .record_number=1"
      call zone/add_srv ".service=$(j "_s$RANDOM._tcp.$label") | .priority=10 | .weight=0 | .port=443 | .target=$(j "$t")"
    done
    show "$label"
    ;;

  addr)
    # R14, R15: the same address added twice; an IPv6 address to add_alias, an IPv4 one to add_aaaa.
    say "# addresses, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    call zone/add_alias ".subdomain=$(j "d.$label") | .ipaddr=\"192.0.2.7\""
    call zone/add_alias ".subdomain=$(j "d.$label") | .ipaddr=\"192.0.2.7\""
    call zone/add_aaaa ".subdomain=$(j "d6.$label") | .ipaddr=\"2001:db8::7\""
    call zone/add_aaaa ".subdomain=$(j "d6.$label") | .ipaddr=\"2001:db8::7\""
    call zone/add_alias ".subdomain=$(j "x4.$label") | .ipaddr=\"2001:db8::8\""
    call zone/add_aaaa ".subdomain=$(j "x6.$label") | .ipaddr=\"192.0.2.8\""
    show "$label"
    ;;

  misc)
    # R16: the answers the mock invents, by calls that write nothing or are refused.
    say "# small answers, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    call zone/add_alias ".subdomain=$(j "m.$label")"
    call zone/remove_record ".subdomain=$(j "m.$label") | .record_type=\"ZWPROBE\" | .content=\"x\""
    call zone/zwprobe_nothing "."
    say ""; say "## zone/nop without input_data and input_format"
    post zone/nop; say "   -> $code"; { jq -c . <<<"$body" 2>/dev/null || echo "$body"; } | cut -c1-1500 | sed 's/^/   /' | tee -a "$log"; sleep 3.2
    call zone/nop ".domains=[]"
    call zone/nop ".domains=[{}]"
    call zone/nop ".domains=[{dname:$(j "$zone.")}]"
    call zone/nop ".domains=[{dname:$(j "$zone")},{dname:$(j "$label.invalid")}]"
    call zone/nop ".username=\"zwprobe\" | .password=\"zwprobe\""
    say ""; say "## Content-Type of a plain answer"
    call zone/nop ".output_content_type=\"plain\""
    say "   headers: $(grep -i '^content-type' <<<"$headers")"
    ;;

  publish)
    # R17: a backslash before other characters at the name servers; the scope of the letter-case
    # rule; a removal with its subdomain in upper case.
    say "# publication, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    call zone/add_txt ".subdomain=$(j "p1.$label") | .text=$(j 'back\qslash')"
    call zone/add_txt ".subdomain=$(j "p2.$label") | .text=$(j 'two\\back')"
    call zone/add_txt ".subdomain=$(j "p3.$label") | .text=\"Abcprobe\""
    call zone/add_txt ".subdomain=$(j "p4.$label") | .text=\"abcprobe\""
    show "$label"
    wait_ns
    for n in p1 p2 p3 p4; do ask "$n.$label" TXT; done
    say ""; say "# a removal with the subdomain in upper case"
    call zone/remove_record ".subdomain=$(j "P4.${label^^}") | .record_type=\"TXT\" | .content=\"abcprobe\""
    show "$label"
    ;;

  ttl2)
    # R23: a `ttl` field on the other add functions.
    say "# TTL on other adds, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    call zone/add_txt ".subdomain=$(j "t.$label") | .text=\"zwprobe\" | .ttl=60"
    call zone/add_cname ".subdomain=$(j "c.$label") | .canonical_name=\"target.example.net.\" | .ttl=60"
    call zone/add_mx ".subdomain=$(j "m.$label") | .mail_server=\"mx.example.net.\" | .priority=10 | .ttl=60"
    call zone/add_ns ".subdomain=$(j "n.$label") | .dns_server=\"ns.zw-live.example.net.\" | .record_number=1 | .ttl=60"
    call zone/add_srv ".service=$(j "_s._tcp.$label") | .priority=10 | .weight=0 | .port=443 | .target=\"sip.example.net.\" | .ttl=60"
    call zone/add_caa ".subdomain=$(j "a.$label") | .flags=0 | .tag=\"issue\" | .value=\"ca.example.net\" | .ttl=60"
    call zone/add_aaaa ".subdomain=$(j "v6.$label") | .ipaddr=\"2001:db8::9\" | .ttl=60"
    show "$label"
    wait_ns
    ask "t.$label" TXT; ask "c.$label" CNAME; ask "m.$label" MX; ask "_s._tcp.$label" SRV; ask "a.$label" CAA; ask "v6.$label" AAAA
    ;;

  delegation)
    # R25: what the name servers answer for a delegation below the zone: the referral's authority
    # section, compared with the NS records written.
    say "# delegation, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    call zone/add_ns ".subdomain=$(j "d.$label") | .dns_server=\"ns1.zw-live.example.net.\" | .record_number=1"
    call zone/add_ns ".subdomain=$(j "d.$label") | .dns_server=\"ns2.zw-live.example.net.\" | .record_number=2"
    show "$label"
    wait_ns
    for ns in $(servers); do
      say "   $ns NS d.$label: $(dig +norecurse +noall +answer +authority +comments NS "d.$label.$zone." "@$ns" | grep -E 'status:|flags:|IN' | tr '\n' ' ' | cut -c1-900)"
    done
    ;;

  cert)
    # R21: one `nop` with the client certificate of the credentials, when they hold one. The PEM
    # pair goes to two files of mode 600 in a private directory that is removed at once.
    say "# client certificate, $(date -u +%FT%TZ)"
    has="$(jq -rn '($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson) | ((.tls_cert_pem // "") != "" and (.tls_key_pem // "") != "")')"
    if [ "$has" != true ]; then
      say "summary: cert: the credentials hold no tls_cert_pem and tls_key_pem; nothing sent"
      exit 0
    fi
    dir="$(mktemp -d /var/tmp/zwprobe-cert.XXXXXX)"; chmod 700 "$dir"
    trap 'rm -rf "$dir"' EXIT
    (umask 077
     jq -rn '($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson).tls_cert_pem' > "$dir/c"
     jq -rn '($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson).tls_key_pem' > "$dir/k")
    for with in with without; do
      args=(); [ "$with" = with ] && args=(--cert "$dir/c" --key "$dir/k")
      out="$(form | curl -sS --max-time 40 "${args[@]}" -K - -X POST "$api/nop" 2>&1 | tr -d '\r' | redact)"
      say "   $with the certificate: $(jq -c '{result, error_code, error_text}' <<<"$out" 2>/dev/null || echo "$out" | cut -c1-300)"
      sleep 3.2
    done
    rm -rf "$dir"
    say "summary: cert: see the two lines above"
    ;;

  soa)
    # R24: the zone-wide TTL. One `zone/update_soa` with `ttl` 1h, a record to serve, then the
    # previous `ttl` and `minimum_ttl` restored, also when the probe fails part-way.
    say "# SOA TTL, zone $zone, label $label, $(date -u +%FT%TZ)"
    listing
    old_ttl="$(jq -r '.answer.domains[0].soa.ttl // empty' <<<"$body")"
    old_min="$(jq -r '.answer.domains[0].soa.minimum_ttl // empty' <<<"$body")"
    [ -n "$old_ttl" ] && [ -n "$old_min" ] || { say "   no soa object in the listing: nothing changed"; exit 1; }
    say "   soa before: ttl $old_ttl, minimum_ttl $old_min"
    restore() {
      say ""; say "# restore the soa"
      call zone/update_soa ".ttl=$(j "$old_ttl") | .minimum_ttl=$(j "$old_min")"
      listing
      say "   soa after the restore: $(jq -c '.answer.domains[0].soa' <<<"$body")"
      cleanup
    }
    trap restore EXIT
    call zone/add_alias ".subdomain=$(j "s.$label") | .ipaddr=\"192.0.2.60\""
    call zone/update_soa ".ttl=\"1h\" | .minimum_ttl=$(j "$old_min")"
    listing
    say "   soa now: $(jq -c '.answer.domains[0].soa' <<<"$body")"
    wait_ns
    ask "s.$label" A
    for ns in $(servers); do say "   $ns SOA: $(dig +norecurse +noall +answer SOA "$zone." "@$ns" | tr '\n' ' ' | cut -c1-300)"; done
    ;;

  rate3)
    # R2 (write rate): `zone/add_txt` calls back to back, at most 40, under the label, stopped at
    # the first refusal. After a refusal nothing more is sent, cleanup included: run
    # `clean <label>` once it has ended (15 minutes or more).
    say "# rate3, zone $zone, label $label, $(date -u +%FT%TZ)"
    trap cleanup EXIT
    start="$(date +%s.%N)"; n=0
    while [ "$n" -lt 40 ]; do
      n=$((n + 1))
      post zone/add_txt "$(jq -cn --arg z "$zone" --arg s "w.$label" --arg t "zwprobe$n" '{domains:[{dname:$z}],subdomain:$s,text:$t,output_content_type:"plain"}')"
      case "$code" in
        *EXCEEDED*)
          elapsed="$(awk -v a="$start" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}')"
          say "   refusal at add $n after $elapsed s: $code $(jq -r '.error_text // empty' <<<"$body" 2>/dev/null); headers: $(tr '\n' '|' <<<"$headers")"
          say "summary: rate3: $((n - 1)) adds accepted in $elapsed s, then $code; run: $0 clean $label after 15 minutes"
          trap - EXIT; exit 0 ;;
        ok) ;;
        *) say "   add $n: $code" ;;
      esac
    done
    elapsed="$(awk -v a="$start" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}')"
    say "summary: rate3: $n adds back to back in $elapsed s, no refusal"
    ;;

  rate2)
    # R2, R3: the pattern of 2026-12-06 with zone reads: calls 2.5 s apart until the first refusal
    # (at most 12), then nothing for 15 minutes and one read; if refused, 15 more and one read.
    # Run it LAST: a refusal is expected to last a quarter of an hour or more.
    say "# rate2, $(date -u +%FT%TZ)"
    start="$(date +%s)"; n=0; refused=""
    while [ "$n" -lt 12 ]; do
      n=$((n + 1))
      post zone/get_resource_records "$(jq -cn --arg z "$zone" '{domains:[{dname:$z}]}')"
      say "   $(date -u +%T) read $n: $code"
      case "$code" in *EXCEEDED*) refused="$code"; break ;; esac
      sleep 2.5
    done
    if [ -z "$refused" ]; then
      say "summary: rate2: $n reads 2.5 s apart in $(( $(date +%s) - start )) s, no refusal"
    else
      say "   refusal: $code $(jq -r '.error_text // empty' <<<"$body" 2>/dev/null); headers: $(tr '\n' '|' <<<"$headers")"
      t0="$(date +%s)"
      for wait in 900 900; do
        say "   waiting $wait s without a request"; sleep "$wait"
        post zone/get_resource_records "$(jq -cn --arg z "$zone" '{domains:[{dname:$z}]}')"
        say "   $(date -u +%T) one read after $(( $(date +%s) - t0 )) s: $code"
        case "$code" in *EXCEEDED*) ;; *) break ;; esac
      done
      say "summary: rate2: refused ($refused) at read $n, $(( t0 - start )) s after the first; the last read after $(( $(date +%s) - t0 )) s answered $code"
    fi
    exit 0
    ;;

  login)
    # R26: a wrong password and a wrong username, one `nop` each. Needs the maintainer's yes:
    # failed logins may count toward a lockout.
    say "# login, $(date -u +%FT%TZ)"
    for which in password username; do
      out="$(jq -rn --arg w "$which" '($ENV.ZONEWRIGHT_LIVE_REGRU_SETTINGS|fromjson) as $s
          | def q: gsub("\\\\";"\\\\") | gsub("\"";"\\\"");
            (if $w == "username" then "zwprobe-no-such-user" else $s.username end) as $u
          | "data-urlencode = \"username=\($u|q)\"\ndata-urlencode = \"password=zwprobe-wrong\"\ndata-urlencode = \"output_format=json\""' \
        | curl -sS --max-time 40 -K - -X POST "$api/nop" 2>&1 | tr -d '\r' | redact)"
      say "   wrong $which: $(jq -c '{result, error_code, error_text}' <<<"$out" 2>/dev/null || echo "$out" | cut -c1-300)"
      sleep 3.2
    done
    ;;

  rate)
    # Calls of `nop` (it authenticates and does nothing) one after another without pauses,
    # stopped at the first refusal or after 300 calls. After a refusal nothing more is sent:
    # every call during a refusal was seen to prolong it.
    say "# P6 rate limit, $(date -u +%FT%TZ)"
    start="$(date +%s.%N)"; accepted=0
    for i in $(seq 1 300); do
      post nop
      if [ "$code" != ok ]; then
        elapsed="$(awk -v a="$start" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}')"
        say "   accepted: $accepted calls in $elapsed s; refused: call $i at $(date -u +%T)"
        say "   code: $code; text: $(jq -r '.error_text // empty' <<<"$body" 2>/dev/null)"
        say "   headers:"; sed 's/^/     /' <<<"$headers" | grep -viE '^ *set-cookie' | tee -a "$log"
        say "   body: $(jq -c . <<<"$body" 2>/dev/null | cut -c1-1000)"
        say "   no further call is made; do not run anything against reg.ru until the block has ended"
        say "summary: rate: $accepted nop calls accepted in $elapsed s, then refused with $code at call $i"
        exit 0
      fi
      accepted=$((accepted + 1))
    done
    elapsed="$(awk -v a="$start" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b-a}')"
    say "   no refusal within $accepted calls in $elapsed s"
    say "   headers of the last answer:"; sed 's/^/     /' <<<"$headers" | grep -viE '^ *set-cookie' | tee -a "$log"
    say "summary: rate: $accepted nop calls accepted in $elapsed s, no refusal"
    ;;

  *)
    sed -n '2,/^set -uo/p' "$0" | sed '$d'
    exit 2
    ;;
esac
say ""; say "# done, $(date -u +%FT%TZ)"
