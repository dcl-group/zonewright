#!/usr/bin/env bash
# Probes of release 0.5.0 for reg.ru: the SOA times of design item 54 (open point 54), by plain
# requests whose answer bodies are kept in the log (the crate never logs a body).
#
# Run by the maintainer only, one mode at a time. The mode `soa` is the one apex write the
# maintainer allowed in a delegated test zone (TESTING_PROVIDERS.md, section 14): MINIMUM of the
# zone's SOA, set back at the end. The TTL of the zone (`ttl`, the TTL every record is served with)
# is only ever sent as read.
#
#   live/scripts/live-probe-050-regru.sh soa [T]   the zone's listing and its served SOA and NS read;
#                                            `zone/update_soa` with `minimum_ttl` T (`<n>h` or
#                                            `<n>d`; default an hour more than read) and
#                                            `ttl` as read (the answer kept), the listing read at
#                                            once, the served SOA asked until it follows; then
#                                            `minimum_ttl` alone, set back to the value read (does
#                                            `ttl` stay?); then both times as read, the listing and
#                                            the served SOA compared with what was read first. The
#                                            times are set back at exit whatever happened, unless a
#                                            rate refusal stopped the run (then the log says what to
#                                            set back; the summary is printed in either case)
#   live/scripts/live-probe-050-regru.sh cleanup   removes every record whose name holds, as one whole
#                                            label, exactly `<prefix>-p050-<8 hex digits>` (the
#                                            mode `soa` writes none)
#
# Variables: the ZONEWRIGHT_LIVE_REGRU_* lines of $ZW_LIVE_ENV (default ~/.env, mode 600), loaded with
# eval and never printed (SETTINGS, CREDENTIALS, ZONE, PREFIX). One call every 3.2 s. A rate refusal
# (HTTP 429 or `EXCEEDED_ALLOWED_CONNECTION_RATE`) ends the run without another call. The password
# is replaced by <redacted> in everything printed.
#
# Never add `set -x` here: it would print the password.
set -uo pipefail
export LC_ALL=C
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"
case "$mode" in soa | cleanup) ;; *) sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
die() { echo "probe: $*" >&2; exit 2; }
[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_REGRU_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_REGRU_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines
zone="${ZONEWRIGHT_LIVE_REGRU_ZONE%.}"
prefix="${ZONEWRIGHT_LIVE_REGRU_PREFIX:-}"
[[ "$prefix" =~ ^zw[a-z0-9-]{0,30}$ ]] || die "ZONEWRIGHT_LIVE_REGRU_PREFIX must be one label that begins with zw"
api="https://api.reg.ru/api/regru2"
mkdir -p "$logdir"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-regru-probe-050-$mode.log"
say() { echo "$*" | tee -a "$log"; }

# The password never reaches the command line: curl reads the form fields from its standard input.
form() { # [input JSON]: curl configuration with the form fields
  INPUT="${1:-}" jq -rn '($ENV.ZONEWRIGHT_LIVE_REGRU_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson) as $c
    | def q: gsub("\\\\";"\\\\") | gsub("\"";"\\\"");
      "data-urlencode = \"username=\($s.username|q)\"\ndata-urlencode = \"password=\($c.password|q)\"\ndata-urlencode = \"output_format=json\""
      + (if $ENV.INPUT == "" then "" else "\ndata-urlencode = \"input_format=json\"\ndata-urlencode = \"input_data=\($ENV.INPUT|q)\"" end)'
}
redact() { jq -Rrs '($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson).password as $p | split($p) | join("<redacted>")'; }

# call <function> <jq filter on the input>: one zone call, logged, then the pause; sets $body,
# $status (the HTTP status) and $code (ok or the error code). A rate refusal (HTTP 429, or the
# code `EXCEEDED_ALLOWED_CONNECTION_RATE`; the crate's `regru/api.rs` treats both as one) ends the
# probe at once, without any further call: in the body of the script the call exits; inside the
# exit trap `finish` it returns 1 instead, so that `finish` still prints what to set back by hand
# and the summary. After a rate refusal `call` sends nothing.
rate_stop=0
exiting=0
call() {
  local fn="$1" extra="${2:-.}" input out
  if [ "$rate_stop" = 1 ]; then status=""; body=""; code=""; [ "$exiting" = 1 ] || exit 3; return 1; fi
  input="$(jq -cn --arg z "$zone" "{domains:[{dname:\$z}]} | $extra")"
  say ""; say "## $fn $(jq -c 'del(.domains)' <<<"$input")"
  out="$(form "$input" | curl -sS --max-time 40 -K - -X POST -w '\n%{http_code}' "$api/$fn" 2>&1)"
  status="${out##*$'\n'}"
  body="$(printf '%s' "${out%$'\n'*}" | tr -d '\r' | redact)"
  [ "$status" = "$out" ] && body=""
  code="$(jq -r 'if .result=="success" then ((.answer.domains // [{result:"success"}])[0] | if .result=="success" then "ok" else (.error_code // "?") end) else (.error_code // "?") end' <<<"$body" 2>/dev/null || echo "?")"
  say "   -> $status $code"
  { jq -c . <<<"$body" 2>/dev/null || echo "$body"; } | cut -c1-3000 | sed 's/^/   /' | tee -a "$log"
  if [ "$status" = 429 ] || [[ "$code" == *EXCEEDED_ALLOWED_CONNECTION_RATE* ]]; then
    rate_stop=1
    say "   RATE REFUSAL: the probe stops without another call."
    [ "$exiting" = 1 ] || exit 3
    return 1
  fi
  sleep 3.2
}
j() { jq -cn --arg v "$1" '$v'; }
servers() { dig +short NS "$zone." @1.1.1.1 | sort; }

# Seconds of a time as the API spells it (`3h`, `1d`), and the API's spelling of seconds.
secs() { case "$1" in *h) echo $(( ${1%h} * 3600 )) ;; *d) echo $(( ${1%d} * 86400 )) ;; *) echo "" ;; esac; }
spell() { if [ $(( $1 % 86400 )) = 0 ]; then echo "$(( $1 / 86400 ))d"; else echo "$(( $1 / 3600 ))h"; fi; }

summary="$mode: did not finish"
changed=0
old_ttl=""; old_min=""
finish() {
  exiting=1
  if [ "$changed" = 1 ] && [ "$rate_stop" = 0 ]; then
    say ""; say "# set the times back as read: ttl $old_ttl, minimum_ttl $old_min"
    if call zone/update_soa ".ttl=$(j "$old_ttl") | .minimum_ttl=$(j "$old_min")" && call zone/get_resource_records; then
      say "   soa now: $(jq -c '.answer.domains[0].soa' <<<"$body")"
      [ "$(jq -c '.answer.domains[0].soa | {ttl, minimum_ttl}' <<<"$body")" = "$(jq -cn --arg t "$old_ttl" --arg m "$old_min" '{ttl:$t, minimum_ttl:$m}')" ] && changed=0
    fi
  fi
  [ "$rate_stop" = 1 ] && [ "$changed" = 1 ] && say "   SET BACK BY HAND once the refusal has ended: zone/update_soa ttl $old_ttl, minimum_ttl $old_min"
  [ "$rate_stop" = 1 ] && [ "$mode" = cleanup ] && summary="cleanup: stopped by a rate refusal after ${n:-0} records removed; run it again once the refusal has ended${listing_note:-}"
  say "summary: $summary$([ "$changed" = 1 ] && echo "; THE SOA TIMES WERE NOT SET BACK (ttl $old_ttl, minimum_ttl $old_min)")$([ "$rate_stop" = 1 ] && echo "; stopped by a rate refusal")"
}
trap finish EXIT

say "# regru probe 0.5.0 $mode, zone $zone, $(date -u +%FT%TZ)"

if [ "$mode" = cleanup ]; then
  # The prefix is one label of [a-z0-9-] (checked above): it holds no regex metacharacter, and `-`
  # is literal outside brackets. A name matches only with the exact label of a probe run.
  say "# cleanup mode: records whose name holds the label $prefix-p050-<8 hex digits>"
  listing_note="; record listing failed; no records removed"
  call zone/get_resource_records
  if [ "$status" != 200 ] || [ "$code" != ok ] || ! records="$(jq -ce --arg re "^$prefix-p050-[0-9a-f]{8}\$" '
    .answer.domains[0].rrs | arrays
    | select(all(.[]; (.subname | type) == "string" and (.rectype | type) == "string"))
    | map(select(.subname | ascii_downcase | split(".") | any(test($re))))
  ' <<<"$body" 2>/dev/null)"; then
    summary="cleanup: record listing failed; no records removed"
    exit 1
  fi
  listing_note=""
  n=0; unconfirmed=0
  while IFS= read -r rec; do
    [ -n "$rec" ] || continue
    sub="$(jq -r .subname <<<"$rec")"; rt="$(jq -r .rectype <<<"$rec")"; content="$(jq -r '.content // ""' <<<"$rec")"
    call zone/remove_record ".subdomain=$(j "$sub") | .record_type=$(j "$rt") | .content=$(j "$content")"
    if [ "$status" = 200 ] && [ "$code" = ok ]; then n=$((n + 1)); else unconfirmed=$((unconfirmed + 1)); fi
  done < <(jq -c '.[]' <<<"$records")
  summary="cleanup: $n records removed"
  if [ "$unconfirmed" -gt 0 ]; then
    summary+="; $unconfirmed record removals unconfirmed"
    exit 1
  fi
  exit 0
fi

# served_soa: each name server's SOA and the TTL it serves NS with.
served_soa() {
  local ns
  for ns in $(servers); do
    say "   SERVED $ns: SOA $(dig +norec +noall +answer SOA "$zone." "@$ns" | tr -s ' \t' ' ' | cut -c1-300) | NS TTL $(dig +norec +noall +answer NS "$zone." "@$ns" | awk '{print $2}' | sort -u | tr '\n' ' ')"
  done
}
# until_minimum <seconds>: asks every name server every 20 s (at most 600 s) until it serves an
# SOA whose MINIMUM is that number; prints the time each took.
until_minimum() {
  local ns start now got
  for ns in $(servers); do
    start="$(date +%s)"
    while :; do
      got="$(dig +norec +short SOA "$zone." "@$ns" | awk '{print $7}')"
      now="$(date +%s)"
      [ "$got" = "$1" ] && break
      [ $((now - start)) -ge 600 ] && break
      sleep 20
    done
    say "   $ns: MINIMUM $got after $((now - start)) s (expected $1)"
  done
}

say ""; say "# before: the listing (records and soa) and what the name servers serve"
call zone/get_resource_records
before="$(jq -cS '.answer.domains[0] | {rrs, soa}' <<<"$body")"
old_ttl="$(jq -r '.answer.domains[0].soa.ttl // empty' <<<"$body")"
old_min="$(jq -r '.answer.domains[0].soa.minimum_ttl // empty' <<<"$body")"
[ -n "$(secs "$old_ttl")" ] && [ -n "$(secs "$old_min")" ] || { say "   the soa object is not in a form this probe reads: nothing changed"; summary="soa: nothing changed"; exit 1; }
say "   soa before: ttl $old_ttl, minimum_ttl $old_min; records: $(jq '.rrs | length' <<<"$before")"
served_soa

new_min="${2:-$(spell $(( $(secs "$old_min") + 3600 )))}"
[[ "$new_min" =~ ^[1-9][0-9]*[hd]$ ]] && [ "$new_min" != "$old_min" ] || { say "   the new MINIMUM must be <n>h or <n>d and differ from $old_min"; summary="soa: nothing changed"; exit 1; }
say ""; say "# 1. minimum_ttl $old_min -> $new_min, ttl resent as read ($old_ttl)"
changed=1
call zone/update_soa ".ttl=$(j "$old_ttl") | .minimum_ttl=$(j "$new_min")"
a1="$code"
call zone/get_resource_records
say "   soa read at once: $(jq -c '.answer.domains[0].soa' <<<"$body")"
say "# the name servers, until MINIMUM is $(secs "$new_min")"
until_minimum "$(secs "$new_min")"
served_soa

say ""; say "# 2. minimum_ttl alone, back to $old_min (no ttl sent)"
call zone/update_soa ".minimum_ttl=$(j "$old_min")"
a2="$code"
call zone/get_resource_records
say "   soa read at once: $(jq -c '.answer.domains[0].soa' <<<"$body")"

say ""; say "# 3. both times as read: ttl $old_ttl, minimum_ttl $old_min"
call zone/update_soa ".ttl=$(j "$old_ttl") | .minimum_ttl=$(j "$old_min")"
call zone/get_resource_records
after="$(jq -cS '.answer.domains[0] | {rrs, soa}' <<<"$body")"
if [ "$(jq -c '.soa | {ttl, minimum_ttl}' <<<"$after")" = "$(jq -cn --arg t "$old_ttl" --arg m "$old_min" '{ttl:$t, minimum_ttl:$m}')" ]; then changed=0; fi
say "   soa after: $(jq -c '.soa' <<<"$after")"
if [ "$before" = "$after" ]; then
  say "   the listing (records and soa) equals the one read first"
else
  say "   THE LISTING DIFFERS from the one read first:"
  say "   before: $(cut -c1-2000 <<<"$before")"
  say "   after:  $(cut -c1-2000 <<<"$after")"
fi
say "# the name servers, until MINIMUM is $(secs "$old_min") again"
until_minimum "$(secs "$old_min")"
served_soa
summary="soa: update with both times $a1, minimum_ttl alone $a2; set back: $([ "$changed" = 0 ] && echo yes || echo NO); listing as before: $([ "$before" = "$after" ] && echo yes || echo NO)"
