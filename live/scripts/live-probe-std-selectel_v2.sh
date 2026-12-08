#!/usr/bin/env bash
# Standard probes of the Selectel v2 API (TESTING_PROVIDERS.md, section 6) that the scouting of
# 2026-12-07 marked missing or partly done and that plain requests can show. Answers are kept in
# the log; the crate's own live tests never log a body.
#
# Run by the maintainer only, one mode at a time, with a
# pause between modes, and `rate` last of everything (it can block the account).
#
#   live/scripts/live-probe-std-selectel_v2.sh forms   P1 and P2: the TXT forms not sent before (spaces at
#                                                 both ends, two spaces in a row, `;` alone, `;` inside
#                                                 without spaces), each asked at every name server;
#                                                 the literal form of names and values for AAAA, NS,
#                                                 a wildcard, a name two labels below, the order of
#                                                 values, upper case in names inside values, targets
#                                                 inside the zone and at the zone (about 3 minutes)
#   live/scripts/live-probe-std-selectel_v2.sh ttl     P3 and tail S7: creates of one A rrset each with no
#                                                 TTL, 0, 1, 5, 6, 30, 58, 59, 60, 604800 and 604801;
#                                                 the stored TTL and the TTL each name server serves
#                                                 (about 3 minutes)
#   live/scripts/live-probe-std-selectel_v2.sh content tails S8, S9, S11, S13, S19, S20: HTTPS/SVCB forms
#                                                 the client refuses (`alpn=h3-29`, keyNNNNN values
#                                                 with `-` and a space, `mandatory` naming a key,
#                                                 parameters in alias mode), names with an escaped
#                                                 label (owner and CNAME target), the SOA as stated,
#                                                 equal contents of CAA, ALIAS/SVCB/HTTPS targets
#                                                 without the dot, TXT strings two spaces apart, and
#                                                 malformed TXT, HTTPS, AAAA, SSHFP and CAA content
#                                                 (about 4 minutes)
#   live/scripts/live-probe-std-selectel_v2.sh meta    tails S2, S3, S4: a record with `disabled` true
#                                                 (stored, listed, served?), a `comment` kept or
#                                                 cleared by a PATCH without it, `X-Managed-By` on a
#                                                 PATCH and on DELETEs (with and without it, not a
#                                                 UUID, with a body) (about 4 minutes)
#   live/scripts/live-probe-std-selectel_v2.sh filter  tails S18, S19: the zone `filter` with a prefix and
#                                                 a suffix of the zone name, the rrset `name` filter
#                                                 with a prefix and without the dot, a GET of an
#                                                 unknown rrset ID and zone ID (about 1 minute)
#   live/scripts/live-probe-std-selectel_v2.sh auth    tails S5, S19: a request with a wrong token, one
#                                                 without the token header, and one with a token
#                                                 revoked by `DELETE /auth/tokens` (a second token of
#                                                 the probe's own); writes nothing (under a minute)
#   live/scripts/live-probe-std-selectel_v2.sh ratew   tail S6: writes only, an update of one rrset of the
#                                                 probe's own, 8 at a time, up to $ZW_RATE_MAX
#                                                 (default 2000); stops at the first 4xx refusal, a
#                                                 5xx is counted; then waits 60 s and tries once more
#   live/scripts/live-probe-std-selectel_v2.sh zone    tail S15: a zone `zwprobe-<hex>.<zone>` created and
#                                                 deleted by the probe; the answers for its old ID
#                                                 (listing, create, the zone itself) (about 1 minute)
#   live/scripts/live-probe-std-selectel_v2.sh project tail S16: builds settings that name the project the
#                                                 other way (project_id <-> project_name, from the
#                                                 token answer) in a private file and runs the live
#                                                 tests read_only and add_and_remove with them
#                                                 (about 5 minutes)
#   live/scripts/live-probe-std-selectel_v2.sh disabled  tail S2: when a record with `disabled` true in a
#                                                 set with an enabled one becomes visible to a read
#                                                 by name, by ID and to the listing (about 2 minutes)
#   live/scripts/live-probe-std-selectel_v2.sh rate    P6: reads only (one-item rrset listings), 16 at a
#                                                 time, up to $ZW_RATE_MAX (default 1600; tail S6:
#                                                 run with ZW_RATE_MAX=8000); stops at the first refusal and
#                                                 prints the count, the seconds, the status, the
#                                                 headers and the body of it, then exits without
#                                                 another request
#
# P4 (an unknown zone) is not here: it was done (the live test `probes` and the probe of
# 2026-12-06, section 5); a zone cannot be created and deleted for it on this account by plan.
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600): ZONEWRIGHT_LIVE_SELECTEL_V2_*.
# Every name a probe writes is below a random label `zwprobe-<hex>` of the zone, never at the zone
# itself. What it creates is deleted by the ID the create answered, also when the script stops;
# then the names left under the label are printed. The log holds zone names and the provider's
# answers (without project and account identifiers), never the password or the token.
#
# Never add `set -x` here: it would print the credentials.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
mode="${1:-}"

die() { echo "probe: $*" >&2; exit 2; }

case "$mode" in
  forms | ttl | content | meta | filter | auth | ratew | zone | project | disabled | rate) ;;
  *) die "usage: $0 forms|ttl|content|meta|filter|auth|ratew|zone|project|disabled|rate" ;;
esac

[ -f "$envfile" ] || die "$envfile does not exist"
[ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
lines="$(grep -E "^ZONEWRIGHT_LIVE_SELECTEL_V2_[A-Z_]+='.*'\$" "$envfile" || true)"
[ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_SELECTEL_V2_* lines in $envfile"
eval "$(sed 's/^/export /' <<<"$lines")"
unset lines

mkdir -p "$logdir"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-selectel_v2-probe-std-$mode.log"
say() { echo "$*" | tee -a "$log"; }

S="$ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS"
base="$(jq -r '.base_url // "https://api.selectel.ru/domains/v2"' <<<"$S")"
idurl="$(jq -r '.auth_url // "https://cloud.api.selcloud.ru/identity/v3"' <<<"$S")"
[ "$base" = "https://api.selectel.ru/domains/v2" ] && [ "$idurl" = "https://cloud.api.selcloud.ru/identity/v3" ] \
  || die "the settings override an endpoint URL; the probe sends credentials only to the provider's own endpoints"
zone="${ZONEWRIGHT_LIVE_SELECTEL_V2_ZONE%.}"
L="zwprobe-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
say "# selectel_v2 standard probe $mode, zone $zone, label $L, $(date -u +%FT%TZ)"

# The token request: its body holds the password and its answer the token, so neither is logged.
# The credentials are read from the environment inside jq, never passed as an argument.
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

# req <METHOD> <path> [json body]: one request; the answer body goes to $body, the status to
# $status, both to the log. The token goes to curl on stdin, never on its command line.
req() {
  local method="$1" path="$2" data="${3:-}" out
  say ""
  say "## $method $path"
  [ -z "$data" ] || say "   body: $data"
  local args=(-sS --max-time 40 -K - -X "$method" -w '\n%{http_code}')
  [ -z "$data" ] || args+=(-H 'Content-Type: application/json' --data-binary "$data")
  [ -z "${extra:-}" ] || say "   header: $extra"
  # `noauth=1` sends no token header; `extra` is one more header line (never a credential).
  out="$( { [ -n "${noauth:-}" ] || printf 'header = "X-Auth-Token: %s"\n' "$auth"
            [ -z "${extra:-}" ] || printf 'header = "%s"\n' "$extra"; } | curl "${args[@]}" "$base$path" 2>&1)"
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
  [ "$status" = "$out" ] && body=""
  say "   status: $status"
  if [ -n "$body" ]; then
    { scrub <<<"$body" || echo "$body"; } | cut -c1-6000 | sed 's/^/   /' | tee -a "$log"
  fi
  sleep "${pause:-0.4}"
}

# The delegation as a public resolver states it.
servers() { dig +short NS "$zone." @1.1.1.1 | sort; }

ask_dns() { # <name> <type>: what every name server serves, with the TTL and the octets
  local ns
  for ns in $(servers); do
    say "   $ns $2 $1: $(dig +norecurse +noall +answer +comments "$2" "$1." "@$ns" | grep -E 'status:|IN' | tr '\n' ' ' | cut -c1-900)"
  done
}

wait_served() { # <name> <type>: waits up to 180 s until every name server answers the name
  local deadline=$(( $(date +%s) + 180 )) missing ns
  while :; do
    missing=0
    for ns in $(servers); do
      dig +norecurse +short "$2" "$1." "@$ns" | grep -q . || missing=$((missing + 1))
    done
    [ "$missing" -eq 0 ] && break
    [ "$(date +%s)" -ge "$deadline" ] && break
    sleep 10
  done
  say "   name servers without $1 $2 after the wait: $missing"
}

req GET "/zones?filter=$zone&limit=1000&offset=0"
zid="$(jq -r --arg z "$zone." '.result[]? | select(.name==$z) | .id' <<<"$body" 2>/dev/null | head -1)"
[ -n "$zid" ] || die "the zone $zone is not in the project's zone listing"

if [ "$mode" = rate ]; then
  # Reads only. The header file holds the token: mode 600, in a directory of its own, removed at once.
  tmpd="$(mktemp -d /var/tmp/zwprobe-rate.XXXXXX)"
  ( umask 077; printf 'header = "X-Auth-Token: %s"\n' "$auth" > "$tmpd/h" )
  cap="${ZW_RATE_MAX:-1600}"
  say ""; say "# P6. reads only: GET /zones/<id>/rrset?limit=1, 16 at a time, at most $cap"
  url="$base/zones/$zid/rrset?limit=1&offset=0"
  start=$(date +%s); n=0
  while [ $n -lt "$cap" ] && [ ! -f "$tmpd/hit.h" ]; do
    seq 1 16 | xargs -P 16 -I{} sh -c '
      d="$1"; u="$2"; h="$d/hd.$$"; b="$d/b.$$"
      code="$(curl -sS --max-time 30 -K "$d/h" -D "$h" -o "$b" -w "%{http_code}" "$u" 2>/dev/null)"
      echo "$code" >> "$d/codes"
      case "$code" in 2??) ;; *) [ -f "$d/hit.h" ] || { cp "$h" "$d/hit.h"; cp "$b" "$d/hit.b"; echo "$code" > "$d/hit.s"; } ;; esac
      rm -f "$h" "$b"' _ "$tmpd" "$url"
    n=$((n + 16))
  done
  elapsed=$(( $(date +%s) - start ))
  rm -f "$tmpd/h"
  accepted="$(grep -c '^2' "$tmpd/codes" 2>/dev/null)"; accepted="${accepted:-0}"
  say "   requests sent: $n in $elapsed s; accepted: $accepted; statuses: $(sort "$tmpd/codes" | uniq -c | tr '\n' ' ')"
  if [ -f "$tmpd/hit.h" ]; then
    say "   the first refusal: status $(cat "$tmpd/hit.s")"
    say "   its headers: $(tr -d '\r' < "$tmpd/hit.h" | grep -viE '^(set-cookie|x-auth-token|x-subject-token)' | tr '\n' '|')"
    say "   its body: $(cut -c1-600 "$tmpd/hit.b")"
    say "   stopped at the first refusal; no further request (wait before any other run)"
  else
    say "   no refusal within $n requests"
  fi
  first="$(cat "$tmpd/hit.s" 2>/dev/null || echo none)"
  rm -rf "$tmpd"
  say "summary: rate: $n reads in $elapsed s, accepted $accepted, first refusal: $first"
  exit 0
fi

if [ "$mode" = project ]; then
  # Settings that name the project the other way, built from the token answer in a private file;
  # neither the settings nor the token answer is printed.
  tmpd="$(mktemp -d /var/tmp/zwprobe-project.XXXXXX)"; chmod 700 "$tmpd"
  ( umask 077
    tokenreq="$(jq -cn '($ENV.ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_SELECTEL_V2_CREDENTIALS|fromjson) as $c |
      {auth:{identity:{methods:["password"],password:{user:{name:$s.username,domain:{name:($s.user_domain_name // $s.account_id)},password:$c.password}}},
             scope:{project:(if $s.project_id then {id:$s.project_id} else {name:$s.project_name,domain:{name:$s.account_id}} end)}}}')"
    curl -sS --max-time 40 -o "$tmpd/answer" -H 'Content-Type: application/json' --data-binary @- "$idurl/auth/tokens" <<<"$tokenreq" >/dev/null
    jq -c --slurpfile a "$tmpd/answer" '
      if .project_id then del(.project_id) + {project_name: $a[0].token.project.name}
      else del(.project_name) + {project_id: $a[0].token.project.id} end' <<<"$S" > "$tmpd/settings"
    rm -f "$tmpd/answer" )
  from="$(jq -r 'if .project_id then "project_id" else "project_name" end' <<<"$S")"
  to="$(jq -r 'if .project_id then "project_id" else "project_name" end' "$tmpd/settings" 2>/dev/null)"
  [ -n "$to" ] && [ "$to" != "$from" ] || { rm -rf "$tmpd"; die "could not build the other project setting"; }
  say "   the settings name the project by $from; the runs below use $to"
  results=""
  for t in live_selectel_v2_read_only live_selectel_v2_add_and_remove; do
    tlog="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-selectel_v2-$t-$to.log"
    ( cd "$repo/dev" && ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS="$(cat "$tmpd/settings")" \
        CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/zonewright-targets/live}" \
        cargo test -p zonewright --features selectel_v2,inspector --test selectel_v2 -- \
        --ignored --exact --nocapture "$t" ) > "$tlog" 2>&1
    rc=$?
    say "   $t with $to: exit $rc ($(grep -h 'settings name the project by\|test result' "$tlog" | tr '\n' ' ' | cut -c1-300)); log $tlog"
    results="$results $t=$rc"
  done
  rm -rf "$tmpd"
  say "summary: project: runs with $to:$results"
  exit 0
fi

ids=()
names=()
created=0
refused=0
managed_uuid="5d3c1e2a-7b4f-4c1d-9a8e-0f1e2d3c4b5a"
mk() { # <relative name> <type> <ttl or -> <content>...: one rrset, its ID kept for the cleanup
  local n="$1" t="$2" ttl="$3"; shift 3
  local recs; recs="$(jq -cn '$ARGS.positional | map({content:., disabled:false})' --args "$@")"
  local fqdn="$n.$L.$zone."
  if [ "$ttl" = - ]; then
    req POST "/zones/$zid/rrset" "$(jq -cn --arg n "$fqdn" --arg t "$t" --argjson r "$recs" '{name:$n,type:$t,records:$r}')"
  else
    req POST "/zones/$zid/rrset" "$(jq -cn --arg n "$fqdn" --arg t "$t" --argjson ttl "$ttl" --argjson r "$recs" '{name:$n,type:$t,ttl:$ttl,records:$r}')"
  fi
  local id; id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
  if [ -n "$id" ]; then
    ids+=("$id"); names+=("$fqdn $t"); created=$((created + 1))
    say "   CREATED $fqdn $t: stored ttl=$(jq -c '.ttl' <<<"$body") name=$(jq -c '.name' <<<"$body") records=$(jq -c '[.records[].content]' <<<"$body")"
  else
    refused=$((refused + 1))
    say "   REFUSED $fqdn $t: $status $(jq -c '.description // .' <<<"$body" 2>/dev/null | cut -c1-300)"
  fi
}
cleanup() {
  say ""; say "# cleanup: delete by the ID each create answered"
  local id
  for id in "${ids[@]}"; do
    extra="" req DELETE "/zones/$zid/rrset/$id"
    case "$status" in
      2??|404) ;;
      *) extra="X-Managed-By: $managed_uuid" req DELETE "/zones/$zid/rrset/$id" ;;
    esac
  done
  req GET "/zones/$zid/rrset?limit=1000&offset=0"
  local left; left="$(jq -r --arg l ".$L.$zone." '[.result[]? | select(.name|ascii_downcase|endswith($l)) | "\(.name) \(.type)"] | join(", ")' <<<"$body" 2>/dev/null)"
  say "   left under $L: $left"
  say "   (an empty list means nothing is left; the listing holds at most 1000 rrsets)"
  say "summary: $mode: created $created, refused $refused, left under the label: ${left:-none}${note:+; $note}"
}
trap cleanup EXIT

listed() { # prints every rrset under the label as the listing states it
  req GET "/zones/$zid/rrset?limit=1000&offset=0"
  jq -c --arg l ".$L.$zone." '.result[]? | select(.name|ascii_downcase|endswith($l)) | {name,type,ttl,records:[.records[]|.content]}' <<<"$body" 2>/dev/null \
    | sed 's/^/   LISTED /' | tee -a "$log"
}

case "$mode" in
  ratew)
    # Writes only, to one rrset of the probe's own; the header file holds the token (mode 600).
    mk w A 60 '192.0.2.100'
    wid="${ids[0]:-}"
    [ -n "$wid" ] || die "the rrset for the write loop was not created"
    tmpd="$(mktemp -d /var/tmp/zwprobe-ratew.XXXXXX)"
    ( umask 077; printf 'header = "X-Auth-Token: %s"\nheader = "Content-Type: application/json"\n' "$auth" > "$tmpd/h" )
    cap="${ZW_RATE_MAX:-2000}"
    say ""; say "# S6. writes only: PATCH of one rrset (TTL 60/61), 8 at a time, at most $cap"
    url="$base/zones/$zid/rrset/$wid"
    start=$(date +%s); n=0
    while [ $n -lt "$cap" ] && [ ! -f "$tmpd/hit.h" ]; do
      seq 1 8 | xargs -P 8 -I{} sh -c '
        d="$1"; u="$2"; t="$3"; h="$d/hd.$$"; b="$d/b.$$"
        code="$(curl -sS --max-time 30 -K "$d/h" -X PATCH --data-binary "{\"ttl\":$t,\"records\":[{\"content\":\"192.0.2.100\",\"disabled\":false}]}" -D "$h" -o "$b" -w "%{http_code}" "$u" 2>/dev/null)"
        echo "$code" >> "$d/codes"
        case "$code" in 2??|5??) ;; *) [ -f "$d/hit.h" ] || { cp "$h" "$d/hit.h"; cp "$b" "$d/hit.b"; echo "$code" > "$d/hit.s"; } ;; esac
        rm -f "$h" "$b"' _ "$tmpd" "$url" "$((60 + (n / 8) % 2))"
      n=$((n + 8))
    done
    elapsed=$(( $(date +%s) - start ))
    accepted="$(grep -c '^2' "$tmpd/codes" 2>/dev/null)"; accepted="${accepted:-0}"
    say "   writes sent: $n in $elapsed s; accepted: $accepted; statuses: $(sort "$tmpd/codes" | uniq -c | tr '\n' ' ')"
    if [ -f "$tmpd/hit.h" ]; then
      say "   the first refusal: status $(cat "$tmpd/hit.s")"
      say "   its headers: $(tr -d '\r' < "$tmpd/hit.h" | grep -viE '^(set-cookie|x-auth-token|x-subject-token)' | tr '\n' '|')"
      say "   its body: $(cut -c1-600 "$tmpd/hit.b")"
      note="first refusal $(cat "$tmpd/hit.s") after $n writes in $elapsed s"
      say "   waiting 60 s, then one write to see whether the refusal lasts"
      sleep 60
      req PATCH "/zones/$zid/rrset/$wid" '{"ttl":60,"records":[{"content":"192.0.2.100","disabled":false}]}'
      note="$note; one write 60 s later: $status"
    else
      note="no refusal within $n writes in $elapsed s"
    fi
    rm -rf "$tmpd"
    ;;
  zone)
    say ""; say "# S15. a zone created and deleted by the probe, and its old ID"
    zname="$L.$zone."
    req POST "/zones" "$(jq -cn --arg n "$zname" '{name:$n}')"
    tid="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
    s_create="$status"
    if [ -n "$tid" ]; then
      req GET "/zones/$tid/rrset?limit=1000&offset=0"
      say "   rrsets of the new zone: $(jq -c '[.result[]? | {type, records: [.records[].content]}]' <<<"$body" 2>/dev/null | cut -c1-600)"
      req DELETE "/zones/$tid"; s_delete="$status"
      sleep 3
      req GET "/zones/$tid"; s_get="$status"
      req GET "/zones/$tid/rrset?limit=1000&offset=0"; s_list="$status"
      req POST "/zones/$tid/rrset" "$(jq -cn --arg n "t.$zname" '{name:$n,type:"TXT",ttl:60,records:[{content:"\"zw-probe\"",disabled:false}]}')"; s_post="$status"
      # A create accepted by a stale ID would have to go: delete it by the ID it answered.
      sid="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"; [ -z "$sid" ] || req DELETE "/zones/$tid/rrset/$sid"
      req GET "/zones?filter=$L&limit=1000&offset=0"
      left_zone="$(jq -r '[.result[]?.name] | join(" ")' <<<"$body" 2>/dev/null)"
      [ -z "$left_zone" ] || { say "   the zone is still listed: deleting it again"; req DELETE "/zones/$tid"; }
      note="create $s_create, delete $s_delete; by the old ID: zone $s_get, listing $s_list, create $s_post; zones left: ${left_zone:-none}"
    else
      note="the zone create was refused: $s_create"
    fi
    ;;
  disabled)
    say ""; say "# S2. a set with an enabled and a disabled record: what each read states, and when"
    post2() {
      local fqdn="$1.$L.$zone." id
      req POST "/zones/$zid/rrset" "$(jq -c --arg n "$fqdn" '. + {name:$n}' <<<"$2")"
      id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
      if [ -n "$id" ]; then ids+=("$id"); created=$((created + 1)); else refused=$((refused + 1)); fi
      last_id="$id"
    }
    post2 mixed '{"type":"TXT","ttl":60,"records":[{"content":"\"zw-on\"","disabled":false},{"content":"\"zw-off\"","disabled":true}]}'
    did="$last_id"
    say "   the create answered: $(jq -c '[.records[]? | [.content, .disabled]]' <<<"$body" 2>/dev/null)"
    started=$(date +%s); seen=""
    for wait in 0 2 5 15 30 60; do
      sleep "$wait"
      req GET "/zones/$zid/rrset?name=mixed.$L.$zone.&rrset_types=TXT&limit=1000&offset=0"
      by_name="$(jq -c '[.result[]?.records[]? | [.content, .disabled]]' <<<"$body" 2>/dev/null)"
      [ -z "$did" ] || req GET "/zones/$zid/rrset/$did"
      by_id="$(jq -c '[.records[]? | [.content, .disabled]]' <<<"$body" 2>/dev/null)"
      req GET "/zones/$zid/rrset?limit=1000&offset=0"
      in_list="$(jq -c --arg n "mixed.$L.$zone." '[.result[]? | select(.name==$n) | .records[] | [.content, .disabled]]' <<<"$body" 2>/dev/null)"
      say "   after $(( $(date +%s) - started )) s: by name $by_name; by ID $by_id; listing $in_list"
      seen="$seen | $(( $(date +%s) - started )) s: name $by_name, id $by_id, list $in_list"
    done
    say ""; say "# an update that states only the enabled record, as a client that missed the other would"
    [ -z "$did" ] || req PATCH "/zones/$zid/rrset/$did" '{"ttl":60,"records":[{"content":"\"zw-on\"","disabled":false}]}'
    [ -z "$did" ] || req GET "/zones/$zid/rrset/$did"
    after_patch="$(jq -c '[.records[]? | [.content, .disabled]]' <<<"$body" 2>/dev/null)"
    say "   after an update without the disabled record: $after_patch"
    note="reads$seen; after an update without it: $after_patch"
    ;;
  forms)
    say ""; say "# P1. TXT forms not sent before, each in an rrset of its own"
    mk t-ends TXT 60 '" lead and trail "'
    mk t-two-spaces TXT 60 '"two  spaces"'
    mk t-semi-alone TXT 60 '";"'
    mk t-semi-inside TXT 60 '"a;b"'
    mk t-spaces-only TXT 60 '"   "'
    say ""; say "# P2. names and values: AAAA, NS, a wildcard, two labels below, the order of values, case, targets"
    mk host A 60 '192.0.2.3' '192.0.2.1' '192.0.2.2'
    mk v6 AAAA 60 '2001:db8::20' '2001:DB8:0:0:0:0:0:1'
    mk '*' A 60 '192.0.2.21'
    mk 'deep.below' A 60 '192.0.2.22'
    mk sub NS 60 "host.$L.$zone." 'ns.zw-probe.example.net.'
    mk sub-apex NS 60 "$zone."
    mk mx MX 60 "20 host.$L.$zone." '10 MX.Example.NET.' "30 $zone."
    mk _sip._tcp SRV 60 "10 20 5060 host.$L.$zone." "20 0 5061 $zone."
    mk cname-apex CNAME 60 "$zone."
    mk cname-case CNAME 60 'Target.Example.NET.'
    mk alias-in ALIAS 60 "host.$L.$zone."
    mk alias-apex ALIAS 60 "$zone."
    mk dname-apex DNAME 60 "$zone."
    mk caa CAA 60 '0 iodef "mailto:security@example.net"' '128 issue "ca.example.net"' '0 issuewild ";"'
    mk sshfp SSHFP 60 '4 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF' '1 1 0123456789abcdef0123456789abcdef01234567'
    say ""; say "# P2. a read by the name filter the client uses, for the wildcard and the deep name"
    req GET "/zones/$zid/rrset?name=*.$L.$zone.&rrset_types=A&limit=1000&offset=0"
    req GET "/zones/$zid/rrset?name=deep.below.$L.$zone.&rrset_types=A&limit=1000&offset=0"
    say ""; say "# everything as the listing states it"
    listed
    say ""; say "# what the name servers serve"
    wait_served "t-ends.$L.$zone" TXT
    for n in t-ends t-two-spaces t-semi-alone t-semi-inside t-spaces-only; do ask_dns "$n.$L.$zone" TXT; done
    ask_dns "host.$L.$zone" A
    ask_dns "v6.$L.$zone" AAAA
    ask_dns "*.$L.$zone" A
    ask_dns "deep.below.$L.$zone" A
    ask_dns "sub.$L.$zone" NS
    ask_dns "sub-apex.$L.$zone" NS
    ask_dns "mx.$L.$zone" MX
    ask_dns "_sip._tcp.$L.$zone" SRV
    ask_dns "cname-apex.$L.$zone" CNAME
    ask_dns "cname-case.$L.$zone" CNAME
    ask_dns "alias-in.$L.$zone" A
    ask_dns "alias-apex.$L.$zone" A
    ask_dns "dname-apex.$L.$zone" DNAME
    ask_dns "caa.$L.$zone" CAA
    ask_dns "sshfp.$L.$zone" SSHFP
    ;;
  ttl)
    say ""; say "# P3 and S7. one A rrset per TTL: none, 0, 1, 5, 6, 30, 58, 59, 60, 604800, 604801"
    mk ttl-none A - '192.0.2.60'
    mk ttl-0 A 0 '192.0.2.61'
    mk ttl-1 A 1 '192.0.2.62'
    mk ttl-5 A 5 '192.0.2.67'
    mk ttl-6 A 6 '192.0.2.68'
    mk ttl-30 A 30 '192.0.2.69'
    mk ttl-58 A 58 '192.0.2.70'
    mk ttl-59 A 59 '192.0.2.63'
    mk ttl-60 A 60 '192.0.2.64'
    mk ttl-604800 A 604800 '192.0.2.65'
    mk ttl-604801 A 604801 '192.0.2.66'
    say ""; say "# as the listing states them"
    listed
    say ""; say "# the TTL each name server serves (only names whose create was accepted)"
    first=""
    for entry in "${names[@]}"; do first="${entry%% *}"; break; done
    [ -z "$first" ] || wait_served "${first%.}" A
    for entry in "${names[@]}"; do n="${entry%% *}"; ask_dns "${n%.}" A; done
    ;;
  content)
    say ""; say "# S8. HTTPS and SVCB forms the client refuses for lack of observation"
    mk alpn-hyphen HTTPS 60 '1 . alpn=h3-29'
    mk alpn-hyphen-list HTTPS 60 '1 . alpn=h3-29,h2'
    mk alpn-hyphen-quoted HTTPS 60 '1 . alpn="h3-29"'
    mk key-hyphen HTTPS 60 '1 . key65000="a-b"'
    mk key-space HTTPS 60 '1 . key65000="a b"'
    mk mandatory-key HTTPS 60 '1 . key65000="x" mandatory=key65000'
    mk mandatory-key-first HTTPS 60 '1 . mandatory=key65000 key65000="x"'
    mk alias-params-svcb SVCB 60 '0 alias.example.net. port=443'
    mk alias-params-https HTTPS 60 '0 alias.example.net. alpn=h2'
    say ""; say "# S11. names with an escaped label: an owner and a CNAME target"
    mk 'a\.b' A 60 '192.0.2.80'
    mk cname-escape CNAME 60 'a\.b.example.net.'
    say ""; say "# S19. refusals the mock extends from observed ones"
    mk dup-caa CAA 60 '0 issue "x.example.net"' '0 issue "x.example.net"'
    mk alias-nodot ALIAS 60 'target.example.net'
    mk svcb-nodot SVCB 60 '0 alias.example.net'
    mk https-nodot HTTPS 60 '1 svc.example.net alpn=h2'
    mk txt-two-apart TXT 60 '"a"  "b"'
    say ""; say "# S20. content the mock refuses by invention"
    mk txt-unterminated TXT 60 '"abc'
    mk txt-between TXT 60 '"a"x"b"'
    mk txt-ddd-256 TXT 60 '"\256"'
    mk https-unknown-key HTTPS 60 '1 . foo=1'
    mk https-twice HTTPS 60 '1 . port=1 port=2'
    mk aaaa-bad AAAA 60 '2001:db8::zz'
    mk sshfp-bad SSHFP 60 '4 2 xyz'
    mk caa-unquoted CAA 60 '0 issue ca.example.net'
    mk caa-unterminated CAA 60 '0 issue "ca.example.net'
    say ""; say "# S13. the zone's SOA as the API states it (read only)"
    req GET "/zones/$zid/rrset?name=$zone.&rrset_types=SOA&limit=1000&offset=0"
    say "   SOA content: $(jq -c '[.result[]? | select(.type=="SOA") | .records[].content]' <<<"$body" 2>/dev/null)"
    say ""; say "# everything accepted, as the listing states it"
    listed
    say ""; say "# what the name servers serve for what was accepted"
    first=""
    for entry in "${names[@]}"; do first="${entry%% *}"; ftype="${entry##* }"; break; done
    [ -z "$first" ] || { sleep 20; wait_served "${first%.}" "$ftype"; }
    for entry in "${names[@]}"; do
      n="${entry%% *}"; t="${entry##* }"
      [ "$t" = ALIAS ] && t=A
      ask_dns "${n%.}" "$t"
    done
    ;;
  meta)
    say ""; say "# S2. records with disabled true: one of two, and all of one"
    post() { # <relative name> <json body without name>: a create with a body of the probe's own
      local fqdn="$1.$L.$zone." id
      req POST "/zones/$zid/rrset" "$(jq -c --arg n "$fqdn" '. + {name:$n}' <<<"$2")"
      id="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
      if [ -n "$id" ]; then ids+=("$id"); names+=("$fqdn"); created=$((created + 1)); else refused=$((refused + 1)); fi
      last_id="$id"
    }
    post dis-one '{"type":"TXT","ttl":60,"records":[{"content":"\"zw-on\"","disabled":false},{"content":"\"zw-off\"","disabled":true}]}'
    post dis-all '{"type":"A","ttl":60,"records":[{"content":"192.0.2.90","disabled":true}]}'
    req GET "/zones/$zid/rrset?name=dis-one.$L.$zone.&rrset_types=TXT&limit=1000&offset=0"
    req GET "/zones/$zid/rrset?name=dis-all.$L.$zone.&rrset_types=A&limit=1000&offset=0"
    say ""; say "# S4. a comment, and a PATCH without it"
    post commented '{"type":"A","ttl":60,"comment":"zw-probe comment","records":[{"content":"192.0.2.91","disabled":false}]}'
    cid="$last_id"
    if [ -n "$cid" ]; then
      req GET "/zones/$zid/rrset/$cid"; say "   comment after the create: $(jq -c '.comment' <<<"$body")"
      req PATCH "/zones/$zid/rrset/$cid" '{"ttl":60,"records":[{"content":"192.0.2.91","disabled":false}]}'
      req GET "/zones/$zid/rrset/$cid"; say "   comment after a PATCH without it: $(jq -c '.comment' <<<"$body")"
      req PATCH "/zones/$zid/rrset/$cid" '{"ttl":60,"comment":"zw-probe again","records":[{"content":"192.0.2.91","disabled":false}]}'
      req GET "/zones/$zid/rrset/$cid"; say "   comment after a PATCH with one: $(jq -c '.comment' <<<"$body")"
    fi
    say ""; say "# S3. X-Managed-By on a PATCH, then DELETEs with and without it"
    post managed '{"type":"A","ttl":60,"records":[{"content":"192.0.2.92","disabled":false}]}'
    mid="$last_id"
    if [ -n "$mid" ]; then
      extra="X-Managed-By: $managed_uuid" req PATCH "/zones/$zid/rrset/$mid" '{"ttl":60,"records":[{"content":"192.0.2.92","disabled":false}]}'
      req GET "/zones/$zid/rrset/$mid"; say "   managed_by after the PATCH with the header: $(jq -c '.managed_by' <<<"$body")"
      req PATCH "/zones/$zid/rrset/$mid" '{"ttl":60,"records":[{"content":"192.0.2.92","disabled":false}]}'
      req GET "/zones/$zid/rrset/$mid"; say "   managed_by after a PATCH without the header: $(jq -c '.managed_by' <<<"$body")"
      extra="X-Managed-By: not-a-uuid" req DELETE "/zones/$zid/rrset/$mid"; say "   DELETE with a header that is not a UUID: $status"
      req DELETE "/zones/$zid/rrset/$mid" '{}'; say "   DELETE with a body: $status"
      req DELETE "/zones/$zid/rrset/$mid"; say "   DELETE without the header: $status"
      extra="X-Managed-By: $managed_uuid" req DELETE "/zones/$zid/rrset/$mid"; say "   DELETE with the header: $status"
    fi
    say ""; say "# everything as the listing states it"
    listed
    say ""; say "# what the name servers serve (dis-one: only zw-on expected; dis-all: nothing?)"
    sleep 20
    wait_served "dis-one.$L.$zone" TXT
    ask_dns "dis-one.$L.$zone" TXT
    ask_dns "dis-all.$L.$zone" A
    ask_dns "commented.$L.$zone" A
    ;;
  filter)
    say ""; say "# S18. the zone filter: the whole name, a prefix, a suffix, with the dot"
    for f in "$zone" "${zone:0:4}" "${zone: -4}" "$zone."; do
      req GET "/zones?filter=$f&limit=1000&offset=0"
      say "   filter=$f: count $(jq -r '.count' <<<"$body" 2>/dev/null), ours listed: $(jq -r --arg z "$zone." '[.result[]? | select(.name==$z)] | length' <<<"$body" 2>/dev/null)"
    done
    say ""; say "# S18. the rrset name filter: exact, a prefix, without the dot, a suffix"
    mk pfx-abc A 60 '192.0.2.95'
    for f in "pfx-abc.$L.$zone." "pfx-a" "pfx-abc.$L.$zone" "$L.$zone."; do
      req GET "/zones/$zid/rrset?name=$f&limit=1000&offset=0"
      say "   name=$f: count $(jq -r '.count' <<<"$body" 2>/dev/null), names $(jq -c '[.result[]?.name]' <<<"$body" 2>/dev/null | cut -c1-300)"
    done
    say ""; say "# S19. a GET of an unknown rrset ID and of an unknown zone ID"
    req GET "/zones/$zid/rrset/00000000-0000-4000-8000-000000000000"
    req GET "/zones/00000000-0000-4000-8000-000000000000"
    ;;
  auth)
    say ""; say "# S5 and S19. a wrong token, no token header, a revoked token"
    real="$auth"
    auth="invalid-token" req GET "/zones?limit=1&offset=0"; s_wrong="$status"
    noauth=1 req GET "/zones?limit=1&offset=0"; s_none="$status"
    # A second token of the probe's own, revoked with the first; neither is logged.
    tokenreq="$(jq -cn '($ENV.ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_SELECTEL_V2_CREDENTIALS|fromjson) as $c |
      {auth:{identity:{methods:["password"],password:{user:{name:$s.username,domain:{name:($s.user_domain_name // $s.account_id)},password:$c.password}}},
             scope:{project:(if $s.project_id then {id:$s.project_id} else {name:$s.project_name,domain:{name:$s.account_id}} end)}}}')"
    second="$(curl -sS --max-time 40 -o /dev/null -D - -H 'Content-Type: application/json' --data-binary @- "$idurl/auth/tokens" <<<"$tokenreq" \
      | tr -d '\r' | awk 'tolower($1)=="x-subject-token:"{print $2}')"
    unset tokenreq
    s_revoked="-"
    if [ -n "$second" ]; then
      rev="$(printf 'header = "X-Auth-Token: %s"\nheader = "X-Subject-Token: %s"\n' "$real" "$second" \
        | curl -sS --max-time 40 -K - -X DELETE -o /dev/null -w '%{http_code}' "$idurl/auth/tokens" 2>&1)"
      say "   revocation of the second token: $rev"
      sleep 5
      auth="$second" req GET "/zones?limit=1&offset=0"; s_revoked="$status"
    else
      say "   no second token from the identity service"
    fi
    unset second
    note="wrong token $s_wrong, no header $s_none, revoked token $s_revoked"
    ;;
esac
