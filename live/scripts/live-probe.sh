#!/usr/bin/env bash
# Reconnaissance probes against a provider's live API: plain requests whose answer bodies are
# kept, for the questions the crate's own live tests cannot answer (the crate never logs a body).
#
# Run by the maintainer only.
#
#   live/scripts/live-probe.sh gcore            create of an existing rrset; case of the auth word
#   live/scripts/live-probe.sh timeweb_cloud    name forms, subdomains, TXT forms, PATCH, SRV, paging
#   live/scripts/live-probe.sh selectel_v2 more   paging with small pages, rare HTTPS/SVCB parameters, edge forms
#   live/scripts/live-probe.sh yandex_cloud page  only the paging part of `more`
#   live/scripts/live-probe.sh yandex_cloud more  paging with small pages, @ and other name forms, edge forms
#   live/scripts/live-probe.sh selectel_v2      TXT forms, long and duplicate TXT, names in values, DNAME/HTTPS/SVCB, errors
#   live/scripts/live-probe.sh yandex_cloud     TXT forms, names, a pending removal, errors, the clock allowance of the JWT
#   live/scripts/live-probe.sh timeweb_dns      what the name servers serve for non-TXT, underscore and wildcard names (17 minutes)
#   live/scripts/live-probe.sh regru            TXT alphabet, removal matching, other types, error codes (about 9 minutes)
#   live/scripts/live-probe.sh regru clean      remove the records a reg.ru probe left (MX, NS, SRV need their content)
#   live/scripts/live-probe.sh regru_nop        one reg.ru call that does nothing, with its whole answer
#   live/scripts/live-probe.sh regru_rate       if reg.ru accepts a call: 30 calls 3 s apart, counting refusals
#   live/scripts/live-probe.sh nicru_state [rollback|clean]   staged changes of the nic.ru zone; discard them; remove test leftovers
#   live/scripts/live-probe.sh timeweb_purge [show]   print, or remove, everything a failed Timeweb test left
#   live/scripts/live-probe.sh yandex_360       paging, TXT and name forms, NS, TTL bounds, errors (about 9 minutes)
#   live/scripts/live-probe.sh yandex_360 clean  remove records a failed Yandex 360 test left (names with a test label)
#   live/scripts/live-probe.sh timeweb_more     other types at underscore names, updates, a deleted subdomain (18 minutes)
#   live/scripts/live-probe.sh nicru_state more commit and rollback on a clean zone; in-zone targets with an address record
#   live/scripts/live-probe.sh timeweb_bisect [cname srv aaaa a mx]   which record at an underscore name stops the zone's publication
#   live/scripts/live-probe.sh timeweb_apex [restore-spf]   list the zone's TXT records; recreate the SPF record at the zone
#   live/scripts/live-probe.sh timeweb_clean    delete empty test subdomains (zw-live-*, zwlive-*, zwprobe-*)
#
# Variables come from $ZW_LIVE_ENV (default ~/.env, mode 600), as for live.sh.
# Every name a probe writes is below a random label `zwprobe-<hex>` of the zone, except one TXT
# record at the zone itself in the Timeweb probe (value `zw-probe-apex-<hex>`), deleted by its id.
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

# req <METHOD> <path> [json body]: one request; the answer body goes to $body, the status to
# $status, both to the log. $auth is the whole Authorization value and goes to curl on stdin.
req() {
  local method="$1" path="$2" data="${3:-}" out
  say ""
  say "## $method $path"
  [ -z "$data" ] || say "   body: $data"
  local args=(-sS --max-time 40 -K - -X "$method" -w '\n%{http_code}')
  [ -z "$data" ] || args+=(-H 'Content-Type: application/json' --data-binary "$data")
  out="$(printf 'header = "%s: %s"\n' "${authname:-Authorization}" "$auth" | curl "${args[@]}" "$base$path" 2>&1)"
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
  [ "$status" = "$out" ] && body=""
  say "   status: $status"
  if [ -n "$body" ]; then
    { jq -c . <<<"$body" 2>/dev/null || echo "$body"; } | cut -c1-6000 | sed 's/^/   /' | tee -a "$log"
  fi
  sleep "${pause:-0.4}"
}

servers() { dig +short NS "$1." | sort; }

ask_dns() { # <zone> <name> <type>
  local ns
  for ns in $(servers "$1"); do
    say "   $ns $3 $2: $(dig +norecurse +noall +answer +comments "$3" "$2." "@$ns" | grep -E 'status:|IN' | tr '\n' ' ' | cut -c1-900)"
  done
}

cmd="${1:-}"
mkdir -p "$logdir"
hex="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-${cmd:-none}-probe.log"

case "$cmd" in
  gcore)
    load_env gcore
    base="https://api.gcore.com/dns"
    token="$(jq -r '.api_token' <<<"$ZONEWRIGHT_LIVE_GCORE_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_GCORE_ZONE%.}"
    name="zwprobe-$hex.$zone"
    auth="APIKey $token"
    say "# gcore probe, zone $zone, name $name, $(date -u +%FT%TZ)"
    cleanup() { auth="APIKey $token"; say ""; say "# cleanup"; req DELETE "/v2/zones/$zone/$name/TXT"; req GET "/v2/zones/$zone/$name/TXT"; }
    trap cleanup EXIT

    say ""; say "# 1. a create, then a create of the same rrset with another value"
    req POST "/v2/zones/$zone/$name/TXT" '{"ttl":300,"resource_records":[{"content":["zw-probe-a"],"enabled":true}]}'
    req POST "/v2/zones/$zone/$name/TXT" '{"ttl":300,"resource_records":[{"content":["zw-probe-b"],"enabled":true}]}'
    req GET "/v2/zones/$zone/$name/TXT"
    say ""; say "# 1b. a create of the same rrset with the same value"
    req POST "/v2/zones/$zone/$name/TXT" '{"ttl":300,"resource_records":[{"content":["zw-probe-a"],"enabled":true}]}'
    req GET "/v2/zones/$zone/$name/TXT"

    say ""; say "# 2. the auth word in other cases (a read of the zone)"
    for word in APIKey apikey APIKEY Apikey ApiKey; do
      auth="$word $token"
      say ""; say "# auth word: $word"
      req GET "/v2/zones/$zone"
    done
    auth="Bearer $token"; say ""; say "# auth word: Bearer"; req GET "/v2/zones/$zone"
    ;;

  timeweb_cloud)
    load_env timeweb_cloud
    base="https://api.timeweb.cloud"
    auth="Bearer $(jq -r '.token' <<<"$ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE%.}"
    L="zwprobe-$hex"
    apex_ids=()
    say "# timeweb_cloud probe, zone $zone, label $L, $(date -u +%FT%TZ)"

    records() { req GET "/api/v1/domains/$1/dns-records?limit=100&offset=0"; }
    create() { req POST "/api/v2/domains/$1/dns-records" "$2"; }
    last_id() { jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null; }

    cleanup() {
      say ""; say "# cleanup"
      local n id sub
      for id in "${apex_ids[@]:-}"; do
        [ -n "$id" ] && req DELETE "/api/v2/domains/$zone/dns-records/$id"
      done
      req GET "/api/v1/domains/$zone"
      local subs
      subs="$(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -F "$L.$zone" || true)"
      for n in $subs "$L.$zone" "_u-$L.$zone" "a.$L.$zone" "c.$L.$zone" "_sip._tcp.$L.$zone"; do
        req GET "/api/v1/domains/$n/dns-records?limit=100&offset=0"
        for id in $(jq -r '.dns_records[]?.id // empty' <<<"$body" 2>/dev/null); do
          req DELETE "/api/v2/domains/$n/dns-records/$id"
        done
      done
      req GET "/api/v1/domains/$zone"
      say ""; say "# subdomains of the probe after the records were deleted:"
      subs="$(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -F "$L.$zone" || true)"
      say "   ${subs:-none}"
      for n in $subs; do
        sub="${n%."$zone"}"
        req DELETE "/api/v1/domains/$zone/subdomains/$sub"
      done
      req GET "/api/v1/domains/$zone"
      say "   left: $(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -F "$L" | tr '\n' ' ')"
    }
    trap cleanup EXIT

    say ""; say "# 1. what makes a create need a subdomain: TXT at a plain new name, A at an underscore name"
    create "$L.$zone" '{"type":"TXT","value":"zw-probe-plain"}'
    first_txt="$status"
    create "_u-$L.$zone" '{"type":"A","value":"192.0.2.1"}'
    if [ "$first_txt" = 404 ]; then
      say ""; say "# 1b. the documented call that adds the subdomain, then the create again"
      req POST "/api/v1/domains/$zone/subdomains/$L"
      create "$L.$zone" '{"type":"TXT","value":"zw-probe-plain"}'
    fi
    say ""; say "# 1c. the same call for a subdomain that exists already"
    req POST "/api/v1/domains/$zone/subdomains/$L"
    req GET "/api/v1/domains/$zone"
    records "$L.$zone"
    records "_u-$L.$zone"

    say ""; say "# 2. a record at the zone itself: its form in the zone's listing"
    create "$zone" "{\"type\":\"TXT\",\"value\":\"zw-probe-apex-$hex\"}"
    apex_ids+=("$(last_id)")
    records "$zone"

    say ""; say "# 3. a name two labels below the zone: its own listing and the listing of the label above"
    create "a.$L.$zone" '{"type":"A","value":"192.0.2.2"}'
    if [ "$status" = 404 ]; then
      req POST "/api/v1/domains/$zone/subdomains/a.$L"
      create "a.$L.$zone" '{"type":"A","value":"192.0.2.2"}'
    fi
    records "a.$L.$zone"
    records "$L.$zone"

    say ""; say "# 4. TXT forms at $L.$zone"
    long="$(printf 'a%.0s' $(seq 1 300))"
    for v in 'two words' '"quoted"' 'in"ner' 'back\slash' 'semi;colon' 'v=spf1 include:_spf.example.net ~all' "$long" 'юникод'; do
      create "$L.$zone" "$(jq -cn --arg v "$v" '{type:"TXT",value:$v}')"
    done
    records "$L.$zone"

    say ""; say "# 5. PATCH without ttl on a record created with ttl 3600, then with ttl, then value only on a record without ttl"
    create "$L.$zone" '{"type":"A","value":"192.0.2.8","ttl":3600}'
    aid="$(last_id)"
    if [ -n "$aid" ]; then
      req PATCH "/api/v2/domains/$L.$zone/dns-records/$aid" '{"type":"A","value":"192.0.2.9"}'
      records "$L.$zone"
      req PATCH "/api/v2/domains/$L.$zone/dns-records/$aid" '{"type":"A","value":"192.0.2.9","ttl":120}'
      req PATCH "/api/v2/domains/$L.$zone/dns-records/$aid" '{"type":"A","value":"192.0.2.10"}'
      records "$L.$zone"
    fi

    say ""; say "# 6. MX and CNAME forms"
    create "$L.$zone" '{"type":"MX","value":"mx.example.net","priority":10}'
    create "c.$L.$zone" '{"type":"CNAME","value":"target.example.net"}'
    if [ "$status" = 404 ]; then
      req POST "/api/v1/domains/$zone/subdomains/c.$L"
      create "c.$L.$zone" '{"type":"CNAME","value":"target.example.net"}'
    fi
    records "c.$L.$zone"

    say ""; say "# 7. SRV with the documented fields (the schema has no weight)"
    create "$L.$zone" '{"type":"SRV","service":"_sip","protocol":"_tcp","priority":10,"port":5060,"host":"sip.example.net"}'
    create "$L.$zone" '{"type":"SRV","service":"_sip","protocol":"_tcp","priority":10,"weight":20,"port":5061,"host":"sip2.example.net"}'
    records "$L.$zone"
    req GET "/api/v1/domains/$zone"
    records "_sip._tcp.$L.$zone"

    say ""; say "# 8. paging of a listing: limit above 100, and small pages"
    req GET "/api/v1/domains/$L.$zone/dns-records?limit=101&offset=0"
    req GET "/api/v1/domains/$L.$zone/dns-records?limit=1000&offset=0"
    req GET "/api/v1/domains/$L.$zone/dns-records?limit=2&offset=0"
    req GET "/api/v1/domains/$L.$zone/dns-records?limit=2&offset=2"
    req GET "/api/v1/domains/$L.$zone/dns-records"

    say ""; say "# 9. a delete and an update of a record that does not exist; a listing of a name that is no subdomain"
    req DELETE "/api/v2/domains/$L.$zone/dns-records/1"
    req PATCH "/api/v2/domains/$L.$zone/dns-records/1" '{"type":"A","value":"192.0.2.9"}'
    records "nosuch-$L.$zone"

    say ""; say "# 10. what the name servers serve (waits up to 14 minutes for the slowest)"
    deadline=$(( $(date +%s) + 840 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
      missing=0
      for ns in $(servers "$zone"); do
        dig +norecurse +short TXT "$L.$zone." "@$ns" | grep -q . || missing=$((missing + 1))
      done
      [ "$missing" -eq 0 ] && break
      sleep 20
    done
    say "   name servers without the TXT set after the wait: $missing"
    for t in TXT A MX SRV; do ask_dns "$zone" "$L.$zone" "$t"; done
    ask_dns "$zone" "_sip._tcp.$L.$zone" SRV
    ask_dns "$zone" "c.$L.$zone" CNAME
    ask_dns "$zone" "a.$L.$zone" A
    ask_dns "$zone" "_u-$L.$zone" A
    ask_dns "$zone" "$zone" TXT
    ;;

  timeweb_clean)
    load_env timeweb_cloud
    base="https://api.timeweb.cloud"
    auth="Bearer $(jq -r '.token' <<<"$ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE%.}"
    say "# timeweb_clean, zone $zone, $(date -u +%FT%TZ)"
    req GET "/api/v1/domains/$zone"
    for n in $(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -E '(^|[.])(zw-live-[0-9a-f]{16}|zwlive-[0-9a-f]{16}|zwprobe-[0-9a-f]{8})[.]' || true); do
      req GET "/api/v1/domains/$n/dns-records?limit=100&offset=0"
      if [ "$status" = 200 ] && [ "$(jq -r '.dns_records | length' <<<"$body" 2>/dev/null)" = 0 ]; then
        req DELETE "/api/v1/domains/$zone/subdomains/${n%."$zone"}"
      else
        say "   kept $n: it has records, or its listing failed"
      fi
    done
    req GET "/api/v1/domains/$zone"
    say "   test subdomains left: $(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -E 'zw-?live|zwprobe' | tr '\n' ' ')"
    ;;

  selectel_v2)
    load_env selectel_v2
    S="$ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS"
    base="$(jq -r '.base_url // "https://api.selectel.ru/domains/v2"' <<<"$S")"
    idurl="$(jq -r '.auth_url // "https://cloud.api.selcloud.ru/identity/v3"' <<<"$S")"
    [ "$base" = "https://api.selectel.ru/domains/v2" ] && [ "$idurl" = "https://cloud.api.selcloud.ru/identity/v3" ] \
      || die "the settings override an endpoint URL; the probe sends credentials only to the provider's own endpoints"
    zone="${ZONEWRIGHT_LIVE_SELECTEL_V2_ZONE%.}"
    L="zwprobe-$hex"
    say "# selectel_v2 probe, zone $zone, label $L, $(date -u +%FT%TZ)"
    # The token request: its body holds the password and its answer the token, so neither is logged.
    # The credentials are read from the environment inside jq, never passed as an argument.
    tokenreq="$(jq -cn '($ENV.ZONEWRIGHT_LIVE_SELECTEL_V2_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_SELECTEL_V2_CREDENTIALS|fromjson) as $c |
      {auth:{identity:{methods:["password"],password:{user:{name:$s.username,domain:{name:$s.account_id},password:$c.password}}},
             scope:{project:(if $s.project_id then {id:$s.project_id} else {name:$s.project_name,domain:{name:$s.account_id}} end)}}}')"
    auth="$(curl -sS --max-time 40 -o /dev/null -D - -H 'Content-Type: application/json' --data-binary @- "$idurl/auth/tokens" <<<"$tokenreq" \
      | tr -d '\r' | awk 'tolower($1)=="x-subject-token:"{print $2}')"
    unset tokenreq
    [ -n "$auth" ] || die "no token from the identity service (check the settings and the password)"
    say "   token obtained (not logged)"
    authname="X-Auth-Token"

    req GET "/zones?filter=$zone&limit=1000&offset=0"
    zid="$(jq -r --arg z "$zone." '.result[]? | select(.name==$z) | .id' <<<"$body" 2>/dev/null | head -1)"
    [ -n "$zid" ] || die "the zone $zone is not in the project's zone listing"

    mk() { # <relative name> <type> <content>...: one rrset with these record contents
      local n="$1" t="$2"; shift 2
      local recs; recs="$(jq -cn '$ARGS.positional | map({content:., disabled:false})' --args "$@")"
      req POST "/zones/$zid/rrset" "$(jq -cn --arg n "$n.$L.$zone." --arg t "$t" --argjson r "$recs" '{name:$n,type:$t,ttl:60,records:$r}')"
    }
    cleanup() {
      say ""; say "# cleanup"
      req GET "/zones/$zid/rrset?limit=1000&offset=0"
      local id
      for id in $(jq -r --arg l ".$L.$zone." '.result[]? | select(.name|ascii_downcase|endswith($l)) | .id' <<<"$body" 2>/dev/null); do
        req DELETE "/zones/$zid/rrset/$id"
      done
      req GET "/zones/$zid/rrset?limit=1000&offset=0"
      say "   left: $(jq -r --arg l ".$L.$zone." '[.result[]? | select(.name|endswith($l)) | .name] | join(" ")' <<<"$body" 2>/dev/null)"
    }
    trap cleanup EXIT

    if [ "${2:-}" = more ]; then
      say ""; say "# more 1. paging with small pages: five rrsets, limit=2"
      for i in 1 2 3 4 5; do mk "p$i" A "192.0.2.$i"; done
      off=0
      for round in 1 2 3 4 5 6 7 8; do
        req GET "/zones/$zid/rrset?limit=2&offset=$off"
        say "   page at offset $off: count=$(jq -r '.count' <<<"$body") next_offset=$(jq -r '.next_offset' <<<"$body") items=$(jq -r '.result|length' <<<"$body")"
        next="$(jq -r '.next_offset // 0' <<<"$body" 2>/dev/null)"
        [ "$next" = 0 ] || [ "$next" = null ] && break
        off="$next"
      done
      req GET "/zones/$zid/rrset?limit=2&offset=100000"
      req GET "/zones/$zid/rrset?limit=1001&offset=0"
      say "   limit=1001: status $status, items $(jq -r '.result|length' <<<"$body" 2>/dev/null)"
      req GET "/zones/$zid/rrset?limit=0&offset=0"
      say ""; say "# more 2. the name filter the client uses"
      req GET "/zones/$zid/rrset?name=p1.$L.$zone.&rrset_types=A&limit=1000&offset=0"
      req GET "/zones/$zid/rrset?name=p1.$L.$zone.&rrset_types=TXT&limit=1000&offset=0"
      req GET "/zones/$zid/rrset?name=p.$L.$zone.&limit=1000&offset=0"
      say ""; say "# more 3. HTTPS and SVCB parameters not tried before"
      mk h-none HTTPS '1 svc.example.net.'
      mk h-dot HTTPS '1 . alpn=h2'
      mk h-v6 HTTPS '1 . ipv6hint=2001:db8::1'
      mk h-v4two HTTPS '1 . ipv4hint=192.0.2.1,192.0.2.2'
      mk h-mand HTTPS '1 . mandatory=alpn alpn=h2'
      mk h-nodef HTTPS '1 . no-default-alpn alpn=h2'
      mk h-ech HTTPS '1 . ech=AEX+DQBBtgAgACAAAQABAAEAA3d3dwAA'
      mk h-http11 HTTPS '1 . alpn=http/1.1,h2'
      mk h-key HTTPS '1 . key65000=abc'
      mk h-alias HTTPS '0 alias.example.net.'
      mk h-order HTTPS '1 . port=443 alpn=h2'
      say ""; say "# more 4. CAA and TXT edge forms, upper case, other types with names"
      mk caa-esc CAA '0 issue "ca.example.net; account=\"x\""'
      mk caa-semi CAA '0 issue "ca.example.net; policy=ev"'
      mk caa-wild CAA '128 issuewild ";"'
      mk t-empty TXT '""'
      mk t-glued TXT '"a""b"'
      mk t-sameval TXT '"ab"' '"a" "b"'
      mk a-dup A '192.0.2.9' '192.0.2.9'
      mk "UP-Case" A '192.0.2.10'
      mk ns-nodot NS 'ns.example.net'
      mk srv-nodot SRV '10 20 5060 sip.example.net'
      mk dn-nodot DNAME 'target.example.net'
      mk sshfp SSHFP '4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
      mk alias ALIAS 'target.example.net.'
      say ""; say "# more 5. a PATCH that writes back and one that changes the TTL only"
      req GET "/zones/$zid/rrset?name=p1.$L.$zone.&rrset_types=A&limit=1000&offset=0"
      pid="$(jq -r '.result[0].id // empty' <<<"$body" 2>/dev/null)"
      if [ -n "$pid" ]; then
        req PATCH "/zones/$zid/rrset/$pid" '{"ttl":120,"records":[{"content":"192.0.2.1","disabled":false}]}'
        req PATCH "/zones/$zid/rrset/$pid" '{"ttl":120,"records":[{"content":"192.0.2.1","disabled":true}]}'
        req PATCH "/zones/$zid/rrset/$pid" '{"ttl":59,"records":[{"content":"192.0.2.1","disabled":false}]}'
        req PATCH "/zones/$zid/rrset/$pid" '{"ttl":604801,"records":[{"content":"192.0.2.1","disabled":false}]}'
        req PATCH "/zones/$zid/rrset/$pid" '{"ttl":120,"records":[]}'
      fi
      say ""; say "# more 6. everything as listed"
      req GET "/zones/$zid/rrset?limit=1000&offset=0"
      jq -c --arg l ".$L.$zone." '.result[]? | select(.name|ascii_downcase|endswith($l)) | {name,type,ttl,records}' <<<"$body" 2>/dev/null | sed 's/^/   LISTED /' | tee -a "$log"
      sleep 15
      for n in h-none h-dot h-v6 h-v4two h-mand h-nodef h-ech h-http11 h-key h-alias h-order; do ask_dns "$zone" "$n.$L.$zone" HTTPS; done
      for n in caa-esc caa-semi caa-wild; do ask_dns "$zone" "$n.$L.$zone" CAA; done
      for n in t-empty t-glued t-sameval; do ask_dns "$zone" "$n.$L.$zone" TXT; done
      ask_dns "$zone" "p1.$L.$zone" A
      ask_dns "$zone" "up-case.$L.$zone" A
      exit 0
    fi

    say ""; say "# 1. TXT content forms (design item 17, finding OPER-1)"
    mk t-quoted TXT '"hello"'
    mk t-bare TXT 'hello'
    mk t-bare-space TXT 'two words'
    mk t-two TXT '"a" "b"'
    mk t-inner-quote TXT '"in\"ner"'
    mk t-backslash TXT '"back\\slash"'
    mk t-decimal TXT '"caf\195\169"'
    mk t-utf8 TXT '"юникод"'
    mk t-utf8-bare TXT 'юникод'
    mk t-semicolon TXT '"v=DKIM1; k=rsa; p=abc"'

    say ""; say "# 2. long TXT strings and equal contents (design item 44)"
    long="$(printf 'a%.0s' $(seq 1 300))"
    mk t-long-one TXT "\"$long\""
    mk t-long-split TXT "\"${long:0:255}\" \"${long:255}\""
    mk t-dup TXT '"same"' '"same"'
    mk t-values TXT '"one"' '"two"'

    say ""; say "# 3. names inside values, with and without the trailing dot (design item 17)"
    mk c-dot CNAME 'target.example.net.'
    mk c-nodot CNAME 'target.example.net'
    mk c-rel CNAME 'www'
    mk m-dot MX '10 mx.example.net.'
    mk m-nodot MX '10 mx.example.net'
    mk s-dot SRV '10 20 5060 sip.example.net.'

    say ""; say "# 4. types the client reads but does not write (design item 21), and one the API refuses"
    mk d DNAME 'target.example.net.'
    mk h HTTPS '1 . alpn="h2"'
    mk h2 HTTPS '1 svc.example.net. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1'
    mk v SVCB '1 svc.example.net. port=443'
    mk v0 SVCB '0 alias.example.net.'
    mk tl TLSA '3 1 1 0000000000000000000000000000000000000000000000000000000000000000'
    mk caa CAA '0 issue "letsencrypt.org"'

    say ""; say "# 5. the form of errors"
    mk e-a A 'not-an-address'
    mk t-quoted TXT '"again"'
    req PATCH "/zones/$zid/rrset/00000000-0000-4000-8000-000000000000" '{"ttl":60,"records":[{"content":"\"x\"","disabled":false}]}'
    req DELETE "/zones/$zid/rrset/00000000-0000-4000-8000-000000000000"
    req GET "/zones/00000000-0000-4000-8000-000000000000/rrset?limit=1&offset=0"
    real="$auth"; auth="invalid-token"; req GET "/zones?limit=1&offset=0"; auth="$real"

    say ""; say "# 6. an update with a long single string and with equal contents (item 44)"
    req GET "/zones/$zid/rrset?limit=1000&offset=0"
    vid="$(jq -r --arg n "t-values.$L.$zone." '.result[]? | select(.name==$n) | .id' <<<"$body" 2>/dev/null | head -1)"
    if [ -n "$vid" ]; then
      req PATCH "/zones/$zid/rrset/$vid" "$(jq -cn --arg c "\"$long\"" '{ttl:60,records:[{content:$c,disabled:false}]}')"
      req PATCH "/zones/$zid/rrset/$vid" '{"ttl":60,"records":[{"content":"\"same\"","disabled":false},{"content":"\"same\"","disabled":false}]}'
    fi

    say ""; say "# 7. everything the probe wrote, as the listing states it"
    req GET "/zones/$zid/rrset?limit=1000&offset=0"
    jq -c --arg l ".$L.$zone." '.result[]? | select(.name|endswith($l)) | {name,type,ttl,records}' <<<"$body" 2>/dev/null | sed 's/^/   LISTED /' | tee -a "$log"

    say ""; say "# 8. what the name servers serve (waits up to 5 minutes)"
    deadline=$(( $(date +%s) + 300 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
      missing=0
      for ns in $(servers "$zone"); do
        dig +norecurse +short TXT "t-quoted.$L.$zone." "@$ns" | grep -q . || missing=$((missing + 1))
      done
      [ "$missing" -eq 0 ] && break
      sleep 10
    done
    say "   name servers without the first TXT set after the wait: $missing"
    for n in t-quoted t-bare t-bare-space t-two t-inner-quote t-backslash t-decimal t-utf8 t-utf8-bare t-semicolon t-long-one t-long-split t-dup t-values; do ask_dns "$zone" "$n.$L.$zone" TXT; done
    for n in c-dot c-nodot c-rel; do ask_dns "$zone" "$n.$L.$zone" CNAME; done
    for n in m-dot m-nodot; do ask_dns "$zone" "$n.$L.$zone" MX; done
    ask_dns "$zone" "s-dot.$L.$zone" SRV
    ask_dns "$zone" "d.$L.$zone" DNAME
    for n in h h2; do ask_dns "$zone" "$n.$L.$zone" HTTPS; done
    for n in v v0; do ask_dns "$zone" "$n.$L.$zone" SVCB; done
    ask_dns "$zone" "caa.$L.$zone" CAA
    ;;

  yandex_cloud)
    load_env yandex_cloud
    S="$ZONEWRIGHT_LIVE_YANDEX_CLOUD_SETTINGS"
    jq -e '[keys[]|select(test("_url$"))]|length==0' <<<"$S" >/dev/null \
      || die "the settings override an endpoint URL; the probe sends credentials only to the provider's own endpoints"
    folder="$(jq -r '.folder_id // empty' <<<"$S")"
    [ -n "$folder" ] || die "the probe needs folder_id in the settings"
    base="https://dns.api.cloud.yandex.net/dns/v1"
    iam="https://iam.api.cloud.yandex.net/iam/v1/tokens"
    opbase="https://operation.api.cloud.yandex.net/operations"
    zone="${ZONEWRIGHT_LIVE_YANDEX_CLOUD_ZONE%.}"
    L="zwprobe-$hex"
    say "# yandex_cloud probe, zone $zone, label $L, $(date -u +%FT%TZ)"

    # The private key goes to a private file for openssl and is removed at exit; the key, the
    # JWTs and the IAM token are never logged.
    keyfile="$(mktemp "${XDG_RUNTIME_DIR:-/tmp}/zwprobe.XXXXXX")"; chmod 600 "$keyfile"
    jq -r '(.authorized_key | if type=="string" then fromjson else . end).private_key' \
      <<<"$ZONEWRIGHT_LIVE_YANDEX_CLOUD_CREDENTIALS" | sed -n '/-----BEGIN /,$p' >"$keyfile"
    kid="$(jq -r '(.authorized_key | if type=="string" then fromjson else . end).id' <<<"$ZONEWRIGHT_LIVE_YANDEX_CLOUD_CREDENTIALS")"
    sa="$(jq -r '(.authorized_key | if type=="string" then fromjson else . end).service_account_id' <<<"$ZONEWRIGHT_LIVE_YANDEX_CLOUD_CREDENTIALS")"
    b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
    jwt() { # <iat offset in seconds> <lifetime in seconds>
      local now iat h p
      now="$(date +%s)"; iat=$((now + $1))
      h="$(jq -cn --arg k "$kid" '{typ:"JWT",alg:"PS256",kid:$k}' | tr -d '\n' | b64)"
      p="$(jq -cn --arg s "$sa" --arg a "$iam" --argjson i "$iat" --argjson e "$((iat + $2))" '{iss:$s,aud:$a,iat:$i,exp:$e}' | tr -d '\n' | b64)"
      printf '%s.%s.%s' "$h" "$p" "$(printf '%s.%s' "$h" "$p" \
        | openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -sign "$keyfile" | b64)"
    }
    exchange() { # <iat offset> <lifetime>: sets $tstatus and $token; logs the status and a refusal's body only
      local out
      out="$(jq -cn --arg j "$(jwt "$1" "$2")" '{jwt:$j}' \
        | curl -sS --max-time 40 -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}' "$iam" 2>&1)"
      tstatus="${out##*$'\n'}"
      token="$(jq -r '.iamToken // empty' <<<"${out%$'\n'*}" 2>/dev/null)"
      say ""
      say "## POST /iam/v1/tokens with iat = now${1:+ + $1 s}, exp = iat + $2 s"
      say "   status: $tstatus"
      if [ "$tstatus" != 200 ]; then
        { jq -c . <<<"${out%$'\n'*}" 2>/dev/null || echo "${out%$'\n'*}"; } | cut -c1-1500 | sed 's/^/   /' | tee -a "$log"
      else
        say "   token obtained (not logged); expiresAt: $(jq -r '.expiresAt // "?"' <<<"${out%$'\n'*}" 2>/dev/null)"
      fi
    }
    exchange 0 3300
    [ -n "$token" ] || { rm -f "$keyfile"; die "no IAM token (check the key)"; }
    auth="Bearer $token"; main="$token"

    req GET "/zones?folderId=$folder&pageSize=1000"
    zid="$(jq -r --arg z "$zone." '.dnsZones[]? | select(.zone==$z) | .id' <<<"$body" 2>/dev/null | head -1)"
    [ -n "$zid" ] || { rm -f "$keyfile"; die "the zone $zone is not in the folder's zone listing"; }

    add() { # <name as sent> <type> <data>...: a strict create of one record set
      local n="$1" t="$2"; shift 2
      req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg n "$n" --arg t "$t" '{additions:[{name:$n,type:$t,ttl:"60",data:$ARGS.positional}]}' --args "$@")"
    }
    get() { req GET "/zones/$zid:getRecordSet?name=$1&type=$2"; }
    listed() {
      req GET "/zones/$zid:listRecordSets?pageSize=1000"
      mine="$(jq -c --arg l "$L" '[.recordSets[]? | select(.name|contains($l))]' <<<"$body" 2>/dev/null)"
    }
    cleanup() {
      say ""; say "# cleanup"
      auth="Bearer $main"; base="https://dns.api.cloud.yandex.net/dns/v1"; pause=0.4
      listed
      if [ -n "${mine:-}" ] && [ "$mine" != "[]" ]; then
        req POST "/zones/$zid:updateRecordSets" "$(jq -c '{deletions: .}' <<<"$mine")"
        sleep 3
      fi
      listed
      say "   left: $(jq -r '[.[].name] | join(" ")' <<<"${mine:-[]}" 2>/dev/null)"
      rm -f "$keyfile"
    }
    trap cleanup EXIT

    if [ "${2:-}" = more ] || [ "${2:-}" = page ]; then
      say ""; say "# more 1. paging with small pages: five record sets in one request, pageSize=2"
      req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg b "$L.$zone." '{additions:[range(1;6) | {name:("p\(.).\($b)"),type:"A",ttl:"60",data:["192.0.2.\(.)"]}]}')"
      tok=""
      for round in 1 2 3 4 5 6 7 8 9 10 11 12; do
        req GET "/zones/$zid:listRecordSets?pageSize=2${tok:+&pageToken=$tok}"
        say "   page: items=$(jq -r '.recordSets|length' <<<"$body") names=$(jq -r '[.recordSets[]? | "\(.name)/\(.type)"] | join(" ")' <<<"$body") nextPageToken=$(jq -r 'if .nextPageToken then "present (\(.nextPageToken|length) chars)" else "absent" end' <<<"$body")"
        tok="$(jq -rj '.nextPageToken // empty' <<<"$body" 2>/dev/null | jq -sRr @uri)"
        [ -n "$tok" ] || break
      done
      req GET "/zones/$zid:listRecordSets?pageSize=1001"
      say "   pageSize=1001: status $status"
      req GET "/zones/$zid:listRecordSets?pageSize=0"
      say "   pageSize=0: status $status, items $(jq -r '.recordSets|length' <<<"$body" 2>/dev/null), nextPageToken $(jq -r 'if .nextPageToken then "present" else "absent" end' <<<"$body" 2>/dev/null)"
      req GET "/zones/$zid:listRecordSets?pageSize=2&pageToken=not-a-token"
      req GET "/zones?folderId=$folder&pageSize=1"
      say "   zones pageSize=1: items=$(jq -r '.dnsZones|length' <<<"$body") nextPageToken=$(jq -r 'if .nextPageToken then "present" else "absent" end' <<<"$body")"
      ztok="$(jq -rj '.nextPageToken // empty' <<<"$body" 2>/dev/null | jq -sRr @uri)"
      for round in 1 2 3; do
        [ -n "$ztok" ] || break
        req GET "/zones?folderId=$folder&pageSize=1&pageToken=$ztok"
        say "   zones page: items=$(jq -r '.dnsZones|length' <<<"$body") nextPageToken=$(jq -r 'if .nextPageToken then "present" else "absent" end' <<<"$body")"
        ztok="$(jq -rj '.nextPageToken // empty' <<<"$body" 2>/dev/null | jq -sRr @uri)"
      done
      [ "${2:-}" = page ] && exit 0
      say ""; say "# more 2. @ and other name forms"
      add "@" TXT '"zw-probe-at-'"$hex"'"'
      get "@" TXT
      get "$zone." TXT
      req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg z "$zone." --arg v "\"zw-probe-at-$hex\"" '{deletions:[{name:$z,type:"TXT",ttl:"60",data:[$v]}]}')"
      get "p1.$L" A
      get "P1.$L.$zone." A
      get "p1.$L.$zone" A
      add "out.$L.example.net." A '192.0.2.50'
      add "c-at.$L.$zone." CNAME '@'
      say ""; say "# more 3. names without the dot in other types; edge TXT; same value twice in two spellings"
      add "ns-nodot.$L.$zone." NS 'ns.example.net'
      add "srv-nodot.$L.$zone." SRV '10 20 5060 sip.example.net'
      add "h-nodot.$L.$zone." HTTPS '1 svc.example.net alpn=h2'
      add "h-dot.$L.$zone." HTTPS '1 . alpn="h2,h3" port=8443'
      add "h-bare.$L.$zone." HTTPS '1 . alpn=h2'
      add "t-empty.$L.$zone." TXT '""'
      add "t-glued.$L.$zone." TXT '"a""b"'
      add "t-sameval.$L.$zone." TXT 'same' '"same"'
      add "t-esc-bare.$L.$zone." TXT 'back\\slash'
      add "t-1024.$L.$zone." TXT "\"$(printf 'a%.0s' $(seq 1 255))\" \"$(printf 'b%.0s' $(seq 1 255))\" \"$(printf 'c%.0s' $(seq 1 255))\" \"$(printf 'd%.0s' $(seq 1 255))\" \"$(printf 'e%.0s' $(seq 1 255))\""
      add "caa-esc.$L.$zone." CAA '0 issue "ca.example.net; account=\"x\""'
      add "tlsa.$L.$zone." TLSA '3 1 1 0011223344556677889900112233445566778899001122334455667788990011'
      say ""; say "# more 4. a change in an unknown zone; a big change"
      req POST "/zones/dns00000000000000000:updateRecordSets" '{"additions":[{"name":"x.example.org.","type":"A","ttl":"60","data":["192.0.2.1"]}]}'
      say ""; say "# more 5. everything as listed"
      sleep 3
      listed
      jq -c '.[] | {name,type,ttl,data}' <<<"${mine:-[]}" 2>/dev/null | cut -c1-600 | sed 's/^/   LISTED /' | tee -a "$log"
      sleep 15
      for n in ns-nodot; do ask_dns "$zone" "$n.$L.$zone" NS; done
      ask_dns "$zone" "srv-nodot.$L.$zone" SRV
      for n in h-nodot h-dot h-bare; do ask_dns "$zone" "$n.$L.$zone" HTTPS; done
      for n in t-empty t-glued t-sameval t-esc-bare; do ask_dns "$zone" "$n.$L.$zone" TXT; done
      ask_dns "$zone" "caa-esc.$L.$zone" CAA
      ask_dns "$zone" "tlsa.$L.$zone" TLSA
      ask_dns "$zone" "c-at.$L.$zone" CNAME
      exit 0
    fi

    say ""; say "# 1. TXT data forms (design items 26 and 17)"
    long="$(printf 'a%.0s' $(seq 1 300))"
    add "t-bare.$L.$zone." TXT 'hello'
    add "t-bare-space.$L.$zone." TXT 'two words'
    add "t-bare-semi.$L.$zone." TXT 'a;b'
    add "t-bare-spf.$L.$zone." TXT 'v=spf1 include:_spf.example.net ~all'
    add "t-bare-dkim.$L.$zone." TXT 'v=DKIM1; k=rsa; p=abc'
    add "t-bare-paren.$L.$zone." TXT '(paren)'
    add "t-quoted.$L.$zone." TXT '"hello"'
    add "t-quoted-space.$L.$zone." TXT '"two words"'
    add "t-quoted-semi.$L.$zone." TXT '"a;b"'
    add "t-two.$L.$zone." TXT '"a" "b"'
    add "t-inner-quote.$L.$zone." TXT '"in\"ner"'
    add "t-backslash.$L.$zone." TXT '"back\\slash"'
    add "t-decimal.$L.$zone." TXT '"caf\195\169"'
    add "t-utf8.$L.$zone." TXT '"юникод"'
    add "t-utf8-bare.$L.$zone." TXT 'юникод'
    add "t-long-bare.$L.$zone." TXT "$long"
    add "t-long-one.$L.$zone." TXT "\"$long\""
    add "t-long-split.$L.$zone." TXT "\"${long:0:255}\" \"${long:255}\""
    add "t-values.$L.$zone." TXT '"one"' '"two"'
    add "t-dup.$L.$zone." TXT '"same"' '"same"'

    say ""; say "# 2. names: of the record set as sent, and inside values (design item 17)"
    add "n-nodot.$L.$zone" A '192.0.2.1'
    add "n-rel.$L" A '192.0.2.2'
    add "N-UPPER.$L.$zone." A '192.0.2.3'
    add "c-dot.$L.$zone." CNAME 'target.example.net.'
    add "c-nodot.$L.$zone." CNAME 'target.example.net'
    add "c-rel.$L.$zone." CNAME 'www'
    add "m-dot.$L.$zone." MX '10 mx.example.net.'
    add "m-nodot.$L.$zone." MX '10 mx.example.net'

    say ""; say "# 3. the form of errors"
    add "t-quoted.$L.$zone." TXT '"again"'
    req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg n "t-quoted.$L.$zone." '{deletions:[{name:$n,type:"TXT",ttl:"60",data:["\"not what is there\""]}]}')"
    req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg n "nosuch.$L.$zone." '{deletions:[{name:$n,type:"TXT",ttl:"60",data:["\"x\""]}]}')"
    add "e-a.$L.$zone." A 'not-an-address'
    add "e-tlsa.$L.$zone." TLSA '3 1 1 0000000000000000000000000000000000000000000000000000000000000000'
    get "nosuch.$L.$zone." TXT
    req GET "/zones/dns00000000000000000:listRecordSets?pageSize=1"
    auth="Bearer invalid-token"; req GET "/zones?folderId=$folder&pageSize=1"; auth="Bearer $main"

    say ""; say "# 4. a pending removal: what a read shows until the operation is done (design item 40)"
    sleep 3
    get "t-values.$L.$zone." TXT
    pause=0
    req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg n "t-values.$L.$zone." '{deletions:[{name:$n,type:"TXT",ttl:"60",data:["\"one\"","\"two\""]}],additions:[{name:$n,type:"TXT",ttl:"60",data:["\"one\""]}]}')"
    op="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
    say "   operation $op done at acceptance: $(jq -r '.done // false' <<<"$body" 2>/dev/null)"
    for i in 1 2 3 4 5 6; do
      get "t-values.$L.$zone." TXT
      if [ -n "$op" ]; then base="$opbase"; req GET "/$op"; base="https://dns.api.cloud.yandex.net/dns/v1"; fi
    done
    say ""; say "# 4b. the same for a removal of a whole record set"
    req POST "/zones/$zid:updateRecordSets" "$(jq -cn --arg n "t-quoted.$L.$zone." '{deletions:[{name:$n,type:"TXT",ttl:"60",data:["\"hello\""]}]}')"
    op="$(jq -r '.id // empty' <<<"$body" 2>/dev/null)"
    say "   operation $op done at acceptance: $(jq -r '.done // false' <<<"$body" 2>/dev/null)"
    for i in 1 2 3 4 5 6; do
      get "t-quoted.$L.$zone." TXT
      if [ -n "$op" ]; then base="$opbase"; req GET "/$op"; base="https://dns.api.cloud.yandex.net/dns/v1"; fi
    done
    pause=0.4

    say ""; say "# 5. everything the probe wrote, as the listing states it"
    sleep 3
    listed
    jq -c '.[] | {name,type,ttl,data}' <<<"${mine:-[]}" 2>/dev/null | sed -E 's/^/   LISTED /' | tee -a "$log"

    say ""; say "# 6. what the name servers serve"
    sleep 20
    for n in t-bare t-bare-space t-bare-semi t-bare-spf t-bare-dkim t-bare-paren t-quoted-space t-quoted-semi t-two t-inner-quote t-backslash t-decimal t-utf8 t-utf8-bare t-long-bare t-long-one t-long-split t-values t-dup; do ask_dns "$zone" "$n.$L.$zone" TXT; done
    for n in n-nodot n-rel n-upper "n-nodot.$L.$zone" "n-rel.$L"; do ask_dns "$zone" "$n.$L.$zone" A; done
    for n in c-dot c-nodot c-rel; do ask_dns "$zone" "$n.$L.$zone" CNAME; done
    for n in m-dot m-nodot; do ask_dns "$zone" "$n.$L.$zone" MX; done

    say ""; say "# 7. the clock allowance of the JWT (design item 41): iat ahead of now, and behind"
    exchange 5 3300
    exchange 30 3300
    exchange 60 3300
    exchange 300 3300
    exchange 900 3300
    exchange -60 3300
    exchange -300 3300
    exchange -3000 3300
    exchange 0 3600
    exchange 0 3660
    ;;

  timeweb_dns)
    # What the name servers serve for records the first probe looked at too early, with a full
    # wait: non-TXT records at a subdomain, at an underscore name, a long TXT, a wildcard.
    load_env timeweb_cloud
    base="https://api.timeweb.cloud"
    auth="Bearer $(jq -r '.token' <<<"$ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE%.}"
    L="zwprobe-$hex"
    say "# timeweb_dns probe, zone $zone, label $L, $(date -u +%FT%TZ)"
    records() { req GET "/api/v1/domains/$1/dns-records?limit=100&offset=0"; }
    create() { req POST "/api/v2/domains/$1/dns-records" "$2"; }
    cleanup() {
      say ""; say "# cleanup"
      local n id subs
      req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
      for row in $(jq -r --arg l "$L" '.dns_records[]? | select((.data.subdomain // "") | contains($l)) | "\(.id):\(.data.subdomain)"' <<<"$body" 2>/dev/null); do
        req DELETE "/api/v2/domains/${row#*:}.$zone/dns-records/${row%%:*}"
      done
      for n in "$L.$zone" "_u-$L.$zone" "_acme-challenge.$L.$zone" "w.$L.$zone" "*.w.$L.$zone" "_t-$L.$zone"; do
        req GET "/api/v1/domains/$n/dns-records?limit=100&offset=0"
        for id in $(jq -r '.dns_records[]?.id // empty' <<<"$body" 2>/dev/null); do
          req DELETE "/api/v2/domains/$n/dns-records/$id"
        done
      done
      req GET "/api/v1/domains/$zone"
      subs="$(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -F "$L.$zone" || true)"
      for n in $subs; do req DELETE "/api/v1/domains/$zone/subdomains/${n%."$zone"}"; done
      req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
      say "   TXT left: $(jq -r --arg l "$L" '[.dns_records[]? | select((.data.subdomain // "") | contains($l)) | .data.subdomain] | join(" ")' <<<"$body" 2>/dev/null)"
      req GET "/api/v1/domains/$zone"
      say "   subdomains left: $(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -F "$L" | tr '\n' ' ')"
    }
    trap cleanup EXIT

    say ""; say "# 1. a new subdomain: is the provider's SPF record listed at once"
    req POST "/api/v1/domains/$zone/subdomains/$L"
    req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
    say "   TXT at the new subdomain right after it was added: $(jq -c --arg l "$L" '[.dns_records[]? | select(.data.subdomain==$l) | {id, v: .data.value}]' <<<"$body" 2>/dev/null)"

    say ""; say "# 2. records at the subdomain, never updated: A, MX, a long TXT, TXT with spaces at the ends"
    long="$(printf 'a%.0s' $(seq 1 300))"
    create "$L.$zone" '{"type":"A","value":"192.0.2.21"}'
    create "$L.$zone" '{"type":"MX","value":"mx.example.net","priority":10}'
    create "$L.$zone" "$(jq -cn --arg v "$long" '{type:"TXT",value:$v}')"
    create "$L.$zone" '{"type":"TXT","value":" lead and trail "}'
    records "$L.$zone"

    say ""; say "# 3. underscore names (no subdomain): A, CNAME for a DNS-01 delegation, TXT only"
    create "_u-$L.$zone" '{"type":"A","value":"192.0.2.22"}'
    create "_acme-challenge.$L.$zone" '{"type":"CNAME","value":"target.example.net"}'
    create "_t-$L.$zone" '{"type":"TXT","value":"zw-probe-underscore-txt"}'
    records "_u-$L.$zone"
    records "_acme-challenge.$L.$zone"
    records "_t-$L.$zone"

    say ""; say "# 4. a wildcard"
    req POST "/api/v1/domains/$zone/subdomains/w.$L"
    create "*.w.$L.$zone" '{"type":"A","value":"192.0.2.23"}'
    req POST "/api/v1/domains/$zone/subdomains/*.w.$L"
    create "*.w.$L.$zone" '{"type":"A","value":"192.0.2.23"}'
    records "*.w.$L.$zone"
    records "w.$L.$zone"

    say ""; say "# 5. the listings once more, and limit=500"
    req GET "/api/v1/domains/$zone"
    req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"

    say ""; say "# 6. what the name servers serve, at 6, 11 and 16 minutes after the last write"
    for minutes in 6 11 16; do
      sleep 300; [ "$minutes" = 6 ] && sleep 60
      say ""; say "# after about $minutes minutes, $(date -u +%T)"
      for ns in $(servers "$zone"); do say "   $ns serial $(dig +norecurse +short SOA "$zone." "@$ns" | awk '{print $3}')"; done
      ask_dns "$zone" "$L.$zone" A
      ask_dns "$zone" "$L.$zone" MX
      ask_dns "$zone" "$L.$zone" TXT
      ask_dns "$zone" "_u-$L.$zone" A
      ask_dns "$zone" "_acme-challenge.$L.$zone" CNAME
      ask_dns "$zone" "_t-$L.$zone" TXT
      ask_dns "$zone" "x.w.$L.$zone" A
    done
    ;;

  regru_nop|regru_rate)
    # regru_nop: one `nop` call (it does nothing), with its whole answer, which the client reduces
    # to an error kind. regru_rate: one call, and only if it is accepted 30 more `nop` calls three
    # seconds apart, the average the documentation
    # allows, and counts refusals. Anything equal to the password is replaced before it is shown.
    load_env regru
    say "# $cmd, $(date -u +%FT%TZ)"
    nop() { # sets $code to the error code, or "ok"
      local out
      out="$(jq -rn '($ENV.ZONEWRIGHT_LIVE_REGRU_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson) as $c
          | "data-urlencode = \"username=\($s.username|gsub("\\\\";"\\\\")|gsub("\"";"\\\""))\"\ndata-urlencode = \"password=\($c.password|gsub("\\\\";"\\\\")|gsub("\"";"\\\""))\"\ndata-urlencode = \"output_format=json\""' \
        | curl -sS --max-time 40 -K - -D - -X POST "https://api.reg.ru/api/regru2/nop" 2>&1 | tr -d '\r')"
      out="$(jq -Rrs '($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson).password as $p | split($p) | join("<redacted>")' <<<"$out")"
      answer="$(sed -n '/^$/,$p' <<<"$out" | tail -n +2)"
      headers="$(grep -iE '^(HTTP/|retry-after:|x-rate|x-ratelimit)' <<<"$out" | tr '\n' ' ')"
      code="$(jq -r 'if .result=="success" then "ok" else (.error_code // "?") end' <<<"$answer" 2>/dev/null || echo "?")"
    }
    if [ "$cmd" = regru_nop ]; then
      nop
      say "   $headers"
      { jq -c . <<<"$answer" 2>/dev/null || echo "$answer"; } | cut -c1-2000 | sed 's/^/   /' | tee -a "$log"
    else
      # One call only: on 2026-12-06 a call a minute during a rate refusal kept the refusal going.
      say ""; say "# 1. one call; the rest runs only if it is accepted"
      nop; say "   $(date -u +%T) $code $headers"
      if [ "$code" = ok ]; then
        say ""; say "# 2. thirty calls three seconds apart"
        refused=0
        for i in $(seq 1 30); do
          sleep 3; nop; say "   $(date -u +%T) call $i: $code"
          if [ "$code" != ok ]; then refused=$((refused + 1)); [ "$refused" -ge 2 ] && break; fi
        done
        say "   refused: $refused"
      fi
    fi
    ;;

  nicru_state)
    # Shows whether the zone holds staged (uncommitted) changes and lists its records. With
    # `rollback` as the second word it first discards the staged changes; with `clean` it also
    # deletes the committed records the live tests left (names with zwlive- or zw-live-) and
    # commits that. Nothing else in the zone is touched.
    load_env nicru
    base="https://api.nic.ru/dns-master"
    zone="${ZONEWRIGHT_LIVE_NICRU_ZONE%.}"
    say "# nicru_state ${2:-show}, zone $zone, $(date -u +%FT%TZ)"
    auth="Bearer $(jq -rn '($ENV.ZONEWRIGHT_LIVE_NICRU_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_NICRU_CREDENTIALS|fromjson) as $c
        | def q: gsub("\\\\";"\\\\") | gsub("\"";"\\\"");
          "data-urlencode = \"grant_type=password\"\ndata-urlencode = \"username=\($s.username|q)\"\ndata-urlencode = \"password=\($c.password|q)\"\ndata-urlencode = \"client_id=\($c.client_id|q)\"\ndata-urlencode = \"client_secret=\($c.client_secret|q)\"\ndata-urlencode = \"scope=\($s.scope // ".+:/dns-master/.+"|q)\""' \
      | curl -sS --max-time 40 -K - -X POST "https://api.nic.ru/oauth/token" | jq -r '.access_token // empty' 2>/dev/null)"
    [ "$auth" != "Bearer " ] || die "no token from nic.ru"
    say "   token obtained (not logged)"
    xreq() { # like req, for XML answers
      local method="$1" path="$2" out
      say ""; say "## $method $path"
      out="$(printf 'header = "Authorization: %s"\n' "$auth" | curl -sS --max-time 60 -K - -X "$method" -w '\n%{http_code}' "$base$path" 2>&1)"
      status="${out##*$'\n'}"; body="${out%$'\n'*}"
      say "   status: $status"
      printf '%s\n' "$body" | tr -d '\r' | sed 's/></>\n</g' | grep -vE '^\s*$' | cut -c1-400 | sed 's/^/   /' | tee -a "$log"
      sleep 1
    }
    xreq GET "/zones"
    svc="$(python3 -c '
import sys, xml.etree.ElementTree as E
z = sys.argv[1]
for n in E.fromstring(sys.stdin.read()).iter("zone"):
    if n.get("name") == z: print(n.get("service") or ""); break' "$zone" <<<"$body")"
    [ -n "$svc" ] || die "the zone $zone is not in the listing"
    recs="/services/$svc/zones/$zone"
    xreq GET "$recs/records"
    if [ "${2:-}" = rollback ] || [ "${2:-}" = clean ]; then
      xreq POST "$recs/rollback"
      xreq GET "/zones"
      xreq GET "$recs/records"
    fi
    if [ "${2:-}" = more ]; then
      # What commit and rollback answer on a zone without staged changes; whether an in-zone NS
      # target is accepted once it has an address record; how committed in-zone targets are
      # listed. Leaves the zone clean (it ends with what `clean` does).
      [ "$(python3 -c 'import sys,xml.etree.ElementTree as E
print(next((n.get("has-changes") for n in E.fromstring(sys.stdin.read()).iter("zone")), "?"))' <<<"$body")" = false ] \
        || die "the zone holds staged changes already: run nicru_state clean first"
      L="zwlive-p$hex"
      put() { # <xml of one rr>
        local out
        say ""; say "## PUT $recs/records"; say "   body: $1"
        out="$(printf 'header = "Authorization: %s"\nheader = "Content-Type: text/xml"\n' "$auth" \
          | curl -sS --max-time 60 -K - -X PUT --data-binary "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><rr-list>$1</rr-list></request>" -w '\n%{http_code}' "$base$recs/records" 2>&1)"
        status="${out##*$'\n'}"; body="${out%$'\n'*}"
        say "   status: $status"
        printf '%s\n' "$body" | tr -d '\r' | sed 's/></>\n</g' | grep -vE '^\s*$' | cut -c1-300 | sed 's/^/   /' | tee -a "$log"
        sleep 1
      }
      trap 'echo; echo "# cleanup through nicru_state clean"; "$0" nicru_state clean | grep -E "has-changes|status: [45]" | tail -4' EXIT
      say ""; say "# more 1. commit and rollback on a zone without staged changes"
      xreq POST "$recs/commit"
      xreq POST "$recs/rollback"
      xreq GET "/zones"
      say ""; say "# more 2. an in-zone NS target with an address record; in-zone CNAME and MX targets"
      put "<rr><name>ns.$L</name><ttl>60</ttl><type>A</type><a>192.0.2.71</a></rr>"
      put "<rr><name>sub.$L</name><ttl>60</ttl><type>NS</type><ns><name>ns.$L.$zone.</name></ns></rr>"
      put "<rr><name>c.$L</name><ttl>60</ttl><type>CNAME</type><cname><name>ns.$L.$zone.</name></cname></rr>"
      put "<rr><name>m.$L</name><ttl>60</ttl><type>MX</type><mx><preference>10</preference><exchange><name>ns.$L.$zone.</name></exchange></mx></rr>"
      put "<rr><name>o.$L</name><ttl>60</ttl><type>CNAME</type><cname><name>target.example.net.</name></cname></rr>"
      xreq GET "$recs/records"
      xreq POST "$recs/commit"
      xreq GET "/zones"
      xreq GET "$recs/records"
      say ""; say "# more 3. a CNAME to a name inside the zone that does not exist: staged, then the commit"
      put "<rr><name>d.$L</name><ttl>60</ttl><type>CNAME</type><cname><name>nothing.$L.$zone.</name></cname></rr>"
      xreq POST "$recs/commit"
      xreq GET "/zones"
      exit 0
    fi
    if [ "${2:-}" = txt ]; then
      # How TXT strings with special characters are stored and served. Records go under a label
      # `zwlive-t<hex>`, which `nicru_state clean` removes.
      L="zwlive-t$hex"
      tput() { # <relative name> <xml-escaped text>...: one TXT record of these strings
        local n="$1" strings="" out; shift
        for t in "$@"; do strings="$strings<string>$t</string>"; done
        say ""; say "## PUT $n: $strings" | cut -c1-200
        out="$(printf 'header = "Authorization: %s"\nheader = "Content-Type: text/xml"\n' "$auth" \
          | curl -sS --max-time 60 -K - -X PUT --data-binary "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><rr-list><rr><name>$n</name><ttl>60</ttl><type>TXT</type><txt>$strings</txt></rr></rr-list></request>" -w '\n%{http_code}' "$base$recs/records" 2>&1)"
        status="${out##*$'\n'}"; body="${out%$'\n'*}"
        say "   status: $status $(printf '%s' "$body" | tr -d '\r\n' | grep -oE '<(error|string)[^>]*>[^<]*' | cut -c1-300 | tr '\n' '|')"
        sleep 1
      }
      trap 'echo; echo "# cleanup through nicru_state clean"; "$0" nicru_state clean | grep -E "has-changes|status: [45]" | tail -4' EXIT
      tput "t1.$L" 'plain'
      tput "t2.$L" 'two words'
      tput "t3.$L" 'semi;colon k=v'
      tput "t4.$L" 'a&quot;b'
      tput "t5.$L" 'a\b'
      tput "t6.$L" 'café'
      tput "t7.$L" "$(printf 'x%.0s' $(seq 1 300))"
      tput "t8.$L" '&quot;quoted words&quot;'
      tput "t9.$L" 'part one' 'part two'
      tput "t10.$L" 'a\\b'
      tput "t11.$L" 'caf\195\169'
      xreq POST "$recs/commit"
      say ""; say "# as listed"
      out="$(printf 'header = "Authorization: %s"\n' "$auth" | curl -sS --max-time 60 -K - "$base$recs/records")"
      python3 -c '
import sys, xml.etree.ElementTree as E
L = sys.argv[1]
for rr in E.fromstring(sys.stdin.read()).iter("rr"):
    n = rr.findtext("name") or ""
    if L in n:
        print("   listed", n.split(".")[0], [s.text for s in rr.iter("string")])' "$L" <<<"$out" | cut -c1-420 | tee -a "$log"
      say ""; say "# as served (waiting up to 5 minutes for the first name)"
      ns="$(dig +short NS "$zone." | head -n1)"
      for try in $(seq 1 30); do [ -n "$(dig +norec +short TXT "t1.$L.$zone" "@$ns")" ] && break; sleep 10; done
      for i in 1 2 3 4 5 6 7 8 9 10 11; do say "   served t$i: $(dig +norec +short TXT "t$i.$L.$zone" "@$ns" | tr '\n' ' ' | cut -c1-420)"; done
    fi
    if [ "${2:-}" = clean ]; then
      ids="$(python3 -c '
import sys, xml.etree.ElementTree as E
for n in E.fromstring(sys.stdin.read()).iter("rr"):
    name = (n.findtext("name") or "")
    if "zwlive-" in name or "zw-live-" in name: print(n.get("id"))' <<<"$body")"
      for id in $ids; do xreq DELETE "$recs/records/$id"; done
      [ -z "$ids" ] || xreq POST "$recs/commit"
      xreq GET "/zones"
      xreq GET "$recs/records"
    fi
    ;;

  timeweb_purge)
    # Removes what a failed live test left: every record and subdomain whose name holds a test
    # label (zw-live-<16 hex>, zwlive-<16 hex>, zwprobe-<8 hex>). With `show` as the second word
    # it only prints the listings of those names, raw, and deletes nothing.
    load_env timeweb_cloud
    base="https://api.timeweb.cloud"
    auth="Bearer $(jq -r '.token' <<<"$ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE%.}"
    pat='(zw-live-[0-9a-f]{16}|zwlive-[0-9a-f]{16}|zwprobe-[0-9a-f]{8})'
    set -f  # names may hold `*`: no file name expansion
    say "# timeweb_purge ${2:-delete}, zone $zone, $(date -u +%FT%TZ)"
    req GET "/api/v1/domains/$zone"
    subs="$(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -E "$pat" || true)"
    req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
    txt="$(jq -r '.dns_records[]? | select(.data.subdomain != null) | "\(.id) \(.data.subdomain)"' <<<"$body" 2>/dev/null | grep -E "$pat" || true)"
    # ZW_PURGE_LABELS adds labels whose records no listing shows any more (records at
    # underscore names are in neither the subdomain list nor the zone's TXT listing).
    labels="$( { echo "$subs"; awk '{print $2}' <<<"$txt"; echo "${ZW_PURGE_LABELS:-}" | tr ' ' '\n'; } | grep -oE "$pat" | sort -u)"
    names="$subs"
    for l in $labels; do
      names="$names _acme-challenge.$l.$zone _sip._tcp.$l.$zone _u-$l.$zone $l.$zone"
      names="$names _u6-$l.$zone _mx-$l.$zone _c-$l.$zone _s-$l.$zone _t-$l.$zone _sip._tcp._p-$l.$zone _zw-live.$l.$zone"
    done
    names="$(tr ' ' '\n' <<<"$names" | grep -v '^$' | sort -u)"
    say ""; say "# test labels found: $(tr '\n' ' ' <<<"$labels")"
    for n in $names; do
      req GET "/api/v1/domains/$n/dns-records?limit=100&offset=0"
      if [ "${2:-}" != show ] && [ "$status" = 200 ]; then
        for id in $(jq -r '.dns_records[]?.id // empty' <<<"$body" 2>/dev/null); do
          req DELETE "/api/v2/domains/$n/dns-records/$id"
        done
      fi
    done
    if [ "${2:-}" != show ]; then
      while read -r id sub; do
        [ -n "$id" ] && req DELETE "/api/v2/domains/$sub.$zone/dns-records/$id"
      done <<<"$txt"
      for n in $subs; do req DELETE "/api/v1/domains/$zone/subdomains/${n%."$zone"}"; done
      req GET "/api/v1/domains/$zone"
      say "   subdomains left: $(jq -r '.domain.subdomains[]?.fqdn' <<<"$body" 2>/dev/null | grep -E "$pat" | tr '\n' ' ')"
      req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
      say "   TXT left: $(jq -r '.dns_records[]? | .data.subdomain // empty' <<<"$body" 2>/dev/null | grep -E "$pat" | tr '\n' ' ')"
    fi
    ;;

  yandex_360)
    # Paging, TXT forms, name forms, values, NS, TTL bounds and errors of the Yandex 360 DNS API.
    # Writes only below a random label; never at the zone itself.
    load_env yandex_360
    S="$ZONEWRIGHT_LIVE_YANDEX_360_SETTINGS"
    jq -e '[keys[]|select(test("_url$"))]|length==0' <<<"$S" >/dev/null \
      || die "the settings override an endpoint URL; the probe sends credentials only to the provider's own endpoint"
    org="$(jq -r '.org_id' <<<"$S")"
    base="https://api360.yandex.net"
    auth="OAuth $(jq -r '.oauth_token' <<<"$ZONEWRIGHT_LIVE_YANDEX_360_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_YANDEX_360_ZONE%.}"
    L="zwprobe-$hex"
    dns="/directory/v1/org/$org/domains/$zone/dns"
    say "# yandex_360 probe, zone $zone, label $L, $(date -u +%FT%TZ)"
    add() { req POST "$dns" "$1"; }
    all() { # every record, all pages of 50, into $records (JSON array)
      local page=1 pages=1; records='[]'
      while [ "$page" -le "$pages" ] && [ "$page" -le 40 ]; do
        req GET "$dns?page=$page&perPage=50"
        records="$(jq -c --argjson a "$records" '$a + (.records // [])' <<<"$body" 2>/dev/null || echo "$records")"
        pages="$(jq -r '.pages // 1' <<<"$body" 2>/dev/null)"; page=$((page + 1))
      done
    }
    cleanup() {
      say ""; say "# cleanup"
      auth="$main"
      all
      for id in $(jq -r --arg l "$L" '.[] | select((.name // "") | ascii_downcase | contains($l)) | .recordId' <<<"$records" 2>/dev/null); do
        req DELETE "$dns/$id"
      done
      all
      say "   left: $(jq -r --arg l "$L" '[.[] | select((.name // "") | ascii_downcase | contains($l)) | "\(.name)/\(.type)"] | join(" ")' <<<"$records" 2>/dev/null)"
    }
    main="$auth"
    if [ "${2:-}" = clean ]; then
      # Removes what a failed live test or probe left: records whose name holds a test label.
      say ""; say "# clean: records with a test label in the name"
      all
      pat='(zw-live-[0-9a-f]{16}|zwlive-[0-9a-f]{16}|zwprobe-[0-9a-f]{8})'
      jq -c --arg p "$pat" '.[] | select((.name // "") | test($p))' <<<"$records" 2>/dev/null | cut -c1-200 | sed 's/^/   FOUND /' | tee -a "$log"
      for id in $(jq -r --arg p "$pat" '.[] | select((.name // "") | test($p)) | .recordId' <<<"$records" 2>/dev/null); do
        req DELETE "$dns/$id"
      done
      all
      say "   left: $(jq -r --arg p "$pat" '[.[] | select((.name // "") | test($p)) | "\(.name)/\(.type)"] | join(" ")' <<<"$records" 2>/dev/null)"
      exit 0
    fi
    trap cleanup EXIT

    say ""; say "# 1. paging: six records, perPage=2, and the bounds of perPage"
    for i in 1 2 3 4 5 6; do add "$(jq -cn --arg n "p$i.$L" --arg a "192.0.2.$i" '{type:"A",name:$n,address:$a,ttl:300}')"; done
    page=1; pages=1; seen=""
    while [ "$page" -le "$pages" ] && [ "$page" -le 30 ]; do
      req GET "$dns?page=$page&perPage=2"
      say "   page $page: page=$(jq -r '.page' <<<"$body") pages=$(jq -r '.pages' <<<"$body") perPage=$(jq -r '.perPage' <<<"$body") total=$(jq -r '.total' <<<"$body") ids=$(jq -r '[.records[]?.recordId] | join(",")' <<<"$body")"
      seen="$seen $(jq -r '.records[]?.recordId' <<<"$body" 2>/dev/null | tr '\n' ' ')"
      pages="$(jq -r '.pages // 1' <<<"$body" 2>/dev/null)"; page=$((page + 1))
    done
    say "   ids seen over the pages: $(tr ' ' '\n' <<<"$seen" | grep -c .) of which distinct: $(tr ' ' '\n' <<<"$seen" | grep . | sort -u | wc -l)"
    for q in "perPage=50" "perPage=51" "perPage=100" "perPage=1000" "perPage=0" "page=999&perPage=2" "page=0&perPage=2" ""; do
      req GET "$dns${q:+?$q}"
      say "   [$q] status=$status page=$(jq -r '.page // "-"' <<<"$body" 2>/dev/null) pages=$(jq -r '.pages // "-"' <<<"$body" 2>/dev/null) perPage=$(jq -r '.perPage // "-"' <<<"$body" 2>/dev/null) total=$(jq -r '.total // "-"' <<<"$body" 2>/dev/null) items=$(jq -r '.records | length' <<<"$body" 2>/dev/null)"
    done
    req GET "/directory/v1/org/$org/domains?page=1&perPage=1"
    req GET "/directory/v1/org/$org/domains?page=1&perPage=11"

    say ""; say "# 2. TXT text forms"
    long="$(printf 'a%.0s' $(seq 1 300))"
    i=0
    for v in 'plain' 'two words' 'semi; colon' '"quoted"' 'in"ner' 'back\slash' 'юникод' "$long" ' lead and trail ' 'a  b'; do
      i=$((i + 1)); add "$(jq -cn --arg n "t$i.$L" --arg v "$v" '{type:"TXT",name:$n,text:$v,ttl:300}')"
    done
    add "$(jq -cn --arg n "tdup.$L" '{type:"TXT",name:$n,text:"same",ttl:300}')"
    add "$(jq -cn --arg n "tdup.$L" '{type:"TXT",name:$n,text:"same",ttl:300}')"
    add "$(jq -cn --arg n "tdup.$L" '{type:"TXT",name:$n,text:"other",ttl:300}')"

    say ""; say "# 3. name forms of a record"
    add "$(jq -cn --arg n "full.$L.$zone" '{type:"A",name:$n,address:"192.0.2.31",ttl:300}')"
    add "$(jq -cn --arg n "dot.$L.$zone." '{type:"A",name:$n,address:"192.0.2.32",ttl:300}')"
    add "$(jq -cn --arg n "UP.$L" '{type:"A",name:$n,address:"192.0.2.33",ttl:300}')"
    add "$(jq -cn --arg n "*.w.$L" '{type:"A",name:$n,address:"192.0.2.34",ttl:300}')"
    add "$(jq -cn --arg n "_u.$L" '{type:"A",name:$n,address:"192.0.2.35",ttl:300}')"

    say ""; say "# 4. names inside values; NS and CAA (design item 21); AAAA and SRV"
    add "$(jq -cn --arg n "c-dot.$L" '{type:"CNAME",name:$n,target:"target.example.net.",ttl:300}')"
    add "$(jq -cn --arg n "c-nodot.$L" '{type:"CNAME",name:$n,target:"target.example.net",ttl:300}')"
    add "$(jq -cn --arg n "c-rel.$L" '{type:"CNAME",name:$n,target:"www",ttl:300}')"
    add "$(jq -cn --arg n "m-dot.$L" '{type:"MX",name:$n,exchange:"mx.example.net.",preference:10,ttl:300}')"
    add "$(jq -cn --arg n "m-nodot.$L" '{type:"MX",name:$n,exchange:"mx.example.net",preference:10,ttl:300}')"
    add "$(jq -cn --arg n "ns-target.$L" '{type:"NS",name:$n,target:"ns.example.net.",ttl:300}')"
    add "$(jq -cn --arg n "ns-nsdname.$L" '{type:"NS",name:$n,nsdname:"ns.example.net.",ttl:300}')"
    add "$(jq -cn --arg n "ns-bare.$L" '{type:"NS",name:$n,ttl:300}')"
    add "$(jq -cn --arg n "caa.$L" '{type:"CAA",name:$n,flag:0,tag:"issue",value:"letsencrypt.org",ttl:300}')"
    add "$(jq -cn --arg n "v6.$L" '{type:"AAAA",name:$n,address:"2001:db8::1",ttl:300}')"
    add "$(jq -cn --arg n "_sip._tcp.$L" '{type:"SRV",name:$n,target:"sip.example.net.",port:5060,priority:10,weight:20,ttl:300}')"
    add "$(jq -cn --arg n "tlsa.$L" '{type:"TLSA",name:$n,ttl:300}')"

    say ""; say "# 5. TTL bounds and errors"
    for t in 0 1 59 60 299 86400 604800 2147483647; do
      add "$(jq -cn --arg n "ttl-$t.$L" --argjson t "$t" '{type:"A",name:$n,address:"192.0.2.60",ttl:$t}')"
    done
    add "$(jq -cn --arg n "nottl.$L" '{type:"A",name:$n,address:"192.0.2.61"}')"
    add "$(jq -cn --arg n "bad.$L" '{type:"A",name:$n,address:"not-an-address",ttl:300}')"
    add "$(jq -cn --arg n "p1.$L" '{type:"A",name:$n,address:"192.0.2.1",ttl:300}')"
    req DELETE "$dns/1"
    req GET "/directory/v1/org/$org/domains/nosuch-$L.invalid/dns?page=1&perPage=2"
    req GET "/directory/v1/org/1/domains/$zone/dns?page=1&perPage=2"
    auth="OAuth invalid-token"; req GET "$dns?page=1&perPage=2"; auth="$main"

    say ""; say "# 6. everything the probe wrote, as the listing states it"
    all
    jq -c --arg l "$L" '.[] | select((.name // "") | ascii_downcase | contains($l))' <<<"$records" 2>/dev/null | cut -c1-400 | sed 's/^/   LISTED /' | tee -a "$log"

    say ""; say "# 7. what the name servers serve, about 7 minutes after the last write"
    sleep 420
    for n in t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 tdup; do ask_dns "$zone" "$n.$L.$zone" TXT; done
    for n in p1 full dot up x.w _u nottl ttl-60 "full.$L.$zone"; do ask_dns "$zone" "$n.$L.$zone" A; done
    for n in c-dot c-nodot c-rel; do ask_dns "$zone" "$n.$L.$zone" CNAME; done
    for n in m-dot m-nodot; do ask_dns "$zone" "$n.$L.$zone" MX; done
    ask_dns "$zone" "caa.$L.$zone" CAA
    ask_dns "$zone" "_sip._tcp.$L.$zone" SRV
    ;;

  regru)
    # TXT alphabet, how a removal matches its content, the listing form of other record types,
    # error codes. One call every 3.2 seconds (reg.ru refuses bursts); about 9 minutes with the
    # wait for the name servers. Writes only below a random label.
    load_env regru
    zone="${ZONEWRIGHT_LIVE_REGRU_ZONE%.}"
    L="zwprobe$hex"
    say "# regru probe, zone $zone, label $L, $(date -u +%FT%TZ)"
    call() { # <function> <jq filter that adds fields to the input> [zone]: sets $body and $code
      local fn="$1" extra="${2:-.}" z="${3:-$zone}" input out
      input="$(jq -cn --arg z "$z" "{domains:[{dname:\$z}],output_content_type:\"plain\"} | $extra")"
      say ""; say "## $fn $(jq -c 'del(.domains,.output_content_type)' <<<"$input") ${3:+(domain $3)}"
      out="$(INPUT="$input" jq -rn '($ENV.ZONEWRIGHT_LIVE_REGRU_SETTINGS|fromjson) as $s | ($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson) as $c
          | def q: gsub("\\\\";"\\\\") | gsub("\"";"\\\"");
            "data-urlencode = \"username=\($s.username|q)\"\ndata-urlencode = \"password=\($c.password|q)\"\ndata-urlencode = \"input_format=json\"\ndata-urlencode = \"output_format=json\"\ndata-urlencode = \"input_data=\($ENV.INPUT|q)\""' \
        | curl -sS --max-time 40 -K - -X POST "https://api.reg.ru/api/regru2/$fn" 2>&1 | tr -d '\r')"
      body="$(jq -Rrs '($ENV.ZONEWRIGHT_LIVE_REGRU_CREDENTIALS|fromjson).password as $p | split($p) | join("<redacted>")' <<<"$out")"
      code="$(jq -r 'if .result=="success" then (.answer.domains[0] | if .result=="success" then "ok" else (.error_code // "?") end) else (.error_code // "?") end' <<<"$body" 2>/dev/null || echo "?")"
      say "   -> $code"
      { jq -c . <<<"$body" 2>/dev/null || echo "$body"; } | cut -c1-2500 | sed 's/^/   /' | tee -a "$log"
      case "$code" in *EXCEEDED_ALLOWED_CONNECTION_RATE*) say "   rate refusal: the probe stops here"; trap - EXIT; exit 1 ;; esac
      sleep 3.2
    }
    listing() { call zone/get_resource_records; rrs="$(jq -c '.answer.domains[0].rrs // []' <<<"$body" 2>/dev/null)"; }
    cleanup() {
      say ""; say "# cleanup"
      listing
      while IFS=$'\t' read -r sub rt; do
        [ -n "$sub" ] && call zone/remove_record "$(printf '.subdomain=%s | .record_type=%s' "$(jq -Rc . <<<"$sub")" "$(jq -Rc . <<<"$rt")")"
      done < <(jq -r --arg l "$L" '.[] | select((.subname // "") | ascii_downcase | contains($l)) | [.subname, .rectype] | @tsv' <<<"$rrs" 2>/dev/null | sort -u)
      listing
      say "   left: $(jq -r --arg l "$L" '[.[] | select((.subname // "") | ascii_downcase | contains($l)) | "\(.subname)/\(.rectype)"] | join(" ")' <<<"$rrs" 2>/dev/null)"
    }
    trap cleanup EXIT
    txt() { call zone/add_txt "$(printf '.subdomain=%s | .text=%s' "$(jq -Rc . <<<"$1")" "$(jq -Rc . <<<"$2")")"; }

    if [ "${2:-}" = clean ]; then
      # Removes what a probe left: records whose name holds a probe label, each by its listed
      # content, and with the priority added if that is not enough. Shows which form worked.
      trap - EXIT
      say ""; say "# clean: probe records, removed by content"
      listing
      while IFS=$'\t' read -r sub rt content prio; do
        [ -n "$sub" ] || continue
        f="$(printf '.subdomain=%s | .record_type=%s | .content=%s' "$(jq -Rc . <<<"$sub")" "$(jq -Rc . <<<"$rt")" "$(jq -Rc . <<<"$content")")"
        call zone/remove_record "$f"
        if [ "$code" != ok ]; then call zone/remove_record "$f | .priority=$prio"; fi
        if [ "$code" != ok ] && [ "$rt" = SRV ]; then
          call zone/remove_record "$(printf '.subdomain=%s | .record_type="SRV" | .content=%s' "$(jq -Rc . <<<"$sub")" "$(jq -Rc . <<<"$prio $content")")"
        fi
      done < <(jq -r '.[] | select((.subname // "") | ascii_downcase | test("zwprobe[0-9a-f]{8}")) | [.subname, .rectype, .content, (.prio|tostring)] | @tsv' <<<"$rrs" 2>/dev/null)
      listing
      say "   left: $(jq -r '[.[] | select((.subname // "") | ascii_downcase | test("zwprobe[0-9a-f]{8}")) | "\(.subname)/\(.rectype)"] | join(" ")' <<<"$rrs" 2>/dev/null)"
      exit 0
    fi

    if [ "${2:-}" = remove ]; then
      # One removal with exactly the given fields: remove <subdomain> <type> [content] [priority]
      trap - EXIT
      f="$(printf '.subdomain=%s | .record_type=%s' "$(jq -Rc . <<<"$3")" "$(jq -Rc . <<<"$4")")"
      [ -n "${5:-}" ] && f="$f | .content=$(jq -Rc . <<<"$5")"
      [ -n "${6:-}" ] && f="$f | .priority=$6"
      call zone/remove_record "$f"
      exit 0
    fi
    if [ "${2:-}" = more ]; then
      # What the name servers serve for TXT text with a quote and a backslash; whether the API
      # has a function for HTTPS records at all.
      say ""; say "# more 1. TXT with a quote and with a backslash"
      txt "q.$L" 'quo"te'
      txt "b.$L" 'back\slash'
      txt "qq.$L" '"quoted"'
      say ""; say "# more 2. is there a function for HTTPS records"
      call zone/add_https "$(printf '.subdomain=%s | .priority=1 | .target="." | .value="alpn=h2"' "$(jq -Rc . <<<"h.$L")")"
      call zone/add_svcb "$(printf '.subdomain=%s | .priority=1 | .target="svc.example.net."' "$(jq -Rc . <<<"s.$L")")"
      listing
      jq -c --arg l "$L" '.[] | select((.subname // "") | ascii_downcase | contains($l))' <<<"$rrs" 2>/dev/null | cut -c1-300 | sed 's/^/   LISTED /' | tee -a "$log"
      say ""; say "# more 3. what the name servers serve, 5 minutes later"
      sleep 300
      for n in q b qq; do ask_dns "$zone" "$n.$L.$zone" TXT; done
      exit 0
    fi

    say ""; say "# 0. the listing as it is"
    listing

    say ""; say "# 1. the TXT text alphabet (design item 30)"
    txt "t1.$L" "abc-def_ghi"
    txt "t2.$L" "zwProbe_Example-Value_0123456789abcdefghij01"
    txt "t3.$L" "two words"
    txt "t4.$L" "v=spf1 include:_spf.example.net ~all"
    txt "t5.$L" "semi;colon"
    txt "t6.$L" 'quo"te'
    txt "t7.$L" 'back\slash'
    txt "t8.$L" "юникод"
    txt "t9.$L" "$(printf 'a%.0s' $(seq 1 300))"

    say ""; say "# 2. how a removal matches its content (design item 43)"
    txt "m.$L" "zwprobeab"
    txt "m.$L" "zwprobeabcd"
    txt "m.$L" "ZWPROBEAB"
    txt "m.$L" "zwprobeab"
    listing
    call zone/remove_record "$(printf '.subdomain=%s | .record_type="TXT" | .content="zwprobeab"' "$(jq -Rc . <<<"m.$L")")"
    listing
    say "   TXT left at m.$L: $(jq -c --arg n "m.$L" '[.[] | select(.subname==$n) | .content]' <<<"$rrs" 2>/dev/null)"

    say ""; say "# 3. other record types: accepted fields and the listing form (design item 21)"
    call zone/add_cname "$(printf '.subdomain=%s | .canonical_name="target.example.net."' "$(jq -Rc . <<<"c.$L")")"
    call zone/add_cname "$(printf '.subdomain=%s | .canonical_name="target.example.net"' "$(jq -Rc . <<<"c2.$L")")"
    call zone/add_mx "$(printf '.subdomain=%s | .mail_server="mx.example.net." | .priority=10' "$(jq -Rc . <<<"x.$L")")"
    call zone/add_ns "$(printf '.subdomain=%s | .dns_server="ns.example.net." | .record_number=1' "$(jq -Rc . <<<"n.$L")")"
    call zone/add_srv "$(printf '.service=%s | .priority=10 | .weight=20 | .target="sip.example.net." | .port=5060' "$(jq -Rc . <<<"_sip._tcp.$L")")"
    call zone/add_caa "$(printf '.subdomain=%s | .flags=0 | .tag="issue" | .value="letsencrypt.org"' "$(jq -Rc . <<<"a.$L")")"
    call zone/add_alias "$(printf '.subdomain=%s | .ipaddr="192.0.2.7"' "$(jq -Rc . <<<"*.w.$L")")"
    call zone/add_alias "$(printf '.subdomain=%s | .ipaddr="192.0.2.8"' "$(jq -Rc . <<<"UP.$L")")"
    listing
    jq -c --arg l "$L" '.[] | select((.subname // "") | ascii_downcase | contains($l))' <<<"$rrs" 2>/dev/null | cut -c1-500 | sed 's/^/   LISTED /' | tee -a "$log"

    say ""; say "# 4. error codes (design item 24)"
    call zone/get_resource_records . "nosuch-$L.invalid"
    call zone/get_resource_records . "nosuch-$L.ru"
    call zone/get_resource_records . "bad name"
    call zone/get_resource_records . "a..b.ru"
    call zone/add_alias "$(printf '.subdomain=%s | .ipaddr="not-an-address"' "$(jq -Rc . <<<"e.$L")")"
    call zone/remove_record "$(printf '.subdomain=%s | .record_type="TXT" | .content="nothing"' "$(jq -Rc . <<<"none.$L")")"

    say ""; say "# 5. what the name servers serve, 5 minutes after the last write"
    sleep 300
    for n in t1 t2 t3 t4 t5 t9 m; do ask_dns "$zone" "$n.$L.$zone" TXT | sed -E 's/a{200,}/<A*N>/g'; done
    ask_dns "$zone" "c.$L.$zone" CNAME; ask_dns "$zone" "x.$L.$zone" MX; ask_dns "$zone" "_sip._tcp.$L.$zone" SRV
    ask_dns "$zone" "a.$L.$zone" CAA; ask_dns "$zone" "q.w.$L.$zone" A; ask_dns "$zone" "up.$L.$zone" A
    ;;

  timeweb_more)
    # The questions the earlier probes left: other types at underscore names, an underscore name
    # made a subdomain, updates of TXT, MX and CNAME, what a deleted subdomain does to its
    # records, a create in a domain the account does not hold. About 18 minutes; writes only
    # below a random label and removes it all at the end (through timeweb_purge).
    load_env timeweb_cloud
    base="https://api.timeweb.cloud"
    auth="Bearer $(jq -r '.token' <<<"$ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE%.}"
    L="zwprobe-$hex"
    say "# timeweb_more probe, zone $zone, label $L, $(date -u +%FT%TZ)"
    records() { req GET "/api/v1/domains/$1/dns-records?limit=100&offset=0"; }
    create() { req POST "/api/v2/domains/$1/dns-records" "$2"; }
    last_id() { jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null; }
    trap 'echo; echo "# cleanup through timeweb_purge"; "$0" timeweb_purge | grep -E "left:|labels found"' EXIT

    say ""; say "# 1. other types at underscore names that are no subdomain"
    create "_u6-$L.$zone" '{"type":"AAAA","value":"2001:db8::61"}'
    create "_mx-$L.$zone" '{"type":"MX","value":"mx.example.net","priority":10}'
    create "_p-$L.$zone" '{"type":"SRV","service":"_sip","protocol":"_tcp","priority":10,"port":5060,"host":"sip.example.net"}'
    create "_c-$L.$zone" '{"type":"CNAME","value":"target.example.net"}'
    records "_u6-$L.$zone"; records "_mx-$L.$zone"; records "_p-$L.$zone"; records "_sip._tcp._p-$L.$zone"

    say ""; say "# 2. an underscore name made a subdomain first, then an A record there"
    req POST "/api/v1/domains/$zone/subdomains/_s-$L"
    create "_s-$L.$zone" '{"type":"A","value":"192.0.2.62"}'
    records "_s-$L.$zone"

    say ""; say "# 3. updates of TXT, MX and CNAME; TXT with two spaces"
    req POST "/api/v1/domains/$zone/subdomains/$L"
    create "$L.$zone" '{"type":"TXT","value":"zw-probe-before","ttl":3600}'
    tid="$(last_id)"
    create "$L.$zone" '{"type":"MX","value":"mx1.example.net","priority":10,"ttl":3600}'
    mid="$(last_id)"
    create "$L.$zone" '{"type":"TXT","value":"two  spaces"}'
    req POST "/api/v1/domains/$zone/subdomains/c.$L"
    create "c.$L.$zone" '{"type":"CNAME","value":"before.example.net","ttl":3600}'
    cid="$(last_id)"
    [ -n "$tid" ] && req PATCH "/api/v2/domains/$L.$zone/dns-records/$tid" '{"type":"TXT","value":"zw-probe-after","ttl":3600}'
    [ -n "$mid" ] && req PATCH "/api/v2/domains/$L.$zone/dns-records/$mid" '{"type":"MX","value":"mx2.example.net","priority":20,"ttl":3600}'
    [ -n "$cid" ] && req PATCH "/api/v2/domains/c.$L.$zone/dns-records/$cid" '{"type":"CNAME","value":"after.example.net","ttl":3600}'
    records "$L.$zone"; records "c.$L.$zone"
    req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
    say "   TXT of the probe in the zone listing: $(jq -c --arg l "$L" '[.dns_records[]? | select((.data.subdomain // "") | contains($l)) | {id, s: .data.subdomain, v: .data.value, ttl}]' <<<"$body" 2>/dev/null)"

    say ""; say "# 4. a subdomain deleted while it holds records"
    req POST "/api/v1/domains/$zone/subdomains/d.$L"
    create "d.$L.$zone" '{"type":"A","value":"192.0.2.63"}'
    create "d.$L.$zone" '{"type":"TXT","value":"zw-probe-on-deleted"}'
    req DELETE "/api/v1/domains/$zone/subdomains/d.$L"
    records "d.$L.$zone"
    req GET "/api/v1/domains/$zone/dns-records?limit=500&offset=0"
    say "   TXT at d.$L in the zone listing after the subdomain was deleted: $(jq -c --arg n "d.$L" '[.dns_records[]? | select(.data.subdomain==$n) | {id, v: .data.value}]' <<<"$body" 2>/dev/null)"
    create "d.$L.$zone" '{"type":"A","value":"192.0.2.64"}'

    say ""; say "# 5. a create and a subdomain for a domain the account does not hold"
    create "x.nosuch-$L.example.net" '{"type":"A","value":"192.0.2.65"}'
    req POST "/api/v1/domains/nosuch-$L.example.net/subdomains/x"

    say ""; say "# 6. what the name servers serve, 16 minutes after the last write"
    sleep 960
    for ns in $(servers "$zone"); do say "   $ns serial $(dig +norecurse +short SOA "$zone." "@$ns" | awk '{print $3}')"; done
    ask_dns "$zone" "_u6-$L.$zone" AAAA; ask_dns "$zone" "_mx-$L.$zone" MX
    ask_dns "$zone" "_sip._tcp._p-$L.$zone" SRV; ask_dns "$zone" "_c-$L.$zone" CNAME
    ask_dns "$zone" "_s-$L.$zone" A
    ask_dns "$zone" "$L.$zone" TXT; ask_dns "$zone" "$L.$zone" MX; ask_dns "$zone" "c.$L.$zone" CNAME
    ask_dns "$zone" "d.$L.$zone" A; ask_dns "$zone" "d.$L.$zone" TXT
    ;;

  timeweb_bisect)
    # Which record keeps the zone from being published. On 2026-12-06 the name servers stayed at
    # one serial for 36 minutes while five probe records at underscore names existed, and moved
    # on five minutes after they were deleted. Each candidate is created alone next to a canary
    # TXT record; the canary reaching ns1 says the zone was published with the candidate in it.
    load_env timeweb_cloud
    base="https://api.timeweb.cloud"
    auth="Bearer $(jq -r '.token' <<<"$ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE%.}"
    L="zwprobe-$hex"
    ns="ns1.timeweb.ru"
    say "# timeweb_bisect, zone $zone, label $L, $(date -u +%FT%TZ)"
    created=()   # "name id" pairs still in the zone
    # create <name in the path> <body> [name to delete at]: an SRV record is deleted through its
    # owner name, not through the name it was created at (observed on 2026-12-06: `404`).
    create() { req POST "/api/v2/domains/$1/dns-records" "$2"; local id; id="$(jq -r '.dns_record.id // empty' <<<"$body" 2>/dev/null)"; [ -n "$id" ] && created+=("${3:-$1} $id"); }
    drop() { # <name>: delete every record this run created at the name
      local keep=() pair
      for pair in "${created[@]:-}"; do
        [ -n "$pair" ] || continue
        if [ "${pair% *}" = "$1" ]; then req DELETE "/api/v2/domains/$1/dns-records/${pair#* }"; else keep+=("$pair"); fi
      done
      created=("${keep[@]:-}")
    }
    cleanup() { say ""; say "# cleanup"; local pair; for pair in "${created[@]:-}"; do [ -n "$pair" ] && req DELETE "/api/v2/domains/${pair% *}/dns-records/${pair#* }"; done; }
    trap cleanup EXIT
    serial() { dig +norecurse +short SOA "$zone." "@$ns" | awk '{print $3}'; }
    served() { dig +norecurse +short "$2" "$1." "@$ns" | grep -q .; }
    wait_for() { # <name> <type> <present|absent> <minutes>: 0 when the state was reached
      local end=$(( $(date +%s) + $4 * 60 ))
      while [ "$(date +%s)" -lt "$end" ]; do
        if served "$1" "$2"; then [ "$3" = present ] && return 0; else [ "$3" = absent ] && return 0; fi
        sleep 30
      done
      return 1
    }
    try() { # <tag> <candidate name> <candidate type> <candidate body>
      local tag="$1" cn="$2" ct="$3" cb="$4" can="_can-$1-$L.$zone" t0
      say ""; say "# candidate $tag: $ct at $cn; serial before: $(serial)"
      t0=$(date +%s)
      local dn="$cn"; [ "$ct" = SRV ] && dn="_sip._tcp.$cn"
      create "$cn" "$cb" "$dn"
      create "$can" "{\"type\":\"TXT\",\"value\":\"zw-probe-canary-$tag\"}"
      if wait_for "$can" TXT present 15; then
        say "   RESULT $tag: the canary was served after $(( $(date +%s) - t0 )) s, serial $(serial): the zone is published with this record in it"
        say "   the candidate itself at $ns: $(dig +norecurse +noall +answer +comments "$ct" "${dn/\*/x}." "@$ns" | grep -E 'status:|IN' | tr '\n' ' ' | cut -c1-200)"
      else
        say "   RESULT $tag: the canary was NOT served within 15 minutes, serial $(serial): the zone is not published while this record exists"
        drop "$dn"; t0=$(date +%s)
        if wait_for "$can" TXT present 15; then say "   after the candidate was deleted the canary was served in $(( $(date +%s) - t0 )) s, serial $(serial)"
        else say "   after the candidate was deleted the canary was still not served within 15 minutes, serial $(serial)"; fi
      fi
      drop "$dn"; drop "$can"
      wait_for "$can" TXT absent 15 && say "   baseline restored, serial $(serial)" || say "   the canary is still served after 15 minutes, serial $(serial)"
    }
    shift
    [ $# -gt 0 ] || set -- cname srv aaaa
    for tag in "$@"; do
      case "$tag" in
        cname) try cname "_c-$L.$zone" CNAME '{"type":"CNAME","value":"target.example.net"}' ;;
        srv)   try srv "_p-$L.$zone" SRV '{"type":"SRV","service":"_sip","protocol":"_tcp","priority":10,"port":5060,"host":"sip.example.net"}' ;;
        aaaa)  try aaaa "_u6-$L.$zone" AAAA '{"type":"AAAA","value":"2001:db8::61"}' ;;
        a)     try a "_s-$L.$zone" A '{"type":"A","value":"192.0.2.62"}' ;;
        mx)    try mx "_mx-$L.$zone" MX '{"type":"MX","value":"mx.example.net","priority":10}' ;;
      esac
    done
    ;;

  timeweb_apex)
    # Shows the TXT records the API lists for the zone; with `restore-spf` as the second word it
    # first creates the provider's usual SPF record at the zone itself.
    load_env timeweb_cloud
    base="https://api.timeweb.cloud"
    auth="Bearer $(jq -r '.token' <<<"$ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_CREDENTIALS")"
    zone="${ZONEWRIGHT_LIVE_TIMEWEB_CLOUD_ZONE%.}"
    say "# timeweb_apex ${2:-show}, zone $zone, $(date -u +%FT%TZ)"
    if [ "${2:-}" = restore-spf ]; then
      req POST "/api/v2/domains/$zone/dns-records" '{"type":"TXT","value":"v=spf1 include:_spf.timeweb.ru ~all"}'
    fi
    req GET "/api/v1/domains/$zone/dns-records?limit=100&offset=0"
    ask_dns "$zone" "$zone" TXT
    ;;

  *)
    sed -n '2,33p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
echo "probe: log kept in $log (holds zone names and provider answers: private)" >&2
