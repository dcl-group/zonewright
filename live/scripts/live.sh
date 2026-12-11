#!/usr/bin/env bash
# Runner for the live tests of zonewright (design section 12.5).
#
# Live tests are run by the maintainer only.
#
#   live/scripts/live.sh env   <id>            check that the provider's variables are set and well formed
#   live/scripts/live.sh list  <id>            list the provider's live tests (compiles, runs nothing)
#   live/scripts/live.sh run   <id> <test>     run exactly one live test and keep its log
#   live/scripts/live.sh ns    <zone> [name] [type]   ask every authoritative server of a zone with dig
#   live/scripts/live.sh setcred <id> <key>...   type credential values at a prompt and store them, escaped
#   live/scripts/live.sh setkeyfile <id> <key> <file>   store a downloaded JSON key file as the credential
#   live/scripts/live.sh raw   <id> <path>     GET a path at the provider and keep the answer body (godaddy, timeweb_cloud, yandex_360)
#
# Variables are read from $ZW_LIVE_ENV (default ~/.env, which must be mode 600), one per line:
#   ZONEWRIGHT_LIVE_<ID>_SETTINGS='{...}'       single-quoted compact JSON, no `export`
#   ZONEWRIGHT_LIVE_<ID>_CREDENTIALS='{...}'
#   ZONEWRIGHT_LIVE_<ID>_ZONE='zone.example'
#   ZONEWRIGHT_LIVE_<ID>_PREFIX='zwlive'        only for the assumptions and in-crate tests
# Only the lines of the named provider are exported into the test process.
#
# Never add `set -x` here: it would print the credentials.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
envfile="${ZW_LIVE_ENV:-$HOME/.env}"
logdir="${ZW_LIVE_LOGS:-$repo/live-logs}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/zonewright-targets/live}"
# The first line of every live test names the commit and whether the tree is clean.
ZONEWRIGHT_LIVE_COMMIT="$(git -C "$repo" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
export ZONEWRIGHT_LIVE_COMMIT
if [ -z "$(git -C "$repo" status --porcelain 2>/dev/null)" ]; then export ZONEWRIGHT_LIVE_TREE=clean; else export ZONEWRIGHT_LIVE_TREE=modified; fi

die() { echo "live: $*" >&2; exit 2; }

load_env() { # <id>: export this provider's variables only
  local id="$1" ID="${1^^}" mode
  [ -f "$envfile" ] || die "$envfile does not exist"
  mode="$(stat -c %a "$envfile")"
  [ "$mode" = 600 ] || die "$envfile must be mode 600 (is $mode)"
  local lines
  lines="$(grep -E "^ZONEWRIGHT_LIVE_${ID}_[A-Z_]+='.*'\$" "$envfile" || true)"
  [ -n "$lines" ] || die "no ZONEWRIGHT_LIVE_${ID}_* lines in $envfile"
  eval "$(sed 's/^/export /' <<<"$lines")"
}

check_env() { # <id>: shape checks that print names, never values
  local id="$1" ID="${1^^}" n ok=0
  for v in SETTINGS CREDENTIALS; do
    n="ZONEWRIGHT_LIVE_${ID}_$v"
    if [ -z "${!n:-}" ]; then echo "missing  $n"; ok=1
    elif ! jq -e 'type=="object"' <<<"${!n}" >/dev/null 2>&1; then echo "not a JSON object  $n"; ok=1
    else echo "ok       $n (keys: $(jq -r 'keys|join(", ")' <<<"${!n}"))"; fi
  done
  n="ZONEWRIGHT_LIVE_${ID}_ZONE"
  if [ -z "${!n:-}" ]; then echo "missing  $n"; ok=1; else echo "ok       $n"; fi
  n="ZONEWRIGHT_LIVE_${ID}_PREFIX"
  if [ -z "${!n:-}" ]; then echo "unset    $n (needed by the assumptions and in-crate tests)"
  elif [[ ! "${!n}" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; then echo "not one DNS label  $n"; ok=1
  else echo "ok       $n"; fi
  # An endpoint override in the settings sends the real credentials to that endpoint.
  n="ZONEWRIGHT_LIVE_${ID}_SETTINGS"
  if [ "$id" != acme_dns ] && [ -n "${!n:-}" ] \
     && jq -e '[keys[]|select(test("_url$"))]|length>0' <<<"${!n}" >/dev/null 2>&1; then
    if [ "${ZW_LIVE_ALLOW_URL_OVERRIDE:-}" = 1 ]; then echo "warning  settings override an endpoint URL"
    else echo "refused  settings override an endpoint URL ($(jq -r '[keys[]|select(test("_url$"))]|join(", ")' <<<"${!n}")); remove it or set ZW_LIVE_ALLOW_URL_OVERRIDE=1"; ok=1; fi
  fi
  return $ok
}

target_args() { # <id> <test>: in-crate tests carry a module path and live in the lib target
  if [[ "$2" == *::* ]]; then echo "--lib"; else echo "--test $1"; fi
}

cmd="${1:-}"; shift || true
case "$cmd" in
  env)
    [ $# -eq 1 ] || die "usage: env <id>"
    load_env "$1"; check_env "$1"
    ;;
  list)
    [ $# -eq 1 ] || die "usage: list <id>"
    cd "$repo/dev"
    cargo test -q -p zonewright --features "$1,inspector" --test "$1" -- --ignored --list 2>/dev/null | grep ': test$' || true
    if [ -f "zonewright/src/providers/$1/live.rs" ]; then
      cargo test -q -p zonewright --features "$1,inspector" --lib -- --ignored --list 2>/dev/null | grep ': test$' || true
    fi
    ;;
  run)
    [ $# -eq 2 ] || die "usage: run <id> <exact test name>"
    id="$1"; test="$2"
    load_env "$id"; check_env "$id" >&2 || die "fix the variables first"
    mkdir -p "$logdir"
    log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-$id-${test##*::}.log"
    cd "$repo/dev"
    # shellcheck disable=SC2046
    set -- cargo test -p zonewright --features "$id,inspector" $(target_args "$id" "$test") -- \
      --ignored --exact "$test" --nocapture --test-threads=1
    {
      echo "# date:     $(date -u +%Y-%m-%dT%H:%M:%SZ)"
      echo "# commit:   $(git -C "$repo" rev-parse HEAD)$(git -C "$repo" diff --quiet HEAD -- dev || echo ' (dev/ modified)')"
      echo "# provider: $id"
      echo "# test:     $test"
      echo "# command:  $*"
    } >"$log"
    status=0
    "$@" 2>&1 | tee -a "$log" || status=$?
    # A wrong name or feature gives a green run of zero tests; count it as a failure.
    if [ "$status" -eq 0 ] && ! grep -q '^test result: ok\. 1 passed; 0 failed' "$log"; then
      echo "live: no test ran: check the name with 'live/scripts/live.sh list $id'" | tee -a "$log" >&2
      status=3
    fi
    echo "# exit:     $status" >>"$log"
    echo "live: log kept in $log (holds zone names and provider answers: private)" >&2
    [ "$status" -eq 0 ] || echo "live: FAILED: look in the zone for leftovers (_zw-live-*, zw-live-*, <prefix>-*)" >&2
    exit "$status"
    ;;
  raw)
    # A plain GET at the provider, to see the answer body the crate never logs.
    [ $# -eq 2 ] || die "usage: raw <id> <path, e.g. /api/v1/domains/example.org/dns-records>"
    id="$1"; path="$2"
    case "$id" in
      godaddy) base="https://api.godaddy.com"; key="api_token"; scheme="Bearer" ;;
      timeweb_cloud) base="https://api.timeweb.cloud"; key="token"; scheme="Bearer" ;;
      yandex_360) base="https://api360.yandex.net"; key="oauth_token"; scheme="OAuth" ;;
      *) die "raw is not set up for $id" ;;
    esac
    [[ "$path" == /* ]] || die "the path must start with /"
    load_env "$id"
    n="ZONEWRIGHT_LIVE_${id^^}_CREDENTIALS"
    # Keep config metacharacters and header controls out of curl's stdin.
    # These are credentials for token-based Authorization, not arbitrary header values.
    token="$(jq -er --arg k "$key" '.[$k] | strings | select(test("\\A[A-Za-z0-9._~+/-]+=*\\z"))' \
      <<<"${!n}" 2>/dev/null)" || die "missing or malformed credential key $key in $n"
    mkdir -p "$logdir"
    slug="$(tr -c 'A-Za-z0-9.\n' '_' <<<"${path#/}")"
    log="$logdir/$(date -u +%Y%m%dT%H%M%SZ)-$id-raw-$slug.log"
    echo "# GET $base$path" >"$log"
    # The token goes to curl on standard input, never on the command line.
    printf 'header = "Authorization: %s %s"\n' "$scheme" "$token" \
      | curl -q -sS --max-time 30 --max-filesize 4194304 -K - -w '\n# status: %{http_code}\n' "$base$path" 2>&1 \
      | while IFS= read -r line; do printf '%s\n' "${line//"$token"/<redacted>}"; done \
      | tee -a "$log"
    echo "live: answer kept in $log" >&2
    ;;
  setcred)
    # Writes ZONEWRIGHT_LIVE_<ID>_CREDENTIALS into the env file from values typed at a prompt, so
    # that nobody has to escape a password by hand. Nothing typed is echoed or printed.
    [ $# -ge 2 ] || die "usage: setcred <id> <key> [key...]   e.g. setcred selectel_v2 password"
    id="$1"; shift
    [[ "$id" =~ ^[a-z0-9_]+$ ]] || die "not a provider id: $id"
    [ -f "$envfile" ] || die "$envfile does not exist"
    [ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
    json='{}'
    for key in "$@"; do
      [[ "$key" =~ ^[a-z0-9_]+$ ]] || die "not a key: $key"
      IFS= read -rs -p "value of $key (not shown): " value </dev/tty; echo >&2
      [ -n "$value" ] || die "empty value for $key"
      # The value reaches jq on standard input, never as an argument.
      json="$(printf '%s' "$value" | jq -Rsc --argjson o "$json" --arg k "$key" '$o + {($k): .}')"
      unset value
    done
    # Inside single quotes only the single quote itself needs care: ' becomes '\''
    line="ZONEWRIGHT_LIVE_${id^^}_CREDENTIALS='${json//\'/\'\\\'\'}'"
    tmp="$(mktemp "$envfile.XXXXXX")"; chmod 600 "$tmp"
    grep -v "^ZONEWRIGHT_LIVE_${id^^}_CREDENTIALS=" "$envfile" >"$tmp" || true
    printf '%s\n' "$line" >>"$tmp"
    mv "$tmp" "$envfile"
    unset json line
    echo "live: wrote ZONEWRIGHT_LIVE_${id^^}_CREDENTIALS (keys: $*) to $envfile" >&2
    load_env "$id"; check_env "$id" || true
    ;;
  setkeyfile)
    # Writes ZONEWRIGHT_LIVE_<ID>_CREDENTIALS as {"<key>": <the JSON object of a key file>}, for a
    # provider whose credential is a downloaded JSON key (Yandex Cloud's authorized key).
    [ $# -eq 3 ] || die "usage: setkeyfile <id> <key> <path to the JSON key file>   e.g. setkeyfile yandex_cloud authorized_key ~/key.json"
    id="$1"; key="$2"; file="$3"
    [[ "$id" =~ ^[a-z0-9_]+$ && "$key" =~ ^[a-z0-9_]+$ ]] || die "bad id or key"
    [ -f "$file" ] || die "$file does not exist"
    [ -f "$envfile" ] || die "$envfile does not exist"
    [ "$(stat -c %a "$envfile")" = 600 ] || die "$envfile must be mode 600"
    json="$(jq -c --arg k "$key" 'if type=="object" then {($k): .} else error("not a JSON object") end' "$file")" \
      || die "$file is not a JSON object"
    line="ZONEWRIGHT_LIVE_${id^^}_CREDENTIALS='${json//\'/\'\\\'\'}'"
    tmp="$(mktemp "$envfile.XXXXXX")"; chmod 600 "$tmp"
    grep -v "^ZONEWRIGHT_LIVE_${id^^}_CREDENTIALS=" "$envfile" >"$tmp" || true
    printf '%s\n' "$line" >>"$tmp"
    mv "$tmp" "$envfile"
    unset json line
    echo "live: wrote ZONEWRIGHT_LIVE_${id^^}_CREDENTIALS ($key from $file) to $envfile" >&2
    echo "live: the key file itself is no longer needed here: delete it, or keep it mode 600" >&2
    load_env "$id"; check_env "$id" || true
    ;;
  ns)
    [ $# -ge 1 ] || die "usage: ns <zone> [name] [type]"
    zone="${1%.}"; name="${2:-$zone}"; type="${3:-TXT}"
    servers="$(dig +short NS "$zone." | sort)"
    [ -n "$servers" ] || die "no NS records for $zone: is it delegated?"
    for ns in $servers; do
      echo "== $ns"
      dig +norecurse +noall +answer +comments "$type" "${name%.}." "@$ns" \
        | grep -E 'status:|flags:|IN' || true
    done
    ;;
  *)
    sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
