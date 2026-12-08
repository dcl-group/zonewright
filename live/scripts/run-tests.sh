#!/usr/bin/env bash
# run-tests.sh <id> <test>...: takes a snapshot of the working tree that compiles for the provider and
# runs each live test from the snapshot, so that edits made meanwhile cannot break a run.
main="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
id="$1"; shift
snap="/var/tmp/zw-snap-$id"
n=0
while :; do
  rm -rf "$snap"; mkdir -p "$snap"
  tar -C "$main" -cf - --exclude=target dev | tar -C "$snap" -xf - && mkdir -p "$snap/live/scripts" && cp "$main/live/scripts/live.sh" "$snap/live/scripts/"
  (cd "$snap/dev" && CARGO_TARGET_DIR=$HOME/.cache/zonewright-targets/live cargo check -p zonewright --features "$id,inspector" --tests >/dev/null 2>&1) && break
  n=$((n+1)); [ $n -gt 40 ] && { echo "== $id: no snapshot compiled for an hour"; exit 1; }
  sleep 90
done
cd "$snap" || exit 2
export ZW_LIVE_LOGS="$main/live-logs"
for t in "$@"; do
  echo "== $t"
  live/scripts/live.sh run "$id" "$t" 2>&1 | grep -E "^test result|panicked|FAILED|NOTE|^dns:|CLEANUP|^error|live: run:|record listing holds|rrsets by type" | cut -c1-240 | head -16
done
