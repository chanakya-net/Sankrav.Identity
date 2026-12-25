#!/bin/bash
# Shows that the watch workflow fails when something is wrong or missing. Runs offline.
set -euo pipefail
cd "$(dirname "$0")"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

expect() {
  local name=$1 wanted=$2 code=0 passed=false
  shift 2
  "$@" > "$work/answer" 2>&1 || code=$?
  if [[ $wanted == healthy ]]; then
    [[ $code == 0 ]] && passed=true
  elif [[ $code != 0 ]] && grep -q "$wanted" "$work/answer"; then
    passed=true
  fi
  if [[ $passed != true ]]; then
    echo "FAILED  $name"
    cat "$work/answer"
    exit 1
  fi
  echo "ok      $name"
}

# Applies a change to a healthy status and checks the result.
status() {
  jq -n 'now | floor | { time: ., disk_percent: { system: 20, data: 5 }, saved: { cluster: ., files: . }, broken: [""] }' |
    jq "$3" > "$work/status"
  expect "$1" "$2" ./status.sh "$work/status"
}

status "a healthy VM" healthy .
status "a silent VM" "reported nothing for 61 minutes" '.time -= 3660'
status "a time in the future" "in the future" '.time += 3600'
status "a save in the future" "in the future" '.saved.cluster += 3600'
status "an old save" "daily save" '.saved.cluster -= 27 * 3600'
status "an old save of the files" "product files" '.saved.files -= 27 * 3600'
status "a full disk of a product" "shop-files disk is 90% full" '.disk_percent["shop-files"] = 90'
status "a full disk" "data disk is 80% full" '.disk_percent.data = 80'
status "a part that does not run" "k3s.service" '.broken = ["k3s.service"]'
for path in .time .saved .saved.cluster .saved.files .disk_percent .disk_percent.system .disk_percent.data .broken; do
  status "no $path" incomplete "del($path)"
done
status "text instead of a number" incomplete '.saved.cluster = "today"'
status "an empty status" incomplete '{}'
: > "$work/empty"
expect "an empty file" "empty or damaged" ./status.sh "$work/empty"
expect "no file" "Could not open" ./status.sh "$work/none"

echo "# Nothing here" > "$work/addresses"
expect "an empty address list" "no addresses" ./addresses.sh "$work/addresses"
expect "no address list" "no addresses" ./addresses.sh "$work/none"
echo "http://example.com" > "$work/addresses"
expect "an address without encryption" "not a web address" ./addresses.sh "$work/addresses"
