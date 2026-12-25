#!/bin/bash
# Checks the status file that the VM writes every 15 minutes: status.sh FILE
set -euo pipefail

problems=$(jq --slurp --raw-output '
  (if length == 1 then .[0] else error("The status file is empty.") end)
  | (now - .time) as $age
  | [
      (if $age > 3600 then "The VM has reported nothing for \($age / 60 | floor) minutes." else empty end),
      (.disk_percent | to_entries[] | select(.value >= 80) | "The \(.key) disk is \(.value)% full."),
      (.failed[] | select(. != "") | "On the VM, \(.) failed."),
      (.saved | to_entries[] | select(now - .value > 26 * 3600) | "The last daily save of the \(.key) did not work.")
    ]
  | .[] | "::error::" + .' "$1")

if [[ -n $problems ]]; then
  echo "$problems"
  exit 1
fi
echo "The disks have room and the daily saves work."
