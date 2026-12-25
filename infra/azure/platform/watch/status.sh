#!/bin/bash
# Checks the status file that the VM writes every 15 minutes: status.sh FILE
set -euo pipefail

problems=$(jq --slurp --raw-output '
  def minutes_since: (now - .) / 60 | floor;
  if length != 1 then error("The status file is empty or damaged.") else .[0] end
  | . as $status
  | [["time"], ["saved", "cluster"], ["saved", "files"], ["disk_percent", "system"], ["disk_percent", "data"]]
  | map(. as $path | select($status | try getpath($path) catch null | type != "number") | join(".")) as $numbers
  | ($numbers + (if ($status.broken | type) == "array" then [] else ["broken"] end)) as $missing
  | if $missing != [] then
      "The status file is incomplete. Missing: \($missing | join(", "))."
    else
      $status
      | ([.time, .saved.cluster, .saved.files][] | select(minutes_since < -5) | "The status file holds a time in the future."),
        (.time | minutes_since | select(. > 60) | "The VM has reported nothing for \(.) minutes."),
        (.saved.cluster | select(minutes_since > 26 * 60) | "The last daily save of the cluster did not work."),
        (.saved.files | select(minutes_since > 26 * 60) | "The last daily save of the product files did not work."),
        (.disk_percent | to_entries[] | select(.value >= 80) | "The \(.key) disk is \(.value)% full."),
        (.broken[] | select(. != "") | "On the VM, \(.) failed or does not run.")
    end
  | "::error::" + .' "$1")

if [[ -n $problems ]]; then
  echo "$problems"
  exit 1
fi
echo "The VM reports, its disks have room, its parts run and the daily save works."
