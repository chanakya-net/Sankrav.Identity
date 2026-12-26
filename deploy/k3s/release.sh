#!/bin/bash
# Changes Identity's apps on the cluster. release-k3s.yml runs it after approval.
#   release       Updates the database, then puts Host, Admin and Publisher of one build on the cluster, and also Worker if it runs.
#   roll-back     Puts back the images and settings from before the last release. The database stays as it is.
#   start         Starts Host, Admin and Publisher of the version that ran last, after a stop.
#   start-worker  Starts Worker of that version. No other Worker may run anywhere.
#   stop-worker   Removes Worker and waits until it is gone.
#   stop-all      Removes all four apps and waits until they are gone.
# If an app does not start, the versions that ran before come back, and an app that did not run before is removed again.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=SCRIPTDIR/../../infra/azure/platform/cluster/release-lib.sh
source ../../infra/azure/platform/cluster/release-lib.sh

namespace=identity
all_apps=(host admin publisher worker)
only_if_running=(worker)
# shellcheck disable=SC2016 # envsubst needs the names, not the values.
settings='$AZURE_TENANT_ID $HOST_IMAGE $WORKER_IMAGE $ADMIN_IMAGE $PUBLISHER_IMAGE'

# Asks the cluster's own address, so that a mistake in DNS does not undo a good release.
answers() {
  local address=${API_URL#https://} page
  for page in /health/ready /.well-known/openid-configuration /.well-known/jwks /.well-known/event-jwks; do
    curl -sSf --retry 5 --retry-all-errors --max-time 15 --output /dev/null \
      --resolve "identity.sankrav.com:443:${address%:*}" "https://identity.sankrav.com$page" || return 1
  done
}

start_worker() {
  local host
  host=$(exists host) || return 1
  if [[ -z $host ]]; then
    echo "Host does not run. Start the apps first. Nothing was changed." >&2
    return 1
  fi
  start_only worker
}

case ${1:-} in
  release | roll-back | start | start-worker)
    : "${AZURE_TENANT_ID:?}" "${API_URL:?}"
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    case $1 in
      release) release ;;
      roll-back) roll_back ;;
      start) start ;;
      start-worker) start_worker ;;
    esac
    ;;
  stop-worker) stop worker ;;
  stop-all) stop worker publisher admin host ;;
  *)
    echo "Use: release.sh release | roll-back | start | start-worker | stop-worker | stop-all" >&2
    exit 1
    ;;
esac
