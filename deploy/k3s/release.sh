#!/bin/bash
# Changes Identity's apps on the cluster. release-k3s.yml runs it after approval. It never touches the database.
#   release       Puts Host, Admin and Publisher of one commit on the cluster, and also Worker if it already runs here.
#   start-worker  Starts Worker with the commit that Host runs. The old Worker must have stopped everywhere else.
#   stop-worker   Removes Worker and waits until it is gone.
#   stop-all      Removes all four apps and waits until they are gone.
# If an app does not start, the versions that ran before come back, and an app that did not run before is removed again.
set -euo pipefail
cd "$(dirname "$0")"

kube() {
  kubectl --namespace identity "$@"
}

confirm_migration() {
  local migrated
  migrated=$(kube get namespace identity --output json | jq -r '.metadata.annotations["platform.sankrav.com/migrated"] // empty')
  # An older commit is fine too: its migrations are part of the newer one. That is how an earlier version is put back.
  if [[ -z $migrated ]] || ! git merge-base --is-ancestor "$COMMIT" "$migrated"; then
    echo "The migration of $COMMIT has not succeeded. Run it first with Deploy Platform Dev. Nothing was changed." >&2
    return 1
  fi
}

image_of() {
  jq -er --arg app "$1" '.[$app]' <<< "$IMAGES"
}

revision() {
  kube get deployment "$1" --ignore-not-found --output 'jsonpath={.metadata.annotations.deployment\.kubernetes\.io/revision}'
}

remove() {
  local app=$1 left
  kube delete deployment "$app" --ignore-not-found --cascade=foreground --timeout=3m &&
    kube wait pod --selector "platform.sankrav.com/app=$app" --for=delete --timeout=3m &&
    left=$(kube get pods --selector "platform.sankrav.com/app=$app" --output name) &&
    [[ -z $left ]]
}

stop() {
  local app
  for app in "$@"; do
    if ! remove "$app"; then
      echo "$app may still run. Look at its pods before you start it anywhere else." >&2
      return 1
    fi
    echo "$app is gone."
  done
}

put_back() {
  local app incomplete=""
  for app in "$@"; do
    if [[ -z ${before[$app]} ]]; then
      remove "$app" || incomplete+=" $app"
    elif [[ $(revision "$app") != "${before[$app]}" ]]; then
      kube rollout undo "deployment/$app" --to-revision="${before[$app]}" &&
        kube rollout status "deployment/$app" --timeout=5m || incomplete+=" $app"
    fi
  done
  if [[ -n $incomplete ]]; then
    echo "Not put back:$incomplete. Look at their pods." >&2
  fi
}

# DNS may still lead to the old hosting, so this asks the cluster's own address.
answers() {
  local address=${API_URL#https://} page
  for page in /health/ready /.well-known/openid-configuration /.well-known/jwks /.well-known/event-jwks; do
    curl -sSf --retry 5 --retry-all-errors --max-time 15 --output /dev/null \
      --resolve "identity.sankrav.com:443:${address%:*}" "https://identity.sankrav.com$page" || return 1
  done
}

deploy() {
  local app failed="" image
  declare -gA before
  for app in "$@"; do
    image=$(image_of "$app")
    export "${app^^}_IMAGE=$image"
    # shellcheck disable=SC2016 # envsubst needs the names, not the values.
    envsubst '$AZURE_TENANT_ID $HOST_IMAGE $WORKER_IMAGE $ADMIN_IMAGE $PUBLISHER_IMAGE' < "$app.yaml" > "$dir/$app.yaml"
    before[$app]=$(revision "$app")
  done

  # "kubectl rollout undo" leaves its own mark on what it put back, so a release has to claim these settings again.
  kube apply --server-side --force-conflicts --field-manager=release --filename "$dir" || failed="The cluster refused the new version."
  for app in "$@"; do
    [[ -n $failed ]] || kube rollout status "deployment/$app" --timeout=6m || failed="$app did not start."
  done
  [[ -n $failed ]] || answers || failed="Host's pages do not answer."
  if [[ -n $failed ]]; then
    echo "$failed Going back to what ran before." >&2
    put_back "$@"
    return 1
  fi
  echo "Now running the images of $COMMIT: $*"
}

release() {
  local apps=(host admin publisher) worker
  confirm_migration
  worker=$(revision worker)
  if [[ -n $worker ]]; then
    apps+=(worker)
  else
    echo "Worker does not run here yet, so this release leaves it out."
  fi
  deploy "${apps[@]}"
}

start_worker() {
  local running wanted
  confirm_migration
  wanted=$(image_of host)
  running=$(kube get deployment host --ignore-not-found --output 'jsonpath={.spec.template.spec.containers[0].image}')
  if [[ $running != "$wanted" ]]; then
    echo "Host does not run $COMMIT. Release that commit first. Nothing was changed." >&2
    return 1
  fi
  deploy worker
}

case ${1:-} in
  release | start-worker)
    : "${COMMIT:?}" "${IMAGES:?}" "${AZURE_TENANT_ID:?}" "${API_URL:?}"
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    if [[ $1 == release ]]; then release; else start_worker; fi
    ;;
  stop-worker) stop worker ;;
  stop-all) stop worker publisher admin host ;;
  *)
    echo "Use: release.sh release | start-worker | stop-worker | stop-all" >&2
    exit 1
    ;;
esac
