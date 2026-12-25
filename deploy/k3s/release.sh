#!/bin/bash
# Puts the four Identity apps of one commit on the cluster, or puts the running versions back if one does not start.
# release-k3s.yml runs it after approval. It never touches the database.
set -euo pipefail
cd "$(dirname "$0")"
: "${COMMIT:?}" "${IMAGES:?}" "${AZURE_TENANT_ID:?}" "${API_URL:?}"
readonly apps=(host worker admin publisher)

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

revision() {
  kube get deployment "$1" --ignore-not-found --output 'jsonpath={.metadata.annotations.deployment\.kubernetes\.io/revision}'
}

put_back() {
  local app
  for app in "${apps[@]}"; do
    if [[ -n ${before[$app]} && $(revision "$app") != "${before[$app]}" ]]; then
      kube rollout undo "deployment/$app" --to-revision="${before[$app]}"
      kube rollout status "deployment/$app" --timeout=5m
    fi
  done
}

# DNS may still lead to the old hosting, so this asks the cluster's own address.
answers() {
  local address=${API_URL#https://}
  curl -sSf --retry 5 --retry-all-errors --max-time 15 --output /dev/null \
    --resolve "identity.sankrav.com:443:${address%:*}" "https://identity.sankrav.com$1"
}

confirm_migration

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
declare -A before
for app in "${apps[@]}"; do
  image=$(jq -er --arg app "$app" '.[$app]' <<< "$IMAGES")
  export "${app^^}_IMAGE=$image"
  # shellcheck disable=SC2016 # envsubst needs the names, not the values.
  envsubst '$AZURE_TENANT_ID $HOST_IMAGE $WORKER_IMAGE $ADMIN_IMAGE $PUBLISHER_IMAGE' < "$app.yaml" > "$dir/$app.yaml"
  before[$app]=$(revision "$app")
done

failed=""
# "kubectl rollout undo" leaves its own mark on what it put back, so a release has to claim these settings again.
kube apply --server-side --force-conflicts --field-manager=release --filename "$dir" || failed="The cluster refused the new version."
for app in "${apps[@]}"; do
  [[ -n $failed ]] || kube rollout status "deployment/$app" --timeout=6m || failed="$app did not start."
done
for page in /health/ready /.well-known/openid-configuration /.well-known/jwks /.well-known/event-jwks; do
  [[ -n $failed ]] || answers "$page" || failed="$page does not answer."
done
if [[ -n $failed ]]; then
  echo "$failed Putting back the versions that ran before." >&2
  put_back
  exit 1
fi
echo "All four apps run the images of $COMMIT."
