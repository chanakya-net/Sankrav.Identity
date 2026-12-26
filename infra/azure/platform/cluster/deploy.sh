#!/bin/bash
# Changes the cluster to match this folder. platform.yml runs it after approval.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=SCRIPTDIR/release-lib.sh
source release-lib.sh

apply() {
  kubectl apply --server-side --field-manager=platform --filename "$1"
}

# The digest fixes the chart. The digests in its values file fix the images.
install_chart() {
  local name=$1 namespace=$2 chart=$3
  helm upgrade "$name" "$chart" --install --skip-crds --namespace "$namespace" --values "services/$name.yaml" \
    --rollback-on-failure --wait --timeout 5m
}

deploy_services() {
  apply services/namespaces.yaml
  apply services/guards.yaml
  # 43.4.0
  install_chart traefik traefik \
    oci://ghcr.io/traefik/helm/traefik@sha256:c3c9be48ef522fe06d82ae4c00556c8702be4a7149c6be2e0530f884358bbba0
  # v1.21.4
  install_chart cert-manager platform \
    oci://quay.io/jetstack/charts/cert-manager@sha256:098dbf33a43a89d87e9cdaf4037f1b16c5b827de88ab7bb8a29459d2860a9f3b
  # 3.0.0
  install_chart external-secrets platform \
    oci://ghcr.io/external-secrets/charts/external-secrets@sha256:5dd124b65ae97d5196aab684427b79ee55d513036839d7e44a940d95c3ef3f86

  : "${AZURE_TENANT_ID:?}" "${AZURE_SUBSCRIPTION_ID:?}" "${AZURE_PLATFORM_DNS_CLIENT_ID:?}"
  # shellcheck disable=SC2016 # envsubst needs the names, not the values.
  envsubst '$AZURE_TENANT_ID $AZURE_SUBSCRIPTION_ID $AZURE_PLATFORM_DNS_CLIENT_ID' < services/issuers.yaml | apply -
  kubectl wait clusterissuer --all --for=condition=Ready --timeout=2m
}

deploy_rules() {
  apply rules/app-rules-definition.yaml
  kubectl wait customresourcedefinition/apprules.platform.sankrav.com --for=condition=Established --timeout=1m
  apply rules/
  wait_for_rules
  # A new pod shows that the page still works under the rules.
  kubectl rollout restart deployment/check --namespace check
  confirm_check
}

# New rules take a moment to start working. They work once a pod in a namespace without AppRules is refused.
wait_for_rules() {
  local answer
  for _ in {1..30}; do
    answer=$(kubectl run test --image=test --namespace default --dry-run=server 2>&1 || true)
    if [[ $answer == *pods-follow-app-rules* ]]; then
      return
    fi
    sleep 2
  done
  echo "The rules do not refuse pods: $answer" >&2
  return 1
}

confirm_check() {
  kubectl rollout status deployment/check --namespace check --timeout=2m
  curl -sSf --retry 10 --retry-all-errors --max-time 10 --output /dev/null https://platform-check.sankrav.com/
  echo "https://platform-check.sankrav.com/ answers with a trusted certificate."
}

# Let's Encrypt allows few mistakes with real certificates, so a test certificate must work first.
deploy_check() {
  apply check/app.yaml
  kubectl rollout status deployment/check --namespace check --timeout=2m
  apply check/test-certificate.yaml
  kubectl wait certificate/test --namespace check --for=condition=Ready --timeout=10m
  apply check/certificate.yaml
  kubectl wait certificate/check --namespace check --for=condition=Ready --timeout=10m
  confirm_check
}

# Sets up what a product needs to work on its database. Other arguments go to helm.
install_migration() {
  local name=$1 user
  shift
  user=$(yq -er .githubUser "products/$name.yaml")
  helm upgrade "migration-$name" migration --install --namespace platform --values "migrations/$name.yaml" \
    --set-string "product=$name,tenantId=$AZURE_TENANT_ID,githubUser=$user" "$@"
}

# Sets up the namespace of every product, but none of its apps, and what it needs to work on its database.
deploy_products() {
  local file name
  : "${AZURE_TENANT_ID:?}"
  for file in products/*.yaml; do
    name=$(basename "$file" .yaml)
    helm upgrade "product-$name" product --install --namespace platform --values "$file" \
      --set-string "name=$name,tenantId=$AZURE_TENANT_ID"
    if [[ -e migrations/$name.yaml ]]; then
      install_migration "$name"
    fi
  done
  kubectl wait certificate --all --all-namespaces --for=condition=Ready --timeout=10m
  if [[ -n $(kubectl get externalsecret --all-namespaces --output name) ]]; then
    kubectl wait externalsecret --all --all-namespaces --for=condition=Ready --timeout=2m
  fi
}

# The workflow found the image of the newest build.
check_database() {
  : "${PRODUCT:?}" "${IMAGE:?}"
  run_on_database "$PRODUCT" check-database "$IMAGE"
}

# Uses the image that last updated the database, because an older one may not know its tables. Only while this runs, the rules allow it, and
# then Identity's own workflow has no access. If a run breaks off in between, "products" gives it back.
retire_replicas() {
  local image result=0
  : "${AZURE_TENANT_ID:?}"
  image=$(kubectl get configmap release --namespace identity --output json | jq -er '.data["database.image"]') || {
    echo "Release Identity first. Nothing was changed." >&2
    return 1
  }
  # First its access goes and then its jobs are checked, because a job that waits could use the new rules.
  kubectl delete rolebinding update-database --namespace identity-ops --ignore-not-found
  if confirm_no_job identity; then
    install_migration identity --set withPlatformOperations=true > /dev/null
    run_on_database identity retire-replicas "$image" || result=1
  else
    result=1
  fi
  install_migration identity > /dev/null
  return "$result"
}

case ${1:-} in
  services) deploy_services ;;
  rules) deploy_rules ;;
  check) deploy_check ;;
  products) deploy_products ;;
  check-database) check_database ;;
  retire-replicas) retire_replicas ;;
  *)
    echo "Use: deploy.sh services | rules | check | products | check-database | retire-replicas" >&2
    exit 1
    ;;
esac
