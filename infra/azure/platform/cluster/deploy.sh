#!/bin/bash
# Changes the cluster to match this folder. platform.yml runs it after approval.
set -euo pipefail
cd "$(dirname "$0")"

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

# Sets up the namespace of every product, but none of its apps.
deploy_products() {
  local file name
  : "${AZURE_TENANT_ID:?}"
  for file in products/*.yaml; do
    name=$(basename "$file" .yaml)
    helm upgrade "product-$name" product --install --namespace platform --values "$file" \
      --set-string "name=$name,tenantId=$AZURE_TENANT_ID"
  done
  kubectl wait certificate --all --all-namespaces --for=condition=Ready --timeout=10m
  if [[ -n $(kubectl get externalsecret --all-namespaces --output name) ]]; then
    kubectl wait externalsecret --all --all-namespaces --for=condition=Ready --timeout=2m
  fi
}

# The last commit whose migration succeeded.
migrated_commit() {
  kubectl get namespace "$PRODUCT" --output json | jq -r '.metadata.annotations["platform.sankrav.com/migrated"] // empty'
}

# Runs one of the fixed operations in migrations/PRODUCT.yaml with the image of one commit.
run_on_database() {
  local operation=$1 running
  : "${AZURE_TENANT_ID:?}" "${PRODUCT:?}" "${COMMIT:?}" "${IMAGE:?}"
  # Helm would delete a job that still runs.
  running=$(kubectl get jobs --namespace "$PRODUCT-ops" --output json | jq '[.items[] | select(.status.active // 0 > 0)] | length')
  if [[ $running != 0 ]]; then
    echo "Another job of $PRODUCT still runs. Nothing was changed." >&2
    return 1
  fi
  if ! helm upgrade "migration-$PRODUCT" migration --install --namespace platform --values "migrations/$PRODUCT.yaml" --timeout 35m \
    --set-string "product=$PRODUCT,tenantId=$AZURE_TENANT_ID,commit=$COMMIT,image=$IMAGE,operation=$operation" > /dev/null; then
    # This log is public, so the job's own output stays in the cluster.
    echo "$operation failed. As the owner, run: kubectl logs job/migrate --namespace $PRODUCT-ops" >&2
    return 1
  fi
  echo "$operation succeeded."
}

# Whether the first commit is part of the second. This checkout only has Identity's history. For another product it downloads the
# history of its main branch, without the files. If that fails, the answer is no and nothing changes.
is_part_of() (
  history=.
  if [[ $REPOSITORY != chanakya-net/Sankrav.Identity ]]; then
    history=$(mktemp -d)
    trap 'rm -rf "$history"' EXIT
    git clone --quiet --bare --filter=tree:0 --single-branch --branch main "https://github.com/$REPOSITORY.git" "$history" || exit 1
  fi
  git -C "$history" merge-base --is-ancestor "$1" "$2"
)

# The product's release waits for the mark on its namespace.
deploy_migration() {
  local last
  : "${REPOSITORY:?}"
  last=$(migrated_commit)
  if [[ -n $last ]] && ! is_part_of "$last" "$COMMIT"; then
    echo "The database already has the migration of $last, which is not part of $COMMIT. Nothing was changed." >&2
    return 1
  fi
  run_on_database migration
  kubectl annotate namespace "$PRODUCT" --overwrite "platform.sankrav.com/migrated=$COMMIT"
}

retire_replicas() {
  local last
  last=$(migrated_commit)
  if [[ $last != "$COMMIT" ]]; then
    echo "Use the commit of the last migration: ${last:-none yet}. Nothing was changed." >&2
    return 1
  fi
  run_on_database retire-replicas
}

case ${1:-} in
  services) deploy_services ;;
  rules) deploy_rules ;;
  check) deploy_check ;;
  products) deploy_products ;;
  migration) deploy_migration ;;
  check-database) run_on_database check-database ;;
  retire-replicas) retire_replicas ;;
  *)
    echo "Use: deploy.sh services | rules | check | products | migration | check-database | retire-replicas" >&2
    exit 1
    ;;
esac
