#!/bin/bash
# Checks in a throwaway k3s what the product template sets up, and what a product's own workflow may do with it. Also needs helm.
# shellcheck disable=SC2329 # refuse, accept and retry call the functions that shellcheck thinks are unused.
set -euo pipefail
cd "$(dirname "$0")/.."

# shellcheck source=SCRIPTDIR/lib.sh
source tests/lib.sh

# cert-manager and External Secrets are not installed here, so their kinds accept anything.
define_kind() {
  local kind=$1 group=$2 version=$3 plural
  plural=$(tr '[:upper:]' '[:lower:]' <<< "$kind")s
  jq -n --arg kind "$kind" --arg group "$group" --arg version "$version" --arg plural "$plural" '{
    apiVersion: "apiextensions.k8s.io/v1", kind: "CustomResourceDefinition", metadata: { name: "\($plural).\($group)" },
    spec: {
      group: $group, scope: "Namespaced", names: { kind: $kind, plural: $plural },
      versions: [{
        name: $version, served: true, storage: true,
        schema: { openAPIV3Schema: { type: "object", "x-kubernetes-preserve-unknown-fields": true } }
      }]
    }
  }' | kube apply --filename -
  retry kube wait "customresourcedefinition/$plural.$group" --for=condition=Established
}
define_kind Certificate cert-manager.io v1
define_kind SecretStore external-secrets.io v1
define_kind ExternalSecret external-secrets.io v1

kube apply --filename - < services/namespaces.yaml
kube apply --filename - < rules/app-rules-definition.yaml
retry kube wait customresourcedefinition/apprules.platform.sankrav.com --for=condition=Established
kube apply --filename - < rules/pods.yaml
kube apply --filename - < rules/clean-up.yaml

render() {
  helm template "$1" product --values "$2" --set-string "name=$1,tenantId=test" "${@:3}"
}
render shop tests/product-shop.yaml | kube apply --filename -
render other tests/product-shop.yaml --set apps.web.address=other.sankrav.com --set githubUser=github:2:dev | kube apply --filename -
render identity products/identity.yaml --set vault.clientId=test | kube apply --filename -
render retail products/retail.yaml --set vault.clientId=test | kube apply --filename -
render garage products/garage.yaml --set vault.clientId=test | kube apply --filename -
render messaging products/messaging.yaml --set vault.clientId=test | kube apply --filename -
render broker products/broker.yaml --set vault.clientId=test | kube apply --filename -
refuse "a misspelled setting" "additional properties" render shop tests/product-shop.yaml --set apps.web.adress=shop.sankrav.com
refuse "files without saying how they are copied" "must be one of" render shop tests/product-shop.yaml --set apps.web.files=true \
  --set limits.files=1Gi
refuse "a disk size that is not in whole Gi" "does not match pattern" render shop tests/product-shop.yaml --set apps.web.files=live \
  --set limits.files=500Mi
refuse "files without a size for the product's disk" "limits.files is missing" render shop tests/product-shop.yaml --set apps.web.files=live
render shop tests/product-shop.yaml --set apps.web.files=live --set limits.files=1Gi | kube apply --filename -
accept "the app's own folder on the product's disk" kube wait persistentvolumeclaim/web --namespace shop \
  --for=jsonpath='{.spec.volumeName}'=shop-web --timeout=1m
refuse "a caller that the product does not have" "not an app of this product" render shop tests/product-shop.yaml \
  --set 'apps.worker.callers.stranger={9000}'
refuse "an app with an address that also has callers" "'not' failed" render shop tests/product-shop.yaml --set 'apps.web.callers.door={8080}'
refuse "a product without the identity that reads its vault" "clientId" render shop tests/product-shop.yaml --set vault.clientId=

same() {
  [[ $(kube get "$1" --namespace "$2" --output "jsonpath=$3") == "$4" ]]
}
accept "both addresses in one certificate" same certificate/shop-web web '{.spec.dnsNames}' '["shop.sankrav.com","www.shop.sankrav.com"]'
accept "both addresses in the route" same ingress/shop-web web '{.spec.rules[*].host}' "shop.sankrav.com www.shop.sankrav.com"
accept "each port of an inner app once" same service/worker shop '{.spec.ports[*].port}' "9000 9001"
accept "a caller's own ports, and no others" same networkpolicy/worker-from-door shop '{.spec.ingress[0].ports[*].port}' 9000
accept "RabbitMQ's certificate next to its callers" same certificate/rabbitmq-certificate broker '{.spec.dnsNames[0]}' \
  rabbitmq-dev.sankrav.com
accept "one port of RabbitMQ" same service/rabbitmq broker '{.spec.ports[*].port}' 5671
# The other app of a rule between two products: NAMESPACE APP.
between() {
  local peer='.namespaceSelector.matchLabels.kubernetes\.io/metadata\.name'
  same "networkpolicy/$1" "$2" "{.spec.$3$peer} {.spec.$3.podSelector.matchLabels.platform\.sankrav\.com/app}" "$4"
}
accept "Worker as its caller" between rabbitmq-from-messaging-worker broker 'ingress[*].from[*]' "messaging worker"
accept "Worker's way to it" between worker-to-broker-rabbitmq messaging 'egress[*].to[*]' "broker rabbitmq"
accept "Garage's API as its caller" between rabbitmq-from-garage-api broker 'ingress[*].from[*]' "garage api"
accept "the API's way to it" between api-to-broker-rabbitmq garage 'egress[*].to[*]' "broker rabbitmq"
callers_of_broker() {
  [[ $(kube get networkpolicies --namespace broker --output name | grep -c /rabbitmq-from-) == 2 ]]
}
accept "no other callers" callers_of_broker
accept "its fixed address" same service/rabbitmq broker '{.spec.clusterIP}' 10.43.0.71
refuse "Traefik at RabbitMQ, which has an address only for its certificate" "not found" \
  kube get networkpolicy/rabbitmq-from-traefik --namespace broker
accept "Traefik at Identity's Publisher" kube get networkpolicy/publisher-from-traefik --namespace identity
refuse "Messages' workflow at RabbitMQ" no kube auth can-i create deployments.apps --namespace broker --as github:1290173233:dev-k3s
refuse "RabbitMQ's workflow at Messages" no kube auth can-i create deployments.apps --namespace messaging \
  --as github:1290173233:dev-k3s-broker
refuse "a call to another product without its name" "does not match pattern" render shop tests/product-shop.yaml \
  --set 'apps.worker.calls.rabbitmq={5671}'
accept "the certificate that an app keeps itself" kube get certificate/door-certificate --namespace shop
refuse "a route of Traefik for that app" "not found" kube get ingress/shop-door --namespace web
door_rules=$(kube get apprules/apps --namespace shop --output 'jsonpath={.spec.apps.door.secrets} {.spec.apps.web.secrets}')
accept "only that app with that certificate" test "$door_rules" = '["door-certificate"] ["web"]'
address=$(kube get certificate/publisher-certificate --namespace identity --output 'jsonpath={.spec.dnsNames[0]}')
accept "the route to Publisher in Traefik's settings" grep --quiet "HostSNI(.$address.)" services/traefik.yaml

as_workflow() {
  kube --as github:1:dev "$@"
}
may() {
  as_workflow auth can-i "$@"
}

for kind in deployments.apps jobs.batch cronjobs.batch configmaps; do
  accept "the workflow with its own $kind" may create "$kind" --namespace shop
done
accept "the workflow looking at its pods" may list pods --namespace shop
accept "the workflow reading the mark of the last migration" as_workflow get namespace shop --namespace shop
refuse "the workflow setting that mark" "forbidden" as_workflow annotate namespace shop platform.sankrav.com/migrated=test --namespace shop
refuse "the workflow reading another namespace" "forbidden" as_workflow get namespace other --namespace other
for place in other identity web platform traefik kube-system default check; do
  refuse "the workflow in the namespace $place" no may create deployments.apps --namespace "$place"
done
for kind in secrets serviceaccounts pods services persistentvolumeclaims resourcequotas limitranges statefulsets.apps daemonsets.apps \
  ingresses.networking.k8s.io networkpolicies.networking.k8s.io roles.rbac.authorization.k8s.io rolebindings.rbac.authorization.k8s.io \
  apprules.platform.sankrav.com certificates.cert-manager.io secretstores.external-secrets.io externalsecrets.external-secrets.io; do
  refuse "the workflow creating $kind" no may create "$kind" --namespace shop
  refuse "the workflow changing $kind" no may patch "$kind" --namespace shop
done
refuse "the workflow reading secrets" no may get secrets --namespace shop
refuse "the workflow taking an account's token" no may create serviceaccounts --subresource=token --namespace shop
for way in exec attach portforward proxy; do
  refuse "the workflow entering a pod with $way" no may create pods --subresource="$way" --namespace shop
done
refuse "the workflow adding a container to a pod" no may patch pods --subresource=ephemeralcontainers --namespace shop
refuse "the workflow changing its namespace" no may patch namespaces/shop
refuse "the workflow with a volume of the cluster" no may create persistentvolumes

pod() {
  jq "$1" <<< '{
    "apiVersion": "v1", "kind": "Pod", "metadata": { "name": "test", "labels": { "platform.sankrav.com/app": "worker" } },
    "spec": {
      "serviceAccountName": "worker", "automountServiceAccountToken": false,
      "securityContext": { "runAsNonRoot": true, "runAsUser": 1654, "seccompProfile": { "type": "RuntimeDefault" } },
      "containers": [{
        "name": "main", "image": "docker.io/library/busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028",
        "command": ["sleep", "3600"], "securityContext": { "allowPrivilegeEscalation": false, "capabilities": { "drop": ["ALL"] } }
      }]
    }
  }'
}
make_pod() {
  pod "$1" | kube create --dry-run=server --namespace "${2:-shop}" --filename -
}
refuse "a pod above the product's memory" "exceeded quota" make_pod '.spec.containers[0].resources.limits.memory = "2Gi"'
refuse "a pod above the product's CPU limit" "exceeded quota" make_pod '.spec.containers[0].resources.limits.cpu = "3"'
refuse "a pod that reserves too much CPU" "exceeded quota" \
  make_pod '.spec.containers[0].resources = { requests: { cpu: "600m" }, limits: { cpu: "1" } }'
refuse "a pod with priority" "exceeded quota: no-priority" make_pod '.spec.priorityClassName = "system-cluster-critical"'
accept "the same pod without these changes" make_pod .
kube create serviceaccount worker --namespace web
refuse "a pod in the namespace of the routes" "no params found" make_pod . web

# An app without pods costs nothing but still fills the cluster's database.
workload() {
  pod . | jq --arg name "$1" '{
    apiVersion: "apps/v1", kind: "Deployment", metadata: { name: $name },
    spec: {
      replicas: 0, revisionHistoryLimit: 2, selector: { matchLabels: .metadata.labels },
      template: { metadata: { labels: .metadata.labels }, spec: .spec }
    }
  }' | jq "${2:-.}" | as_workflow create --namespace shop --filename -
}
job() {
  pod . | jq '{
    apiVersion: "batch/v1", kind: "Job", metadata: { name: "test" },
    spec: {
      ttlSecondsAfterFinished: 3600, template: { metadata: { labels: .metadata.labels }, spec: (.spec + { restartPolicy: "Never" }) }
    }
  }' | jq "${1:-.}" | as_workflow create --dry-run=server --namespace shop --filename -
}
refuse "an app that keeps its old versions" "Set revisionHistoryLimit" workload test 'del(.spec.revisionHistoryLimit)'
refuse "a job that stays forever" "Set ttlSecondsAfterFinished" job 'del(.spec.ttlSecondsAfterFinished)'
accept "a job that is removed later" job
scheduled() {
  job "${1:-.} | { apiVersion: \"batch/v1\", kind: \"CronJob\", metadata: .metadata,
    spec: { schedule: \"0 0 * * *\", jobTemplate: { spec: .spec } } }"
}
refuse "a scheduled job whose runs stay forever" "Set ttlSecondsAfterFinished in the jobTemplate" \
  scheduled 'del(.spec.ttlSecondsAfterFinished)'
accept "a scheduled job whose runs are removed later" scheduled
for number in {1..20}; do
  workload "empty-$number" > /dev/null
done
refuse "a 21st app, even without pods" "count/deployments.apps" workload empty-21

# Identity's real settings with invented images: the rules accept them, and the limits leave room for an update and a migration.
as_identity() {
  kube --as github:1502371390:dev-k3s --namespace identity "$@"
}
release() {
  local app digest
  digest=$(printf '0%.0s' {1..64})
  for app in host worker admin publisher; do
    sed -e "s|\${[A-Z]*_IMAGE}|ghcr.io/chanakya-net/sankrav-identity-$app@sha256:$digest|" -e "s/\${AZURE_TENANT_ID}/test/" \
      "../../../../deploy/k3s/$app.yaml"
    echo ---
  done | as_identity apply --server-side --field-manager=release --filename -
}
pods_exist() {
  [[ $(kube get pods --namespace "$1" --output name | wc -l) -eq $2 ]]
}
accept "Identity's four apps" release
accept "their four pods" retry pods_exist identity 4
as_identity patch deployment/host --patch '{ "spec": { "replicas": 2 } }'
as_identity patch deployment/admin --patch '{ "spec": { "replicas": 2 } }'
accept "two more copies during an update" retry pods_exist identity 6
refuse "the old hosting's workflow in the cluster" no kube auth can-i get deployments --namespace identity --as github:1502371390:dev

# The database of each product, with its real settings and invented digests. The product's own workflow starts the jobs.
database() {
  helm template "migration-$1" migration --values "migrations/$1.yaml" \
    --set-string "product=$1,tenantId=test,githubUser=$(yq -er .githubUser "products/$1.yaml")" "${@:2}"
}
start_operation() {
  local user=$1 product=$2 operation=$3 change=${4:-.}
  kube create job migrate --namespace "$product-ops" --from "cronjob/$operation" --dry-run=client --output json --as "$user" |
    jq --arg digest "@sha256:$(printf '0%.0s' {1..64})" '.spec.template.spec.containers[0].image += $digest' | jq "$change" |
    kube create --namespace "$product-ops" --as "$user" --filename -
}
refuse "a misspelled setting of the database" "additional properties" database retail --set comand=x
for product in identity retail garage messaging; do
  database "$product" | kube apply --filename -
  user=$(yq -er .githubUser "products/$product.yaml")
  for operation in $(yq -r '.operations | keys | .[]' "migrations/$product.yaml"); do
    accept "the workflow of $product with $operation" start_operation "$user" "$product" "$operation"
    accept "its pod" retry pods_exist "$product-ops" 1
    kube delete job migrate --namespace "$product-ops" --cascade=foreground
  done
  for kind in deployments.apps pods cronjobs.batch configmaps; do
    refuse "the workflow of $product with $kind next to its database" no \
      kube auth can-i create "$kind" --namespace "$product-ops" --as "$user"
  done
  refuse "the workflow of $product reading the output of a job" no kube auth can-i get pods --subresource=log \
    --namespace "$product-ops" --as "$user"
  refuse "the workflow of $product changing its rules" no kube auth can-i patch apprules.platform.sankrav.com \
    --namespace "$product-ops" --as "$user"
  for other in identity retail garage messaging; do
    [[ $other != "$product" ]] || continue
    refuse "the workflow of $product at the database of $other" no kube auth can-i create jobs.batch --namespace "$other-ops" --as "$user"
  done
done
refuse "an operation that is not in the file" "not found" start_operation github:1502371390:dev-k3s identity drop-recreate
refuse "an operation that only the platform may start" "not found" start_operation github:1502371390:dev-k3s identity retire-replicas
refuse "RabbitMQ's workflow at the database of Messages" no kube auth can-i create jobs.batch --namespace messaging-ops \
  --as github:1290173233:dev-k3s-broker

# The cluster accepts a job with other settings, but none of its pods.
refused_pods() {
  kube get events --namespace identity-ops --output json | jq -e --arg reason "$1" 'any(.items[]; .message | contains($reason))'
}
other_job() {
  local title=$1 reason=$2 change=$3
  start_operation github:1502371390:dev-k3s identity migration "$change" > /dev/null
  accept "refused: $title" retry refused_pods "$reason"
  accept "no pod of it" pods_exist identity-ops 0
  kube delete job migrate --namespace identity-ops --cascade=foreground
}
other_job "a database job with other arguments" "reviewed command" '.spec.template.spec.containers[0].args = ["drop-recreate"]'
other_job "a database job with an operation of the platform" "reviewed command" \
  '.spec.template.spec.containers[0].args = ["retire-replicas", "identity-host", "identity-worker"]'
other_job "a database job with another server" "reviewed environment" '.spec.template.spec.containers[0].env[0].value = "evil.example.com"'
other_job "a database job with another image" "only run its own images" \
  '.spec.template.spec.containers[0].image |= sub("identity-migrations"; "identity-host")'

# While the platform uses its own operation, the rules allow it and the product's workflow has no access. Helm removes its permission.
kube delete rolebinding update-database --namespace identity-ops
database identity --set withPlatformOperations=true | kube apply --filename -
sleep 2
kube apply --filename - < ../dev/vm/github-access.yaml
refuse "the workflow of identity meanwhile" no kube auth can-i create jobs.batch --namespace identity-ops --as github:1502371390:dev-k3s
accept "an operation of the platform" start_operation github:1502371390:dev-platform identity retire-replicas
accept "its pod" retry pods_exist identity-ops 1
kube delete job migrate --namespace identity-ops --cascade=foreground
kube create serviceaccount migrate --namespace identity
refuse "the migration's identity in an ordinary app" "do not list the service account migrate" \
  make_pod '.metadata.labels["platform.sankrav.com/app"] = "migrate" | .spec.serviceAccountName = "migrate"' identity

# Every product may use its reserved CPU at the same time. The platform's own pods reserve about 400m of the VM's four cores.
total=$(kube get resourcequotas --all-namespaces --output json | jq '[.items[]
  | select(.metadata.namespace | IN("shop", "other") | not) | .spec.hard["requests.cpu"] // empty
  | if endswith("m") then rtrimstr("m") | tonumber else tonumber * 1000 end] | add')
accept "all products together, with ${total}m of reserved CPU" test "$total" -le 3500

exit "$failed"
