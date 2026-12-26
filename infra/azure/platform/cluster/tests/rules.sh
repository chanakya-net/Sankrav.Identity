#!/bin/bash
# Checks in a throwaway k3s which pods and Secrets the rules accept and refuse.
# shellcheck disable=SC2329 # refuse, accept and retry call the functions that shellcheck thinks are unused.
set -euo pipefail
cd "$(dirname "$0")/.."

# shellcheck source=SCRIPTDIR/lib.sh
source tests/lib.sh
digest=sha256:$(printf '0%.0s' {1..64})
other_digest=sha256:$(printf '1%.0s' {1..64})

# Sends a pod after changing it with a jq expression. The cluster only checks it.
send() {
  jq "$2" <<< "$1" | kube create --dry-run=server --filename -
}

web=$(jq -n --arg image "example.com/shop/web@$digest" '{
  apiVersion: "v1", kind: "Pod", metadata: { name: "web", namespace: "shop", labels: { "platform.sankrav.com/app": "web" } },
  spec: {
    serviceAccountName: "web", automountServiceAccountToken: false,
    securityContext: { runAsNonRoot: true, runAsUser: 1000, seccompProfile: { type: "RuntimeDefault" } },
    containers: [{
      name: "main", image: $image,
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] } }
    }]
  }
}')
readonly azure_token='{ name: "azure",
  projected: { sources: [{ serviceAccountToken: { audience: "api://AzureADTokenExchange", expirationSeconds: 3600, path: "token" } }] } }'
migration=$(jq '.metadata.name = "migration" | .metadata.labels["platform.sankrav.com/app"] = "migration"
  | .spec.serviceAccountName = "migration" | .spec.enableServiceLinks = false | .spec.volumes = ['"$azure_token"']
  | .spec.containers[0].image |= sub("web"; "migration")
  | .spec.containers[0] += { command: ["migrate"], args: ["--apply"], env: [{ name: "SERVER", value: "db.example.com" }],
      volumeMounts: [{ name: "azure", mountPath: "/var/run/secrets/azure", readOnly: true }] }' <<< "$web")

kube apply --filename - < services/namespaces.yaml
kube apply --filename - < services/guards.yaml
kube apply --filename - < rules/app-rules-definition.yaml
retry kube wait customresourcedefinition/apprules.platform.sankrav.com --for=condition=Established
for file in rules/*.yaml; do
  kube apply --filename - < "$file"
done
kube apply --filename - < tests/shop.yaml
kube apply --filename - < check/app.yaml
# The pod that the check page's Deployment makes.
check_page=$(kube get deployment/check --namespace check --output json |
  jq '.spec.template + { apiVersion: "v1", kind: "Pod" } | .metadata += { name: "check", namespace: "check" }')
retry send "$web" .

echo
accept "a normal app" send "$web" .
accept "an app with its secret, volume and Azure token" send "$web" '.spec.volumes = ['"$azure_token"',
  { name: "s", secret: { secretName: "web-settings" } }, { name: "f", persistentVolumeClaim: { claimName: "web-files" } }]'
accept "a reviewed image that is not ours" send "$web" ".spec.containers[0].image = \"example.com/vendor/proxy@$digest\""
accept "the reviewed migration" send "$migration" .
accept "another version of the migration" send "$migration" ".spec.containers[0].image |= sub(\"@.*\"; \"@$other_digest\")"
accept "its other operation" send "$migration" '.spec.containers[0].args = ["--check", "--quiet"]'
accept "the check page" send "$check_page" .

restricted='violates PodSecurity "restricted'
refuse "a privileged container" "$restricted" send "$web" '.spec.containers[0].securityContext = { privileged: true }'
refuse "the VM's network" "$restricted" send "$web" '.spec.hostNetwork = true'
refuse "the VM's processes" "$restricted" send "$web" '.spec.hostPID = true'
refuse "a port of the VM" "$restricted" send "$web" '.spec.containers[0].ports = [{ containerPort: 80, hostPort: 80 }]'
refuse "a folder of the VM" "$restricted" send "$web" '.spec.volumes = [{ name: "v", hostPath: { path: "/data" } }]'
refuse "root" "$restricted" send "$web" '.spec.securityContext = { runAsUser: 0, seccompProfile: { type: "RuntimeDefault" } }'

image="only run its own images"
refuse "an image without digest" "$image" send "$web" '.spec.containers[0].image = "example.com/shop/web:1.0"'
refuse "an image with tag and digest" "$image" send "$web" '.spec.containers[0].image |= sub("@"; ":1.0@")'
refuse "an unknown image" "$image" send "$web" '.spec.containers[0].image |= sub("web"; "other")'
refuse "an image whose name only starts alike" "$image" send "$web" '.spec.containers[0].image |= sub("web"; "web-evil")'
refuse "an unknown image in an init container" "$image" \
  send "$web" '.spec.initContainers = [.spec.containers[0] | .name = "init" | .image |= sub("web"; "other")]'
refuse "another version of an image that is not ours" "$image" \
  send "$web" ".spec.containers[0].image = \"example.com/vendor/proxy@$other_digest\""
refuse "another version of the check page" "$image" \
  send "$check_page" ".spec.containers[0].image |= sub(\"@.*\"; \"@$other_digest\")"

account="do not list the service account"
refuse "the default service account" "$account default" send "$web" 'del(.spec.serviceAccountName)'
refuse "the account that copies secrets" "$account secret-sync" send "$web" '.spec.serviceAccountName = "secret-sync"'

label="must be the name of the service account"
refuse "the label of another app" "$label" send "$web" '.metadata.labels["platform.sankrav.com/app"] = "migration"'
refuse "no label" "$label" send "$web" 'del(.metadata.labels)'

secret="may not use one of the secrets"
refuse "another app's secret as variable" "$secret" send "$web" \
  '.spec.containers[0].env = [{ name: "A", valueFrom: { secretKeyRef: { name: "other", key: "k" } } }]'
refuse "another app's secret as all variables" "$secret" send "$web" '.spec.containers[0].envFrom = [{ secretRef: { name: "other" } }]'
refuse "another app's secret as file" "$secret" send "$web" '.spec.volumes = [{ name: "v", secret: { secretName: "other" } }]'
refuse "another app's secret among other files" "$secret" send "$web" \
  '.spec.volumes = [{ name: "v", projected: { sources: [{ secret: { name: "other" } }] } }]'
refuse "another app's secret for downloads" "$secret" send "$web" '.spec.imagePullSecrets = [{ name: "other" }]'

volume="may not use one of the volumes"
refuse "another app's volume" "$volume" send "$web" '.spec.volumes = [{ name: "v", persistentVolumeClaim: { claimName: "other" } }]'
refuse "a storage driver" "$volume" send "$web" '.spec.volumes = [{ name: "v", csi: { driver: "example.com" } }]'

token="tokens for Azure only"
refuse "the automatic cluster token" "$token" send "$web" 'del(.spec.automountServiceAccountToken)'
refuse "a token for another audience" "$token" send "$web" \
  '.spec.volumes = [{ name: "v", projected: { sources: [{ serviceAccountToken: { audience: "other", path: "t" } }] } }]'

as_migration='.spec.serviceAccountName = "migration" | .metadata.labels["platform.sankrav.com/app"] = "migration"'
refuse "the migration account in another app" "$image" send "$web" "$as_migration"
refuse "a migration without a digest" "$image" send "$migration" '.spec.containers[0].image = "example.com/shop/migration:1.0"'
refuse "a migration with the image of another app" "$image" send "$migration" '.spec.containers[0].image |= sub("migration"; "web")'
refuse "a migration with another command" "reviewed command" send "$migration" '.spec.containers[0].command = ["sh"]'
refuse "a migration with other arguments" "reviewed command" send "$migration" '.spec.containers[0].args += ["--drop"]'
refuse "a migration with only some arguments" "reviewed command" send "$migration" '.spec.containers[0].args = ["--check"]'
refuse "a migration without arguments" "reviewed command" send "$migration" 'del(.spec.containers[0].args)'
refuse "a migration with a second container" "reviewed command" \
  send "$migration" '.spec.containers += [.spec.containers[0] | .name = "second"]'
refuse "a migration with another server" "reviewed environment" send "$migration" '.spec.containers[0].env[0].value = "evil.example.com"'
refuse "a migration with one more variable" "reviewed environment" \
  send "$migration" '.spec.containers[0].env += [{ name: "B", value: "b" }]'
refuse "a migration with a start-up hook" "start-up hooks" \
  send "$migration" '.spec.containers[0].lifecycle.postStart.exec.command = ["sh"]'
refuse "a migration with a probe" "start-up hooks" send "$migration" '.spec.containers[0].livenessProbe.exec.command = ["sh"]'
refuse "a migration in another folder" "start-up hooks" send "$migration" '.spec.containers[0].workingDir = "/tmp"'

names="may not change names or addresses"
refuse "a migration with another address for its server" "$names" \
  send "$migration" '.spec.hostAliases = [{ ip: "192.0.2.1", hostnames: ["db.example.com"] }]'
refuse "a migration with other DNS servers" "$names" \
  send "$migration" '.spec += { dnsPolicy: "None", dnsConfig: { nameservers: ["192.0.2.1"] } }'
refuse "a migration with the VM's DNS" "$names" send "$migration" '.spec.dnsPolicy = "Default"'
refuse "a migration with a DNS search list" "$names" send "$migration" '.spec.dnsConfig = { searches: ["evil.example.com"] }'
refuse "a migration with variables from Services" "$names" send "$migration" 'del(.spec.enableServiceLinks)'
refuse "a migration with a host name" "$names" send "$migration" '.spec.hostname = "other"'
refuse "a migration with an overridden host name" "$names" send "$migration" '.spec.hostnameOverride = "other"'
refuse "a migration with a subdomain" "$names" send "$migration" '.spec.subdomain = "other"'

files="must have only the Azure token"
refuse "a migration without a token" "$files" send "$migration" 'del(.spec.volumes, .spec.containers[0].volumeMounts)'
refuse "a migration that does not open its token" "$files" send "$migration" 'del(.spec.containers[0].volumeMounts)'
refuse "a migration with its token elsewhere" "$files" send "$migration" '.spec.containers[0].volumeMounts[0].mountPath = "/app"'
refuse "a migration with a writable token folder" "$files" send "$migration" '.spec.containers[0].volumeMounts[0].readOnly = false'
refuse "a migration with part of the token folder" "$files" send "$migration" '.spec.containers[0].volumeMounts[0].subPath = "token"'
refuse "a migration with another token name" "$files" \
  send "$migration" '.spec.volumes[0].projected.sources[0].serviceAccountToken.path = "other"'
refuse "a migration with a longer token" "$files" \
  send "$migration" '.spec.volumes[0].projected.sources[0].serviceAccountToken.expirationSeconds = 86400'
refuse "a migration with more files beside its token" "$files" \
  send "$migration" '.spec.volumes[0].projected.sources += [{ configMap: { name: "c" } }]'
refuse "a migration with a second folder" "$files" send "$migration" '.spec.volumes += [{ name: "v", emptyDir: {} }]'
refuse "a migration with an empty folder over its files" "$files" \
  send "$migration" '.spec.volumes += [{ name: "v", emptyDir: {} }]
    | .spec.containers[0].volumeMounts += [{ name: "v", mountPath: "/app" }]'

shop_rules() {
  kube patch apprules/apps --namespace shop --dry-run=server --type json --patch "$1"
}
one_image='needs one image.'
refuse "migration rules with a second image" "$one_image" \
  shop_rules '[{ "op": "add", "path": "/spec/apps/migration/images/-", "value": "example.com/shop/web" }]'

refuse "a namespace without rules" "no params found" send "$web" '.metadata.namespace = "default"'
refuse "a namespace without the restricted label" "does not have the label" send "$web" '.metadata.namespace = "unlabelled"'

kube create --filename - <<< "$web"
refuse "another image in a running pod" "$image" kube set image pod/web --namespace shop "main=example.com/other@$digest"
refuse "an extra container in a running pod" "cannot be added" \
  kube debug pod/web --namespace shop --image "example.com/shop/web@$digest" --profile restricted
refuse "another app label on a running pod" "$label" \
  kube label pod/web --namespace shop --overwrite platform.sankrav.com/app=migration
refuse "a running pod without its app label" "$label" kube label pod/web --namespace shop platform.sankrav.com/app-
kube patch apprules/apps --namespace shop --type json --patch '[{ "op": "remove", "path": "/spec/apps/web" }]'
accept "another label on a running pod whose rules are gone" kube label pod/web --namespace shop tidy=yes

sync=(kube create token --namespace shop --as system:serviceaccount:platform:external-secrets)
accept "External Secrets as secret-sync" "${sync[@]}" secret-sync --audience api://AzureADTokenExchange
refuse "External Secrets as an app" "only use the service account secret-sync" "${sync[@]}" web --audience api://AzureADTokenExchange
refuse "External Secrets with a cluster token" "only use the service account secret-sync" "${sync[@]}" secret-sync

# Asks for a Secret of the given type, as External Secrets unless another user is named.
secret_of_type() {
  local type=$1 user=${2:-system:serviceaccount:platform:external-secrets}
  jq -n --arg type "$type" '{
    apiVersion: "v1", kind: "Secret", type: $type,
    metadata: { name: "test", namespace: "shop", annotations: { "kubernetes.io/service-account.name": "web" } }
  }' | kube create --dry-run=server --as "$user" --as-group system:masters --filename -
}
login="Secrets that contain a cluster login"
accept "External Secrets with an ordinary Secret" secret_of_type Opaque
refuse "External Secrets with a login Secret" "$login" secret_of_type kubernetes.io/service-account-token
refuse "the owner with a login Secret" "$login" secret_of_type kubernetes.io/service-account-token owner
refuse "a Secret that lets a machine join" "$login" secret_of_type bootstrap.kubernetes.io/token

exit "$failed"
