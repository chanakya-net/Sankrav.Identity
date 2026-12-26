#!/bin/bash
# Releases an invented product in a throwaway k3s with release-lib.sh, and checks what runs after each step. Also needs helm and envsubst.
# shellcheck disable=SC2329 # refuse and accept call the functions that shellcheck thinks are unused.
set -euo pipefail
cd "$(dirname "$0")/.."
cluster_dir=$PWD

# shellcheck source=SCRIPTDIR/lib.sh
source tests/lib.sh
dir=$(mktemp -d)
trap 'docker rm --force --volumes "$cluster" > /dev/null; rm -rf "$dir"' EXIT

# cert-manager and External Secrets are not installed here, so their objects are left out.
kube apply --filename - < services/namespaces.yaml
kube apply --filename - < rules/app-rules-definition.yaml
retry kube wait customresourcedefinition/apprules.platform.sankrav.com --for=condition=Established
kube apply --filename - < rules/pods.yaml
kube apply --filename - < rules/clean-up.yaml
helm template store product --values tests/product-store.yaml --set-string "name=store,tenantId=test" |
  yq 'select(.kind != "Certificate" and .kind != "SecretStore" and .kind != "ExternalSecret")' | kube apply --filename -
helm template migration-store migration --values tests/migration-store.yaml \
  --set-string "product=store,tenantId=test,githubUser=github:1:dev-k3s" | kube apply --filename -

# The product's repository, with a script like those of the real products. Everything it does, it does as the product's workflow.
mkdir "$dir/bin" "$dir/store"
cat > "$dir/bin/kubectl" << EOF
#!/bin/bash
exec docker exec --interactive $cluster kubectl --as github:1:dev-k3s "\$@"
EOF
chmod +x "$dir/bin/kubectl"
cat > "$dir/store/web.yaml" << 'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 1
  revisionHistoryLimit: 2
  selector:
    matchLabels:
      platform.sankrav.com/app: web
  template:
    metadata:
      labels:
        platform.sankrav.com/app: web
    spec:
      serviceAccountName: web
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: 0
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: main
          image: ${WEB_IMAGE}
          env:
            - { name: COLOUR, value: "${COLOUR}" }
          readinessProbe:
            exec:
              command: [sh, -c, 'test "$COLOUR" != broken']
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
EOF
# shellcheck disable=SC2016 # release-lib.sh fills in the name.
sed -e 's/: web$/: worker/' -e 's/WEB_IMAGE/WORKER_IMAGE/' -e 's/replicas: 1/replicas: ${WORKERS}/' "$dir/store/web.yaml" \
  > "$dir/store/worker.yaml"
cat > "$dir/store/nightly.yaml" << 'EOF'
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
spec:
  schedule: "0 0 1 1 *"
  suspend: true
  jobTemplate:
    spec:
      ttlSecondsAfterFinished: 3600
      template:
        metadata:
          labels:
            platform.sankrav.com/app: nightly
        spec:
          restartPolicy: Never
          containers:
            - name: main
              image: ${WEB_IMAGE}
              env:
                - { name: COLOUR, value: "${COLOUR}" }
EOF
cat > "$dir/store/release.sh" << EOF
#!/bin/bash
set -euo pipefail
source "$cluster_dir/release-lib.sh"
namespace=store
all_apps=(web worker)
only_if_running=(worker)
settings='\$COLOUR \$WORKERS \$WEB_IMAGE \$WORKER_IMAGE'
dir=\$(mktemp -d)
trap 'rm -rf "\$dir"' EXIT
also=(nightly)
kind_of() { if [[ \$1 == nightly ]]; then echo cronjob; else echo deployment; fi; }
answers() {
  # The run breaks off here, as if GitHub stopped the machine.
  if [[ -e "$dir/cut" ]]; then kill -KILL \$\$; fi
  [[ ! -e "$dir/silent" ]]
}
"\$@"
EOF
chmod +x "$dir/store/release.sh"
cd "$dir/store"
git init --quiet --initial-branch main
git config user.name test
git config user.email test@example.com
declare -A commits
for number in {0..6}; do
  git commit --quiet --allow-empty --message "Version $number"
  commits[$number]=$(git rev-parse HEAD)
done

readonly nginx=docker.io/nginxinc/nginx-unprivileged@sha256
readonly old=$nginx:65e3e85dbaed8ba248841d9d58a899b6197106c23cb0ff1a132b7bfe0547e4c0   # 1.27
readonly one=$nginx:7377697a821c131a924a7105fafbe7414db4e9fcc77a6f08f776f33f141ec3f8   # 1.28
readonly two=$nginx:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6   # 1.29

# Runs the product's script: store COMMAND, with the settings that the workflow gives it.
export PAUSE=1 START_TIMEOUT=90s RECORD_FILE="$dir/record.json" WORKERS=1
store() {
  PATH="$dir/bin:$PATH" ./release.sh "$@"
}
# Releases a version: number, image, colour and, if it differs, the image for the database.
release() {
  COMMIT=${commits[$1]} COLOUR=$3 IMAGES=$(jq -n --arg app "$2" --arg migrate "${4:-$2}" '{ web: $app, worker: $app, $migrate }') \
    VERSION=$(jq -cn --arg commit "${commits[$1]}" --arg title "Version $1" '{ $commit, $title, date: "" }') store release
}
runs() {
  local app=$1 image=$2 colour=$3 found
  found=$(kube get deployment "$app" --namespace store --output json |
    jq -r '.spec.template.spec.containers[0] | "\(.image) \(.env[0].value)"')
  echo "$app runs $found"
  [[ $found == "$image $colour" ]] && kube rollout status "deployment/$app" --namespace store --timeout=1m
}
nightly() {
  local found
  found=$(kube get cronjob nightly --namespace store --output json |
    jq -r '.spec.jobTemplate.spec.template.spec.containers[0].env[0].value')
  echo "nightly has $found"
  [[ $found == "$1" ]]
}
saved() {
  local found
  found=$(jq -r '"\(.current.title // "none"), \(.previous.title // "none")"' "$RECORD_FILE")
  echo "Saved: $found"
  [[ $found == "$1" ]]
}
does_not_run() {
  [[ -z $(kube get deployment "$1" --namespace store --ignore-not-found --output name) ]]
}

# What the earlier way of releasing left behind.
COLOUR=grey WEB_IMAGE=$one envsubst < web.yaml | kube apply --namespace store --filename -
kube annotate namespace store "platform.sankrav.com/migrated=${commits[1]}"

echo
refuse "a start without a saved version" "No version is saved" store start
refuse "a rollback without a saved version" "No earlier version is saved" store roll_back
refuse "a version that is older than the database" "which are not part of this version" release 0 "$one" red
accept "the first release with a record" release 2 "$two" red
accept "its image and settings" runs web "$two" red
accept "no Worker that did not run before" does_not_run worker
accept "its job of the night" nightly red
accept "both versions in the record" saved "Version 2, The version from before the first release with a record"
EXPECTED='{"commit":"other"}' refuse "a rollback to another version than the approved one" "not the one that was approved" store roll_back
accept "a rollback" store roll_back
accept "the image and settings from before" runs web "$one" grey
refuse "the job that the earlier version did not have" "not found" kube get cronjob nightly --namespace store
refuse "a second rollback" "No earlier version is saved" store roll_back
refuse "an older version after a rollback, because the database stayed" "which are not part of this version" release 1 "$one" red

accept "the same version again" release 2 "$two" red
accept "Worker's start" store start_only worker
accept "Worker with the version that runs" runs worker "$two" red
accept "a release with Worker" release 3 "$one" blue
accept "the new Worker" runs worker "$one" blue
accept "the same version once more" release 3 "$one" blue
accept "a previous version that is still the older one" saved "Version 3, Version 2"

refuse "a version whose database update fails" "The apps were not changed" release 3 "$two" green "$old"
accept "the same apps as before" runs web "$one" blue
WORKERS=-1 refuse "a version that the cluster refuses in part" "The cluster refused the new version. Going back" release 3 "$two" green
accept "the app that it had accepted" runs web "$one" blue
START_TIMEOUT=15s refuse "a version that does not start" "web did not start. Going back" release 3 "$two" broken
accept "the app from before it" runs web "$one" blue
accept "its Worker" runs worker "$one" blue
touch "$dir/silent"
refuse "a version that does not answer" "do not answer as expected. Going back" release 3 "$two" green
refuse "a rollback that does not answer" "do not answer as expected. Going back" store roll_back
rm "$dir/silent"
accept "the app from before both" runs web "$one" blue
accept "its job of the night too" nightly blue
accept "an unchanged record" saved "Version 3, Version 2"

touch "$dir/cut"
refuse "a release that breaks off" . release 3 "$two" green
rm "$dir/cut"
accept "the new app, because nobody put the old one back" runs web "$two" green
refuse "a start while versions are mixed" "did not finish" store start
EXPECTED="$(jq -c .previous "$RECORD_FILE")" refuse "a rollback past the version before it" "not the one that was approved" store roll_back
EXPECTED="$(jq -c .current "$RECORD_FILE")" accept "a rollback after it" store roll_back
accept "the version from right before it" runs web "$one" blue
accept "the older version, still saved" saved "Version 3, Version 2"
touch "$dir/cut"
refuse "a rollback that breaks off" . store roll_back
rm "$dir/cut"
accept "the same rollback again" store roll_back
accept "the version that it meant" runs web "$two" red
accept "no other version after it" saved "Version 2, none"
accept "a release after it" release 3 "$one" blue
accept "other images of the same commit" release 3 "$two" green
# shellcheck disable=SC2016 # jq gets the image.
accept "the images from right before" jq -e --arg image "$one" '.previous.images.web == $image' "$RECORD_FILE"
accept "a rollback to them" store roll_back
accept "these images" runs web "$one" blue
accept "a release of Version 2's successor" release 3 "$two" red
accept "a rollback for the next steps" store roll_back

accept "a stop" store stop worker web
accept "a start after it" store start
accept "the version that ran last" runs web "$one" blue
accept "Worker still stopped" does_not_run worker
accept "a release while Worker is stopped" release 3 "$two" red
accept "Worker still stopped after it" does_not_run worker
accept "Worker's start with that version" store start_only worker
accept "the earlier Worker" runs worker "$two" red

# The database may have the changes of Version 4 now, and only has to work with the version that runs.
START_TIMEOUT=15s refuse "a newer version that does not start" "web did not start. Going back" release 4 "$one" broken
accept "the version from before it" runs web "$two" red
refuse "a rollback to the version two steps back" "No earlier version is saved" store roll_back
refuse "the older version on the newer database" "which are not part of this version" release 3 "$two" red

released_database() {
  [[ $(kube get configmap release --namespace store --output 'jsonpath={.data.database}') == "${commits[$1]}" ]]
}
start_slow_job() {
  kube create job "$1" --namespace store-ops --from cronjob/slow --dry-run=client --output json |
    jq --arg image "$one" '.spec.template.spec.containers[0].image = $image' | kube create --filename -
}
active_pods() {
  [[ $(kube get pods --namespace store-ops --field-selector status.phase!=Succeeded,status.phase!=Failed --output name | wc -l) == "$1" ]]
}
start_slow_job first
retry active_pods 1
refuse "a release while something else works on the database" "Another job still works" release 5 "$one" blue
accept "the database's commit, which is unchanged" released_database 4
accept "the unchanged app" runs web "$two" red
start_slow_job second
sleep 5
accept "only one pod for two jobs at the same moment" active_pods 1
kube delete job first second --namespace store-ops --cascade=foreground

# A new cluster, whose first release breaks off.
store stop worker web
kube delete cronjob/nightly configmap/release --namespace store
touch "$dir/cut"
refuse "a first release that breaks off" . release 4 "$two" green
rm "$dir/cut"
refuse "a rollback without any earlier version" "No earlier version is saved" store roll_back
accept "the first release again" release 4 "$one" blue
accept "no broken version as the earlier one" saved "Version 4, none"

touch "$dir/cut"
refuse "another release that breaks off" . release 5 "$two" green
rm "$dir/cut"
accept "a newer release after it" release 6 "$two" red
accept "no version from before the one that broke off" saved "Version 6, none"

# A version that has no job of the night, for example the one from before the first record.
kube get configmap release --namespace store --output json | jq 'del(.data["current.nightly"])' | kube replace --filename -
accept "a stop of all" store stop web
accept "a start without the job that this version does not have" store start
accept "its app" runs web "$two" red

exit "$failed"
