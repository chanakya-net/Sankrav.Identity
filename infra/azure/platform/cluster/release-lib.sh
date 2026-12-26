# shellcheck shell=bash disable=SC2153,SC2154 # The script that loads this file, or the workflow, sets the names that are missing here.
# What the release.sh of every product has in common: updating the database, starting a version, remembering it and going back to it.
# This is the original. Retail, Garage and Messages have a copy in deploy/k3s, so correct a mistake in every copy.
#
# The script that loads this file sets:
#   namespace        the product
#   all_apps         its apps, in the order in which they start
#   only_if_running  those of them that a release never starts by itself
#   also             other things that belong to a version but do not run all the time, such as a CronJob. See kind_of
#   settings         the names that are filled in, such as '$AZURE_TENANT_ID $API_IMAGE'
#   dir              an empty folder
#   answers          a function that asks the product's pages. Its arguments are the apps that changed
#
# The ConfigMap "release" remembers two versions with the exact settings of their apps, so going back needs nothing from GitHub:
#   current, previous           the version as JSON, with its commit, title, date and images
#   current.APP, previous.APP   what was applied for this app
#   unfinished                  a version that may run in part, because a release or rollback is under way or broke off. The current
#                               version is then the one to go back to
#   database                    the newest commit that may have changed the database
#   database.image              the image that updated it, if that succeeded

only_if_running=()
also=()

kube() {
  kubectl --namespace "$namespace" "$@"
}

contains() {
  local wanted=$1 item
  shift
  for item in "$@"; do
    [[ $item != "$wanted" ]] || return 0
  done
  return 1
}

# Loading scripts change this if something in "also" is no Deployment.
kind_of() {
  echo deployment
}

# Prints the name if it is on the cluster.
exists() {
  kube get "$(kind_of "$1")" "$1" --ignore-not-found --output name
}

no_pods_left() {
  local app=$1 left
  kube wait pod --selector "platform.sankrav.com/app=$app" --for=delete --timeout=3m &&
    left=$(kube get pods --selector "platform.sankrav.com/app=$app" --output name) &&
    [[ -z $left ]]
}

remove() {
  kube delete "$(kind_of "$1")" "$1" --ignore-not-found --cascade=foreground --timeout=3m && no_pods_left "$1"
}

stop() {
  local app
  for app in "$@"; do
    if ! remove "$app"; then
      echo "$app may still run. Look at its pods before you go on." >&2
      return 1
    fi
    echo "$app is gone."
  done
}

# --- The record of versions

# Every run leaves the versions without their settings in RECORD_FILE. The workflow keeps it, to show them before the next approval.
note_versions() {
  if [[ -n ${RECORD_FILE:-} ]]; then
    jq '{ current, previous, unfinished } | map_values(. // "null" | fromjson)' <<< "$1" > "$RECORD_FILE"
  fi
}

read_record() {
  local found
  found=$(kube get configmap release --ignore-not-found --output json) || return 1
  [[ -n $found ]] || found='{}'
  found=$(jq -c '.data // {}' <<< "$found") || return 1
  note_versions "$found" || return 1
  echo "$found"
}

write_record() {
  local record=$1
  for _ in 1 2 3; do
    if jq '{ apiVersion: "v1", kind: "ConfigMap", metadata: { name: "release" }, data: . }' <<< "$record" |
      kube apply --server-side --force-conflicts --field-manager=release --filename - > /dev/null; then
      note_versions "$record"
      return
    fi
    sleep "${PAUSE:-5}"
  done
  echo "The cluster did not save the record of the versions." >&2
  return 1
}

# The version before the current one takes its place. What was current may still run, until the change is done.
with_previous_version() {
  jq -c '.current as $left | with_entries(select(.key | test("^current(\\.|$)") | not) | .key |= sub("^previous"; "current"))
    | .unfinished = $left' <<< "$1"
}

title_of() {
  jq -r --arg version "$2" '.[$version] | fromjson | .title' <<< "$1"
}

# What runs under this name now, without what the cluster added.
live_settings() {
  local live
  live=$(kube get "$(kind_of "$1")" "$1" --ignore-not-found --output json) || return 1
  [[ -z $live ]] || jq -c '["deployment.kubernetes.io/revision", "kubectl.kubernetes.io/last-applied-configuration"] as $added
    | { apiVersion, kind, spec, metadata: (.metadata
      | { name, labels: (.labels // {}), annotations: (.annotations // {} | with_entries(select(.key | IN($added[]) | not))) }) }
    | walk(if type == "object" and has("creationTimestamp") then del(.creationTimestamp) else . end)' <<< "$live"
}

# Before the first release that keeps a record, nothing says what runs. So this saves what the cluster itself shows. A first release that
# broke off leaves no version to save.
with_running_version() {
  local record=$1 app live
  if ! jq -e 'has("current") or has("unfinished")' <<< "$record" > /dev/null; then
    for app in "${all_apps[@]}" "${also[@]}"; do
      live=$(live_settings "$app") || return 1
      [[ -n $live ]] || continue
      record=$(jq -c --arg app "$app" --arg live "$live" '.["current.\($app)"] = $live
        | .current = ({ commit: "", title: "The version from before the first release with a record", date: "" } | tojson)' \
        <<< "$record") || return 1
    done
  fi
  echo "$record"
}

# The version that ran becomes the previous one. Releasing the same images of the same commit again keeps the older one.
with_new_version() {
  local record app
  record=$(jq -c --arg version "$2" '
    if has("current") and (.current | fromjson | [.commit, .images]) != ($version | fromjson | [.commit, .images])
    then with_entries(select(.key | test("^previous(\\.|$)") | not) | .key |= sub("^current"; "previous"))
    else with_entries(select(.key | test("^current(\\.|$)") | not)) end
    | .current = $version | del(.unfinished)' <<< "$1") || return 1
  for app in "${all_apps[@]}" "${also[@]}"; do
    record=$(jq -c --arg app "$app" --rawfile settings "$dir/$app.yaml" '.["current.\($app)"] = $settings' <<< "$record") || return 1
  done
  echo "$record"
}

# Writes the saved settings of the current or previous version into $dir and lists what it wrote in "saved".
load_version() {
  local record=$1 version=$2 names app
  names=$(jq -r --arg version "$version." 'keys[] | select(startswith($version)) | ltrimstr($version)' <<< "$record") || return 1
  mapfile -t saved <<< "$names"
  for app in "${saved[@]}"; do
    jq -er --arg key "$version.$app" '.[$key]' <<< "$record" > "$dir/$app.yaml" || return 1
  done
}

# --- The database

readonly ended_jobs='[.items[] | { name: .metadata.name,
  ended: any(.status.conditions[]?; .status == "True" and (.type | IN("Complete", "Failed"))) } | select(.ended)]'

# A run that was cancelled can leave a job that still works on the database.
confirm_no_job() {
  local jobs
  jobs=$(kubectl get jobs --namespace "$1-ops" --output json) || return 1
  if ! jq -e "($ended_jobs | length) == (.items | length)" <<< "$jobs" > /dev/null; then
    echo "Another job still works on the database of $1. Nothing was changed." >&2
    return 1
  fi
}

# Starts one of the operations that the platform prepared for this product, with the given image, and waits for its end. The cluster
# refuses any other command, setting or image name. Two never work at the same time: the namespace has room for one pod.
run_on_database() {
  local ops=$1-ops operation=$2 image=$3 name jobs state=""
  confirm_no_job "$1" || return 1
  jobs=$(kubectl get jobs --namespace "$ops" --output json | jq -r "$ended_jobs | .[].name") || return 1
  # No name is used twice, so this never removes a job that somebody starts at this moment.
  xargs -r <<< "$jobs" \
    kubectl delete job --namespace "$ops" --ignore-not-found --cascade=foreground --timeout=3m || return 1
  name=$operation-$(date -u +%Y%m%d%H%M%S)-$RANDOM
  kubectl create job "$name" --namespace "$ops" --from "cronjob/$operation" --dry-run=client --output json |
    jq --arg image "$image" 'del(.metadata.ownerReferences) | .spec.template.spec.containers[0].image = $image' |
    kubectl create --namespace "$ops" --filename - > /dev/null || return 1
  # The job itself ends after 30 minutes at the latest.
  for _ in {1..400}; do
    state=$(kubectl get job "$name" --namespace "$ops" --output 'jsonpath={.status.conditions[?(@.status=="True")].type}') || state=""
    case $state in
      *Complete*) return ;;
      *Failed*) break ;;
    esac
    sleep "${PAUSE:-5}"
  done
  # This log is public, so the job's own output stays in the cluster.
  echo "The work on the database failed or did not end. As the owner, run: kubectl logs job/$name --namespace $ops" >&2
  return 1
}

# An older version must never work on a newer database, for example when somebody repeats an old run of the workflow.
confirm_not_older() {
  local record=$1 last
  last=$(jq -r '.database // empty' <<< "$record") || return 1
  if [[ -z $last ]]; then
    # Deploy Platform Dev left this mark before releases updated the database themselves.
    last=$(kube get namespace "$namespace" --output json |
      jq -r '.metadata.annotations["platform.sankrav.com/migrated"] // empty') || return 1
  fi
  if [[ -n $last ]] && ! git merge-base --is-ancestor "$last" "$COMMIT"; then
    echo "The database may already have the changes of $last, which are not part of this version. Nothing was changed." >&2
    return 1
  fi
}

# --- Starting a version

# Fills in the settings of this commit. An image that the build did not publish stops it.
render() {
  local app name reference
  while read -r name reference; do
    name=${name^^}
    export "${name//-/_}_IMAGE=$reference"
  done < <(jq -r 'to_entries[] | "\(.key) \(.value)"' <<< "$IMAGES")
  for name in $settings; do
    name=${name#$}
    if [[ $name == *_IMAGE && -z ${!name:-} ]]; then
      echo "The build published no image for $name. Nothing was changed." >&2
      return 1
    fi
  done
  for app in "${all_apps[@]}" "${also[@]}"; do
    envsubst "$settings" < "$app.yaml" > "$dir/$app.yaml" || return 1
  done
}

# Sets "apps" to those of the given apps that a release changes.
choose_apps() {
  local app running
  apps=()
  for app in "$@"; do
    contains "$app" "${all_apps[@]}" "${also[@]}" || continue
    if contains "$app" "${only_if_running[@]}"; then
      running=$(exists "$app") || return 1
      if [[ -z $running ]]; then
        echo "$app does not run, so it is left out."
        continue
      fi
    fi
    apps+=("$app")
  done
}

put_back() {
  local app incomplete=""
  for app in "$@"; do
    if [[ -z ${before[$app]} ]]; then
      remove "$app" || incomplete+=" $app"
    else
      { apply_settings <<< "${before[$app]}" && wait_until_started "$app" 6m; } || incomplete+=" $app"
    fi
  done
  if [[ -n $incomplete ]]; then
    echo "Not put back:$incomplete. Look at their pods, and then roll back." >&2
    return 1
  fi
}

apply_settings() {
  kube apply --server-side --force-conflicts --field-manager=release --filename -
}

wait_until_started() {
  [[ $(kind_of "$1") != deployment ]] || kube rollout status "deployment/$1" --timeout="$2"
}

# Starts the given apps with their settings in $dir. If one does not start or answer, the exact settings from before come back, and an
# app that was not there is removed again. It returns 1 if that worked, and 2 if a mixture may run.
deploy() {
  local app failed=""
  declare -gA before=()
  for app in "$@"; do
    before[$app]=$(live_settings "$app") || return 1
  done
  for app in "$@"; do
    printf '\n---\n'
    cat "$dir/$app.yaml"
  done | apply_settings || failed="The cluster refused the new version."
  for app in "$@"; do
    [[ -n $failed ]] || wait_until_started "$app" "${START_TIMEOUT:-6m}" || failed="$app did not start."
  done
  [[ -n $failed ]] || answers "$@" || failed="The pages of $namespace do not answer as expected."
  if [[ -n $failed ]]; then
    echo "$failed Going back to what ran before." >&2
    put_back "$@" || return 2
    return 1
  fi
}

# Changes the apps. "during" is the record for the meantime, so that a run that breaks off is not forgotten.
change_version() {
  local before_change=$1 during=$2 result=0
  shift 2
  write_record "$during" || return 1
  deploy "$@" || result=$?
  # Everything runs as before, so the change never happened.
  if [[ $result == 1 ]]; then
    write_record "$before_change" || return 1
  fi
  return "$result"
}

# --- What a release.sh offers

release() {
  local record apps image version
  : "${COMMIT:?}" "${IMAGES:?}" "${VERSION:?}"
  record=$(read_record) || return 1
  record=$(with_running_version "$record") || return 1
  confirm_not_older "$record" || return 1
  render || return 1
  choose_apps "${all_apps[@]}" || return 1
  image=$(jq -er '.migrations // .migrate' <<< "$IMAGES") || return 1
  version=$(jq -c --argjson images "$IMAGES" '. + { $images }' <<< "$VERSION") || return 1

  confirm_no_job "$namespace" || return 1

  # The commit goes into the record first, because nobody can tell later how far an update came that broke off.
  record=$(with_database_of "$COMMIT" "$record") || return 1
  write_record "$record" || return 1
  echo "Updating the database."
  if ! run_on_database "$namespace" migration "$image"; then
    echo "The apps were not changed." >&2
    return 1
  fi
  record=$(jq -c --arg image "$image" '.["database.image"] = $image' <<< "$record") || return 1

  change_version "$record" "$(jq -c --arg version "$version" '.unfinished = $version' <<< "$record")" "${apps[@]}" "${also[@]}" || return 1
  record=$(with_new_version "$record" "$version") || return 1
  write_record "$record" || return 1
  echo "Now running: $(title_of "$record" current)"
}

# A newer database only has to work with the version that runs now, so older ones are no longer saved. While another version is unfinished,
# not even the current one is certain to run.
with_database_of() {
  jq -c --arg commit "$1" 'if .database == $commit then .
    else (if has("unfinished") then "^(previous|current)(\\.|$)" else "^previous(\\.|$)" end) as $old
      | with_entries(select(.key | test($old) | not)) end
    | .database = $commit | del(.["database.image"])' <<< "$2"
}

# Puts back the images and settings from before the last release. The database stays as it is.
roll_back() {
  local record target apps surplus
  record=$(read_record) || return 1
  target=$record
  if ! jq -e 'has("unfinished")' <<< "$record" > /dev/null; then
    target=$(with_previous_version "$record") || return 1
  fi
  if ! jq -e 'has("current")' <<< "$target" > /dev/null; then
    echo "No earlier version is saved. Nothing was changed." >&2
    return 1
  fi
  if [[ -n ${EXPECTED:-} ]] &&
    ! jq -e --argjson expected "$EXPECTED" '.current | fromjson == $expected' <<< "$target" > /dev/null; then
    echo "The saved version is not the one that was approved. Nothing was changed. Start again to see the right one." >&2
    return 1
  fi
  load_version "$target" current || return 1
  choose_surplus || return 1
  choose_apps "${saved[@]}" || return 1
  change_version "$record" "$target" "${apps[@]}" || return 1
  # Apps that only the newer version had.
  stop "${surplus[@]}" || return 1
  target=$(jq -c 'del(.unfinished)' <<< "$target") || return 1
  write_record "$target" || return 1
  echo "Now running again: $(title_of "$target" current)"
}

# Sets "surplus" to what is on the cluster but not part of the loaded version.
choose_surplus() {
  local app running
  surplus=()
  for app in "${all_apps[@]}" "${also[@]}"; do
    running=$(exists "$app") || return 1
    if [[ -z $running ]] || contains "$app" "${saved[@]}"; then
      continue
    fi
    if contains "$app" "${only_if_running[@]}"; then
      echo "$app runs, but it did not when the earlier version was saved. Stop it first. Nothing was changed." >&2
      return 1
    fi
    surplus+=("$app")
  done
}

# Starts all apps of the version that ran last, for example after a stop. Those that only start on their own stay as they are.
start() {
  local record apps
  load_current || return 1
  choose_apps "${saved[@]}" || return 1
  start_loaded "${apps[@]}"
}

# Starts the given apps of the version that ran last.
start_only() {
  local record app
  load_current || return 1
  for app in "$@"; do
    if ! contains "$app" "${saved[@]}"; then
      echo "No settings of $app are saved. Use a release first. Nothing was changed." >&2
      return 1
    fi
  done
  start_loaded "$@"
}

# Sets "record", and reads the settings of the current version.
load_current() {
  record=$(read_record) || return 1
  if jq -e 'has("unfinished")' <<< "$record" > /dev/null; then
    echo "The last release or rollback did not finish. Roll back or release first. Nothing was changed." >&2
    return 1
  fi
  if ! jq -e 'has("current")' <<< "$record" > /dev/null; then
    echo "No version is saved. Use a release. Nothing was changed." >&2
    return 1
  fi
  load_version "$record" current
}

start_loaded() {
  deploy "$@" || return 1
  echo "Now running $*: $(title_of "$record" current)"
}
