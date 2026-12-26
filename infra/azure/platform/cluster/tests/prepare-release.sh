#!/bin/bash
# Checks what prepare-release.sh chooses and shows. A stand-in for "gh" plays GitHub, and a small repository plays main.
set -euo pipefail
cd "$(dirname "$0")/.."
source_dir=$PWD
failed=0
digest=sha256:$(printf '0%.0s' {1..64})

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/bin" "$dir/main" "$dir/answers"
export ANSWERS="$dir/answers"
cat > "$dir/bin/gh" << 'EOF'
#!/bin/bash
case "$1 $2" in
  "api "*name=image-digests-*) if [[ $2 == *"/runs/$(cat "$ANSWERS/without-images")/"* ]]; then echo 0; else echo 1; fi ;;
  "api "*artifacts*) cat "$ANSWERS/artifacts.json" ;;
  "api "*build.yml/runs*head_sha=*)
    sha=${2#*head_sha=}
    jq --arg sha "${sha%%&*}" '.workflow_runs |= map(select(.head_sha == $sha and .conclusion == "success"))' "$ANSWERS/runs.json" ;;
  "api "*build.yml/runs*)
    if [[ -e $ANSWERS/late ]]; then
      rm "$ANSWERS/late"
      jq '.workflow_runs |= .[:1]' "$ANSWERS/runs.json"
    else
      cat "$ANSWERS/runs.json"
    fi ;;
  "api "*release-k3s.yml/runs*) cat "$ANSWERS/releases.json" ;;
  "api "*/actions/runs/*/jobs) cat "$ANSWERS/jobs.json" ;;
  "api "*/actions/runs/99) echo .github/workflows/release-k3s.yml ;;
  "api "*/actions/runs/98) echo .github/workflows/other.yml ;;
  # The first question about a build that still runs says so, and the next one gives its end.
  "api "*/actions/runs/*)
    id=${2##*/}
    if [[ -e $ANSWERS/running ]]; then
      rm "$ANSWERS/running"
      echo "in_progress null"
    else
      jq -r --argjson id "$id" '.workflow_runs[] | select(.id == $id) | "completed \(.conclusion)"' "$ANSWERS/runs.json"
    fi ;;
  "run download")
    while [[ $1 != --dir ]]; do
      if [[ $1 == --name ]]; then name=$2; fi
      shift
    done
    mkdir -p "$2"
    if [[ $name == release-record ]]; then cp "$ANSWERS/record.json" "$2/release-record.json"
    else cp "$ANSWERS/images.json" "$2/images.tfvars.json"; fi ;;
  *) echo "Unexpected: gh $*" >&2; exit 1 ;;
esac
EOF
chmod +x "$dir/bin/gh"
export PATH="$dir/bin:$PATH" PAUSE=0

cd "$dir/main"
git init --quiet --initial-branch main
git config user.name test
git config user.email test@example.com
mkdir deploy
cp "$source_dir/prepare-release.sh" "$source_dir/find-images.sh" deploy/
git add .
export GIT_COMMITTER_DATE="2026-12-20T10:00:00Z" GIT_AUTHOR_DATE="2026-12-20T10:00:00Z"
git commit --quiet --message "First version (#1)"
first=$(git rev-parse HEAD)
git commit --quiet --allow-empty --message "Merge pull request #2 from owner/branch" --message "Add <b>colours</b>"
second=$(git rev-parse HEAD)
git commit --quiet --allow-empty --message "Repair the \`door\` (#3)"
third=$(git rev-parse HEAD)

jq -n --arg digest "$digest" '{ initial_images: { web: "ghcr.io/chanakya-net/app.shop/web@\($digest)" } }' > "$ANSWERS/images.json"
builds() {
  jq -n --argjson builds "$1" '{ workflow_runs: [$builds[] | {
    id: .[0], run_number: .[0], head_sha: .[1], conclusion: .[2], path: ".github/workflows/build.yml", event: "push", head_branch: "main",
    repository: { full_name: "owner/App.Shop" }, head_repository: { full_name: "owner/App.Shop" }
  }] }' > "$ANSWERS/runs.json"
}
artifact() {
  jq -n --argjson run "$1" --argjson fork "$2" '{ artifacts: [{ expired: false, created_at: "2026-12-20", workflow_run: {
    id: $run, head_branch: "main", repository_id: 1, head_repository_id: (if $fork then 2 else 1 end) } }] }' > "$ANSWERS/artifacts.json"
}
version() {
  jq -cn --arg commit "$1" --arg title "$2" '{ $commit, $title, date: "19 Dec 2026" }'
}
record() {
  jq -n --argjson current "$1" --argjson previous "$2" --argjson unfinished "${3:-null}" '{ $current, $previous, $unfinished }' \
    > "$ANSWERS/record.json"
  artifact 99 false
}

# Runs it and keeps the summary, the outputs and the messages together.
prepare() {
  : > "$dir/summary"
  : > "$dir/output"
  status=0
  messages=$(GITHUB_REPOSITORY=owner/App.Shop GITHUB_SHA=$2 GITHUB_OUTPUT="$dir/output" GITHUB_STEP_SUMMARY="$dir/summary" \
    deploy/prepare-release.sh "$1" 2>&1) || status=$?
  everything="$status $messages $(cat "$dir/summary" "$dir/output")"
}
expect() {
  local title=$1 text
  shift
  for text in "$@"; do
    if [[ $text == !* ]]; then
      [[ $everything != *"${text:1}"* ]] && continue
    elif [[ $everything == *"$text"* ]]; then
      continue
    fi
    failed=1
    printf 'FAILED  %s: "%s"\n%s\n' "$title" "$text" "$everything"
    return
  done
  echo "ok      $title"
}
output() {
  sed -n "s/^$1=//p" "$dir/output" | base64 --decode
}

echo '{ "artifacts": [] }' > "$ANSWERS/artifacts.json"
echo none > "$ANSWERS/without-images"
echo '{ "workflow_runs": [] }' > "$ANSWERS/releases.json"
builds "[[1, \"$first\", \"success\"], [2, \"$second\", \"success\"], [3, \"$third\", \"success\"]]"
prepare release "$third"
expect "the first release, without a record" "0 " "commit=$third" "not recorded yet" "Repair the door (#3)" "20 Dec 2026" "!What is new"
expect "the images of that build" "app.shop/web@$digest"
[[ $(output version | jq -r .commit) == "$third" && $(output images | jq -r .web) == *"$digest" ]] ||
  { failed=1; echo "FAILED  the outputs for the release"; }

record "$(version "$first" "First version (#1)")" null
prepare release "$third"
expect "what is new since the last release" "Runs now: **First version (#1)**, 19 Dec 2026" "What is new" \
  "- Repair the door (#3)" "- Add bcolours/b (#2)" "!- First version"
prepare release "$second"
expect "nothing that was merged after the start" "commit=$second" "!#3"

echo 3 > "$ANSWERS/without-images"
prepare release "$third"
expect "the build before one that published no images" "0 " "commit=$second" "has no images of its own"
echo none > "$ANSWERS/without-images"

builds "[[1, \"$first\", \"success\"], [2, \"$second\", \"success\"]]"
prepare release "$third"
expect "the last build if the newest change has none" "0 " "commit=$second" "has no images of its own"
touch "$ANSWERS/running"
prepare release "$second"
expect "waiting for a build that still runs" "0 " "Waiting for it" "commit=$second"
builds "[[1, \"$first\", \"success\"], [2, \"$second\", \"failure\"]]"
prepare release "$second"
expect "refused: a newest build that failed, instead of an older one" "1 " "did not succeed" "!commit="
builds "[[2, \"$second\", \"cancelled\"]]"
prepare release "$second"
expect "refused: a cancelled build" "1 " "did not succeed" "!commit="
builds "[]"
prepare release "$second"
expect "refused: main without a build" "1 " "Main has no build with images" "!commit="
# The build appears while it waits: "gh" lists it from the second question on.
GIT_COMMITTER_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) git commit --quiet --allow-empty --message "New change (#4)"
fourth=$(git rev-parse HEAD)
builds "[[3, \"$third\", \"success\"], [4, \"$fourth\", \"success\"]]"
touch "$ANSWERS/late"
prepare release "$fourth"
expect "waiting for a build that GitHub does not list yet" "0 " "has no build yet" "commit=$fourth"

builds "[[3, \"$third\", \"success\"]]"
record "$(version "$third" "Repair the door (#3)" | jq -c --slurpfile build "$ANSWERS/images.json" '.images = $build[0].initial_images')" \
  "$(version "$first" "First version (#1)")"
prepare release "$third"
expect "the version that runs already" "This version runs already" "!What is new"
record "$(version "$third" "Repair the door (#3)")" "$(version "$first" "First version (#1)")"
prepare release "$third"
expect "the same commit with other images" "were built again" "!This version runs already"
prepare build "$third"
expect "the newest build for something else" "Uses the newest build" "commit=$third" "!Updates the database"
prepare roll-back "$third"
expect "both versions of a rollback" "Runs now: **Repair the door (#3)**" "Will run again: **First version (#1)**" "What goes away" \
  "- Add bcolours/b (#2)" "The database stays as it is" "!commit="
[[ $(output expected | jq -r .commit) == "$first" ]] || { failed=1; echo "FAILED  the version that the approval names"; }
record "$(version "$first" "First version (#1)")" null "$(version "$second" "Broken off (#2)")"
prepare roll-back "$third"
expect "a rollback after a release that broke off" "0 " "at least in part: **Broken off (#2)**" "Will run again: **First version (#1)**" \
  "- Add bcolours/b (#2)"
[[ $(output expected | jq -r .commit) == "$first" ]] || { failed=1; echo "FAILED  the version before the one that broke off"; }
prepare release "$third"
expect "a release after one that broke off" "Runs now: **First version (#1)**" "at least in part: **Broken off (#2)**" "Will run: **Repair" \
  "no earlier version to roll back to"
record "$(version "$first" "First version (#1)")" null "$(version "$third" "Repair the door (#3)")"
prepare release "$third"
expect "the same release again after it broke off" "Runs now: **First version (#1)**" "!no earlier version to roll back to"
record null null "$(version "$third" "Repair the door (#3)")"
prepare release "$third"
expect "the very first release again after it broke off" "Runs now: no complete version" "no earlier version to roll back to" "!it is saved first"
record "$(version "$first" "First version (#1)")" null
prepare roll-back "$third"
expect "refused: a second rollback" "1 " "No earlier version is saved" "!expected="

# A later run changed the cluster, but the machine was gone before it could leave a record.
echo '{ "workflow_runs": [{ "id": 100, "conclusion": "cancelled" }] }' > "$ANSWERS/releases.json"
later() {
  jq -n --argjson steps "$1" '{ jobs: [{ name: "Change Shop after approval", completed_at: "2026-12-21T00:00:00Z", $steps }] }' \
    > "$ANSWERS/jobs.json"
}
later '[{ "name": "Change the apps", "conclusion": "cancelled" }]'
prepare roll-back "$third"
expect "a rollback although the record is out of date" "0 " "the cluster saved before the last release"
prepare release "$third"
expect "a release although the record is out of date" "0 " "not known here, because the last run broke off"
later '[]'
prepare roll-back "$third"
expect "refused: a second rollback after a run that nobody approved" "1 " "No earlier version is saved"
echo '{ "workflow_runs": [] }' > "$ANSWERS/releases.json"

echo '{ "artifacts": [] }' > "$ANSWERS/artifacts.json"
prepare roll-back "$third"
expect "a rollback whose record GitHub deleted" "0 " "the cluster saved before the last release"
[[ -z $(output expected) ]] || { failed=1; echo "FAILED  no expected version without a record"; }

record "$(version "$first" "Invented")" null
artifact 99 true
prepare release "$third"
expect "refused: a record from a fork" "not recorded yet" "!Invented"
artifact 98 false
prepare release "$third"
expect "refused: a record of another workflow" "not recorded yet" "!Invented"
exit "$failed"
