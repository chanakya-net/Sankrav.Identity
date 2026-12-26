#!/bin/bash
# Finds what a release would change, and shows it before the approval. It only reads, and runs in a checkout of main with its history.
#   prepare-release.sh release     The newest build of main. It waits while that build still runs, and stops if it failed.
#   prepare-release.sh roll-back   The version from before the last release.
#   prepare-release.sh build       The newest build too, for something that is not a release of the whole product.
# This is the original. Retail, Garage and Messages have a copy in deploy/k3s, so correct a mistake in every copy.
set -euo pipefail
cd "$(dirname "$0")"
: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}" "${GITHUB_OUTPUT:?}" "${GITHUB_STEP_SUMMARY:?}"
readonly change=${1:-}
readonly product=${GITHUB_REPOSITORY##*.}

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

is_part_of() {
  git merge-base --is-ancestor "$1" "$2" 2> /dev/null
}

# The title of the pull request, whether GitHub merged or squashed it, and its date.
version_of() {
  local title date
  title=$(git log -1 --format=%s "$1")
  if [[ $title =~ ^Merge\ pull\ request\ (#[0-9]+)\  ]]; then
    title="$(git log -1 --format=%b "$1" | awk 'NF && !found { print; found = 1 }') (${BASH_REMATCH[1]})"
  fi
  date=$(TZ=UTC git log -1 --date=format-local:'%d %b %Y' --format=%cd "$1")
  jq -cn --arg commit "$1" --arg title "$title" --arg date "$date" \
    '{ $commit, title: ($title | gsub("[`<>|\\[\\]\\\\]"; "") | .[:200]), $date }'
}

show() {
  jq -r '"**\(.title)**" + (if .date == "" then "" else ", \(.date)" end)' <<< "$1"
}

# What the last run left behind: the version that runs, the one before it, and one that may run in part because a run broke off. Prints
# nothing without it, and {} if a later run changed something but could not leave its own.
last_record() {
  local artifact run path created later
  artifact=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=release-record&per_page=100" | jq -c '[.artifacts[]
    | select((.expired | not) and .workflow_run.head_branch == "main"
        and .workflow_run.head_repository_id == .workflow_run.repository_id)] | max_by(.created_at) // empty')
  [[ -n $artifact ]] || return 0
  run=$(jq -r .workflow_run.id <<< "$artifact")
  created=$(jq -r .created_at <<< "$artifact")
  path=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run" --jq .path)
  [[ $path == .github/workflows/release-k3s.yml* ]] || return 0
  for later in $(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/release-k3s.yml/runs?status=completed&per_page=20" |
    jq -r --argjson run "$run" '.workflow_runs[] | select(.id >= $run and .conclusion != "success") | .id'); do
    if gh api "repos/$GITHUB_REPOSITORY/actions/runs/$later/jobs" | jq -e --arg created "$created" \
      'any(.jobs[]; (.name | startswith("Change ")) and (.steps | length > 0) and .completed_at > $created and
        any(.steps[]; .name == "Keep the record of the versions" and .conclusion == "success") == false)' > /dev/null; then
      echo '{}'
      return
    fi
  done
  gh run download "$run" --repo "$GITHUB_REPOSITORY" --name release-record --dir "$dir/record"
  jq -c . "$dir/record/release-record.json"
}

# The builds of what main had when this run started, newest first. A change that touches no app has no build of its own.
builds_of_main() {
  local runs id commit
  # GitHub can need some minutes to list a build. Only when the change is older, a missing build means that there is none.
  while true; do
    runs=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/build.yml/runs?branch=main&event=push&per_page=50" |
      jq -r '.workflow_runs | sort_by(-.run_number)[] | "\(.id) \(.head_sha)"')
    if [[ $runs == *" $GITHUB_SHA"* ]] || (($(date +%s) - $(git log -1 --format=%ct "$GITHUB_SHA") > 600)); then
      break
    fi
    echo "The newest change has no build yet. Waiting for it, up to ten minutes after the change." >&2
    sleep "${PAUSE:-20}"
  done
  while read -r id commit; do
    if [[ -n $commit ]] && is_part_of "$commit" "$GITHUB_SHA"; then
      echo "$id $commit"
    fi
  done <<< "$runs"
}

# The newest build with images. A build publishes none if its change touches no app, for example only a test.
newest_build() {
  local builds id commit count
  builds=$(builds_of_main)
  while read -r id commit; do
    if [[ -z $commit ]]; then
      break
    fi
    wait_for_build "$id" || return 1
    count=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$id/artifacts?name=image-digests-$commit" --jq .total_count) || return 1
    if ((count > 0)); then
      echo "$id $commit"
      return
    fi
  done <<< "$builds"
  echo "::error::Main has no build with images. Run its newest build again, then start this again. Nothing was changed." >&2
  return 1
}

wait_for_build() {
  local id=$1 state
  for _ in {1..270}; do
    state=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$id" --jq '"\(.status) \(.conclusion)"') || state=""
    case $state in
      "completed success") return ;;
      completed*)
        echo "::error::The newest build did not succeed, so nothing was changed. Repair it or run it again, then start this again:" \
          "https://github.com/$GITHUB_REPOSITORY/actions/runs/$id" >&2
        return 1
        ;;
    esac
    echo "The newest build still runs. Waiting for it." >&2
    sleep "${PAUSE:-20}"
  done
  echo "::error::The newest build did not end in time. Nothing was changed." >&2
  return 1
}

# The pull requests between two versions, newest first.
list_changes() {
  local from=$1 to=$2 commit count=0
  while read -r commit; do
    count=$((count + 1))
    if ((count <= 30)); then
      version_of "$commit" | jq -r '"- \(.title)"'
    fi
  done < <(git log --first-parent --format=%H "$from..$to")
  if ((count > 30)); then
    echo "- and $((count - 30)) more"
  fi
}

record=$(last_record)
unknown="not recorded yet. If something runs, it is saved first, so you can roll back to it"
if [[ $record == '{}' ]]; then
  record=""
  unknown="not known here, because the last run broke off"
fi
running=$(jq -c '.current // empty' <<< "$record")
running_commit=$(jq -r '.commit' <<< "$running")
unfinished=$(jq -c '.unfinished // empty' <<< "$record")
if [[ -n $unfinished && -z $running ]]; then
  unknown="no complete version"
fi

prepare_build() {
  local found id commit build version
  found=$(newest_build)
  read -r id commit <<< "$found"
  build=$(./find-images.sh "$GITHUB_REPOSITORY" "$commit")
  version=$(version_of "$commit")
  {
    if [[ $change == release ]]; then
      echo "### Release $product"
      echo "- Runs now: $([[ -n $running ]] && show "$running" || echo "$unknown")"
      if [[ -n $unfinished ]]; then
        echo "- Also runs, at least in part: $(show "$unfinished"). A release or rollback broke off. This one ends the mixture"
        if [[ -z $running || $(jq -r .commit <<< "$unfinished") != "$commit" ]]; then
          echo "- **After this release, there is no earlier version to roll back to**"
        fi
      fi
      echo "- Will run: $(show "$version")"
      echo
      echo "Approving updates the database first and then starts the new version. If it does not start, what runs now comes back."
      if [[ $commit != "$GITHUB_SHA" ]]; then
        printf '\nThe newest change on main has no images of its own, because it changes none of the apps.\n'
      fi
      if [[ $running_commit == "$commit" ]] &&
        jq -e --argjson running "$running" '.images == $running.images' <<< "$build" > /dev/null; then
        printf '\nThis version runs already. The release starts it again.\n'
      elif [[ $running_commit == "$commit" ]]; then
        printf '\nThe same changes run already, but these images were built again.\n'
      elif [[ -n $running_commit ]] && is_part_of "$running_commit" "$commit"; then
        printf '\n#### What is new\n'
        list_changes "$running_commit" "$commit"
      fi
    else
      echo "- Uses the newest build: $(show "$version")"
    fi
    printf '\n<details><summary>Build and images</summary>\n\n'
    echo "[Build $id](https://github.com/$GITHUB_REPOSITORY/actions/runs/$id) of \`$commit\`"
    echo
    jq -r '.images[] | "- `\(.)`"' <<< "$build"
    printf '\n</details>\n'
  } >> "$GITHUB_STEP_SUMMARY"
  # GitHub drops an output that contains any line of a secret, which can be as short as "}". So no plain JSON.
  {
    echo "commit=$commit"
    echo "images=$(jq -c .images <<< "$build" | base64 | tr -d '\n')"
    echo "version=$(base64 <<< "$version" | tr -d '\n')"
  } >> "$GITHUB_OUTPUT"
}

prepare_roll_back() {
  local from=$running to commit from_commit
  to=$(jq -c '.previous // empty' <<< "$record")
  # That version never became the current one, so what ran before it is still saved as current.
  if [[ -n $unfinished ]]; then
    from=$unfinished
    to=$running
  fi
  if [[ -n $record && -z $to ]]; then
    echo "::error::No earlier version is saved, so there is nothing to go back to. To go forward, start a release." >&2
    return 1
  fi
  commit=$(jq -r '.commit' <<< "$to")
  from_commit=$(jq -r '.commit' <<< "$from")
  {
    echo "### Roll back $product"
    if [[ -n $unfinished ]]; then
      echo "- Runs now, at least in part: $(show "$from"). A release or rollback broke off"
      echo "- Will run again: $(show "$to")"
    elif [[ -n $to ]]; then
      echo "- Runs now: $(show "$from")"
      echo "- Will run again: $(show "$to")"
    else
      echo "- Will run again: the version that the cluster saved before the last release"
    fi
    echo
    echo "Approving puts the images and settings of that version back. **The database stays as it is.**"
    if [[ -n $commit && -n $from_commit ]] && is_part_of "$commit" "$from_commit"; then
      printf '\n#### What goes away\n'
      list_changes "$commit" "$from_commit"
    fi
  } >> "$GITHUB_STEP_SUMMARY"
  echo "expected=$(base64 <<< "$to" | tr -d '\n')" >> "$GITHUB_OUTPUT"
}

case $change in
  release | build) prepare_build ;;
  roll-back) prepare_roll_back ;;
  *)
    echo "Use: prepare-release.sh release | roll-back | build" >&2
    exit 1
    ;;
esac
