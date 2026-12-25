#!/bin/bash
# Prints the images that the tested main build of one commit published: find-images.sh OWNER/REPOSITORY COMMIT
# The digests come from the build itself, so nobody has to copy them, and a build of a branch or pull request is refused.
set -euo pipefail
repository=$1
commit=$2

# Garage's repository uses the longer SHA-256 IDs.
if [[ ! $commit =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
  echo "Give the full commit ID, 40 or 64 characters long." >&2
  exit 1
fi

run=$(gh api "repos/$repository/actions/workflows/build.yml/runs?head_sha=$commit&branch=main&event=push&status=success" |
  jq -r --arg repository "$repository" --arg commit "$commit" '
    [.workflow_runs[] | select(
      .repository.full_name == $repository and .head_repository.full_name == $repository
      and .path == ".github/workflows/build.yml" and .event == "push" and .head_branch == "main"
      and .head_sha == $commit and .conclusion == "success") | .id] | max // empty')
if [[ -z $run ]]; then
  echo "Commit $commit has no successful main build in $repository." >&2
  exit 1
fi

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
gh run download "$run" --repo "$repository" --name "image-digests-$commit" --dir "$dir"

# Every image must have the name of its app and a digest: PRODUCT-APP or PRODUCT/APP.
jq -ce --arg run "$run" --arg commit "$commit" '
  .initial_images
  | if length > 0 and all(to_entries[];
      .key as $app | .value | test("^ghcr\\.io/chanakya-net/[a-z0-9.-]+[/-]\($app)@sha256:[0-9a-f]{64}$"))
    then { run: $run, commit: $commit, images: . }
    else error("The build published an unexpected image name.") end' "$dir/images.tfvars.json"
