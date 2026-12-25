#!/bin/bash
# Checks which builds find-images.sh trusts. A stand-in for "gh" plays GitHub.
set -euo pipefail
cd "$(dirname "$0")/.."
commit=$(printf 'a%.0s' {1..40})
digest=sha256:$(printf '0%.0s' {1..64})
failed=0

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cat > "$dir/gh" << 'EOF'
#!/bin/bash
if [[ $1 == api ]]; then
  cat "$ANSWERS/runs.json"
else
  while [[ $1 != --dir ]]; do shift; done
  cp "$ANSWERS/images.json" "$2/images.tfvars.json"
fi
EOF
chmod +x "$dir/gh"
export PATH="$dir:$PATH" ANSWERS="$dir"

# Arguments: title, expected output, change to the run, change to the images, and the commit to ask for.
check() {
  local answer
  jq -n --arg commit "$commit" '{ workflow_runs: [{
    id: 7, path: ".github/workflows/build.yml", event: "push", head_branch: "main", head_sha: $commit, conclusion: "success",
    repository: { full_name: "owner/app" }, head_repository: { full_name: "owner/app" }
  }] }' | jq ".workflow_runs[0] |= ($3)" > "$dir/runs.json"
  jq -n --arg digest "$digest" '{ initial_images: {
    host: "ghcr.io/chanakya-net/app-host@\($digest)", migrations: "ghcr.io/chanakya-net/app-migrations@\($digest)"
  } }' | jq "$4" > "$dir/images.json"
  answer=$(./find-images.sh owner/app "${5:-$commit}" 2>&1) || true
  if [[ $answer == *"$2"* ]]; then
    echo "ok      $1"
  else
    failed=1
    printf 'FAILED  %s\n%s\n' "$1" "$answer"
  fi
}

none="has no successful main build"
long=$(printf 'c%.0s' {1..64})
check "a build with a long commit ID" "\"commit\":\"$long\"" ".head_sha = \"$long\"" . "$long"
check "a tested main build" "\"run\":\"7\",\"commit\":\"$commit\"" . .
check "refused: a failed build" "$none" '.conclusion = "failure"' .
check "refused: a build of a pull request" "$none" '.event = "pull_request"' .
check "refused: a build of another branch" "$none" '.head_branch = "test"' .
check "refused: a build of another commit" "$none" '.head_sha = "b"' .
check "refused: a build from a fork" "$none" '.head_repository.full_name = "other/app"' .
check "refused: another workflow" "$none" '.path = ".github/workflows/other.yml"' .
check "a product with its own folder for images" "app.shop/web@" . \
  '.initial_images |= { web: (.host | sub("app-host"; "app.shop/web")), migrate: (.host | sub("app-host"; "app.shop/migrate")) }'
check "refused: another image in that folder" "unexpected image name" . '.initial_images.host |= sub("app-host"; "app.shop/admin")'
check "refused: another image under this name" "unexpected image name" . '.initial_images.migrations = .initial_images.host'
check "refused: another registry" "unexpected image name" . '.initial_images.host |= sub("ghcr.io"; "example.com")'
check "refused: an image without a digest" "unexpected image name" . '.initial_images.host = "ghcr.io/chanakya-net/app-host:latest"'
check "refused: a short commit ID" "full commit ID" . . aaaaaaa
exit "$failed"
