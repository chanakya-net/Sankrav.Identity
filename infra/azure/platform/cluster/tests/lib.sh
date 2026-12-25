# Starts a throwaway k3s for a test script and removes it afterwards. Needs Docker and jq.
# shellcheck shell=bash disable=SC2034 # The scripts that load this file read "failed".
readonly k3s=docker.io/rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a
failed=0

cluster=$(docker run --detach --privileged "$k3s" server --disable=traefik,servicelb,local-storage,metrics-server,coredns)
trap 'docker rm --force --volumes "$cluster" > /dev/null' EXIT

kube() {
  docker exec --interactive "$cluster" kubectl "$@"
}

retry() {
  for _ in {1..60}; do
    if "$@" &> /dev/null; then
      return
    fi
    sleep 2
  done
  echo "Gave up on: $*" >&2
  "$@"
}

# Runs a command that the cluster must refuse for the given reason.
refuse() {
  local title=$1 reason=$2 answer
  shift 2
  if answer=$("$@" 2>&1); then
    answer="It was accepted."
  elif [[ $answer == *"$reason"* ]]; then
    echo "ok      refused: $title"
    return
  fi
  failed=1
  printf 'FAILED  not refused as expected: %s\n%s\n' "$title" "$answer"
}

accept() {
  local title=$1 answer
  shift
  if answer=$("$@" 2>&1); then
    echo "ok      accepted: $title"
    return
  fi
  failed=1
  printf 'FAILED  not accepted: %s\n%s\n' "$title" "$answer"
}

retry kube wait node --all --for=condition=Ready
