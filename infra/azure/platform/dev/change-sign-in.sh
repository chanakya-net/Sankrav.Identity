# shellcheck shell=bash
# Runs as root on the VM and changes who may sign in to the cluster, without replacing the VM. The README says how to send it.
# It needs "before", the SHA-256 of the file that must be there now, and "contents", the new file as base64.
set -eu
: "${before:?}" "${contents:?}"
file=/etc/platform/github-authentication.yaml
kubectl="k3s kubectl"

# How often k3s has read the file again: "success" or "failure".
reads() {
  local numbers
  numbers=$($kubectl get --raw /metrics) || return 1
  echo "$numbers" | awk -v status="status=\"$1\"" '
    /^apiserver_authentication_config_controller_automatic_reloads_total/ && index($0, status) { n = $2 }
    END { print n + 0 }'
}

# k3s looks at the file at least once a minute. It then asks GitHub for its keys, before it takes the new rules.
taken() {
  for _ in $(seq 1 100); do
    if [ "$(reads success)" -gt "$good" ]; then return 0; fi
    if [ "$(reads failure)" -gt "$bad" ]; then return 1; fi
    sleep 3
  done
  return 1
}

if ! echo "$before  $file" | sha256sum --check --status; then
  echo "The VM has another file than expected. Nothing was changed."
  exit 1
fi
good=$(reads success)
bad=$(reads failure)
# Renaming keeps the owner and the permissions of the copy, and k3s never reads half a file.
cp -p "$file" "$file.before"
cp -p "$file" "$file.next"
echo "$contents" | base64 -d > "$file.next"
mv "$file.next" "$file"
if ! taken; then
  mv "$file.before" "$file"
  echo "$before  $file" | sha256sum --check --status
  echo "k3s did not take the new file, so the old one is back. A refused file never changes the rules that k3s uses."
  exit 1
fi
rm "$file.before"
$kubectl get --raw /readyz > /dev/null
echo "change-sign-in: OK"
