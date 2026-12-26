#!/bin/bash
# On the operator Mac, pass only a reviewed public inventory to Run Command.
set -euo pipefail
umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/source"
case "$1" in
  init) success='Server public key:' ;;
  restore)
    success='Tunnel ready'
    cp "$2/server.pub" "$2/peers" "$dir/source/"
    grep -Ex '[A-Za-z0-9+/]{43}=' "$dir/source/server.pub" >/dev/null
    ;;
  *) exit 2 ;;
esac
cd "$(dirname "$0")"
cp host.sh guard.nft sankrav-wg.service "$dir/source/"
{
  cat <<'BOOT'
#!/bin/bash
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
base64 -d <<'FILES' | tar xzf -
BOOT
  COPYFILE_DISABLE=1 tar czf - -C "$dir/source" . | base64 | fold -w 76
  echo FILES
  echo "bash host.sh $1"
} > "$dir/payload"
trap 'rm -rf "$dir" "$dir/payload"' EXIT
message=$(az vm run-command invoke --subscription "${POC_SUBSCRIPTION:?Set the POC subscription ID}" \
  -g Sankrav-dev-Platform -n vm-sankrav-platform-dev --command-id RunShellScript \
  --scripts "@$dir/payload" --query 'value[0].message' -o tsv)
grep -F "$success" <<< "$message" || { echo "VM setup failed. Inspect the agent log privately." >&2; exit 1; }
