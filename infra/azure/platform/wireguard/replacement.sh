#!/bin/bash
# Run on the approved GitHub runner. The remote script can only verify or restore from the retained disk.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
case "$1" in
  before) attempts=1 ;;
  restore|verify) attempts=42 ;;
  *) exit 2 ;;
esac
[[ $WG_SERVER_PUBLIC_KEY =~ ^[A-Za-z0-9+/]{43}=$ && $WG_PEERS_SHA256 =~ ^[0-9a-f]{64}$ ]]
[[ $K3S_API_URL =~ ^https://([0-9.]+):6443$ ]]
ip=${BASH_REMATCH[1]}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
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
  tar czf - host.sh guard.nft sankrav-wg.service check-replacement.sh | base64
  echo FILES
  printf 'timeout -k 5s 210s bash check-replacement.sh %s %s %s %s\n' "$1" "$WG_SERVER_PUBLIC_KEY" "$WG_PEERS_SHA256" "$ip"
} > "$dir/payload"
for ((i=1; i<=attempts; i++)); do
  # Agent startup, busy Run Command and package locks are transient. Never log remote output.
  if result=$(timeout 300s az vm run-command invoke --subscription "$ARM_SUBSCRIPTION_ID" \
    -g Sankrav-dev-Platform -n vm-sankrav-platform-dev --command-id RunShellScript \
    --scripts "@$dir/payload" --query 'value[0].message' -o tsv 2>"$dir/error"); then
    case "$result" in
      *WG_VERIFIED*) echo 'Platform and WireGuard verified.'; exit 0 ;;
      *WG_PIN_FAILURE*) echo 'Disk inventory or key verification failed.' >&2; break ;;
      *WG_MODULE_FAILURE*) echo 'WireGuard or tc kernel support missing.' >&2; break ;;
      *WG_HOLD*) echo 'Cluster on recovery hold.' >&2; break ;;
    esac
  fi
  if (( i < attempts )); then sleep 20; fi
done
if [[ "$1" == before ]]; then
  echo 'Preflight failed before VM stop. Check the platform and WireGuard manually.' >&2
else
  echo 'VM apply finished but recovery is unverified. Pause releases and use the WireGuard recovery guide.' >&2
fi
exit 1
