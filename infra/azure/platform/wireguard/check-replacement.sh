#!/bin/bash
# Runs as root through the VM agent, from a fresh private temporary directory.
set -euo pipefail
umask 077
case "$1" in before|verify|restore) ;; *) exit 2 ;; esac
bash host.sh check-disk
if [[ -e /data/on-hold ]]; then echo WG_HOLD; exit 1; fi
test -f /run/platform-setup-done
timeout 80s /usr/local/sbin/platform.sh check >/dev/null
for module in wireguard cls_flower cls_u32 sch_ingress act_gact; do
  modprobe --dry-run "$module" || { echo WG_MODULE_FAILURE; exit 1; }
done

pin_failure() { echo WG_PIN_FAILURE; exit 1; }
printf '%s\n' "$2" > server.pub
cp /data/wireguard/peers peers || pin_failure
echo "$3  peers" | sha256sum --check --quiet || pin_failure
if [[ $1 == restore ]]; then
  # Reuse the pin check in restore. Never initialize or take a private key off the VM.
  bash host.sh restore >/dev/null
fi
bash host.sh check-inventory || pin_failure
systemctl is-active --quiet sankrav-wg
[[ $(wg show wg-k3s public-key) == "$2" ]] || pin_failure
[[ $(wg show wg-k3s listen-port) == 51820 ]]
wg show wg-k3s allowed-ips | sort > actual
awk '{print $2 "\t10.250.64." $1 "/32"}' peers | sort > expected
cmp -s actual expected || pin_failure
nft list table inet sankrav_wg >/dev/null
tc filter show dev wg-k3s ingress > filters
grep -F 'action drop' filters >/dev/null
grep -F 'dst_port 6443' filters >/dev/null
test "$(k3s kubectl --server=https://10.250.64.1:6443 --tls-server-name="$4" --request-timeout=10s get --raw /readyz)" = ok
echo WG_VERIFIED
