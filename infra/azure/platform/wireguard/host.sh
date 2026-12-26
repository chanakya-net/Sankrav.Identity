#!/bin/bash
# Runs only on the shared POC VM. The inventory contains public keys only.
set -euo pipefail
umask 077
store=/data/wireguard
disk=/dev/disk/azure/data/by-lun/10
key=$store/server.key

check_disk() {
  local actual expected
  [[ $(wipefs --noheadings --output TYPE,LABEL "$disk" | xargs) == "ext4 sankrav-data" ]]
  actual=$(mountpoint --fs-devno /data)
  expected=$(mountpoint --devno "$disk")
  [[ -b "$disk" && "$actual" == "$expected" && ! -L "$store" ]]
}

check_inventory() {
  [[ -f "$key" && ! -L "$key" && $(stat -c %u:%a "$key") == 0:600 && $(stat -c %u:%a "$store") == 0:700 ]]
  [[ $(wg pubkey < "$key") == "$(cat server.pub)" ]]
  # Only the assigned last octets, each at most once. Removal revokes a peer.
  awk 'NF != 2 || $1 !~ /^(2|1[1-6])$/ || length($2)!=44 || $2 !~ /^[A-Za-z0-9+\/]+=$/ ||
       seen[$1]++ || keys[$2]++ {exit 1} END {if (!NR) exit 1}' peers
}

start() {
  check_disk
  check_inventory
  cmp peers "$store/peers"
  nft -f guard.nft
  ip link add wg-k3s type wireguard
  # Keep a second ingress barrier even if another service flushes nftables.
  tc qdisc add dev wg-k3s clsact
  tc filter add dev wg-k3s ingress protocol ip pref 1 flower dst_ip 10.250.64.1 ip_proto tcp dst_port 6443 action pass
  tc filter add dev wg-k3s ingress protocol all pref 2 u32 match u32 0 0 action drop
  wg set wg-k3s private-key "$key" listen-port 51820
  while read -r octet public || [[ -n "$octet" ]]; do
    wg set wg-k3s peer "$public" allowed-ips "10.250.64.$octet/32"
  done < peers
  ip address add 10.250.64.1/32 dev wg-k3s
  ip link set wg-k3s mtu 1380 up
  while read -r octet _ || [[ -n "$octet" ]]; do
    ip route add "10.250.64.$octet/32" dev wg-k3s
  done < peers
  nft list table inet sankrav_wg >/dev/null
  [[ $(wg show wg-k3s listen-port) == 51820 ]]
  ip -4 -o addr show dev wg-k3s | grep -F '10.250.64.1/32' >/dev/null
}

case "$1" in
  check-disk) check_disk ;;
  check-inventory) check_disk; check_inventory ;;
  start) start ;;
  stop)
    if ip link show wg-k3s >/dev/null 2>&1; then ip link delete wg-k3s; fi
    ;;
  init|restore)
    check_disk
    if ! command -v wg >/dev/null; then
      export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
      apt-get -qq update
      apt-get -o DPkg::Lock::Timeout=300 install --no-install-recommends --no-remove --no-upgrade -y wireguard-tools
    fi
    if [[ "$1" == init ]]; then
      [[ ! -e "$store" ]]
      staging=$(mktemp -d /data/.wg-init.XXXXXXXX)
      trap 'rm -rf "$staging"' EXIT
      wg genkey > "$staging/server.key"
      wg pubkey < "$staging/server.key" > "$staging/server.pub"
      mv -T "$staging" "$store"
      printf 'Server public key: '
      cat "$store/server.pub"
      exit
    fi
    # Report a pin failure separately from transient package or agent errors.
    bash host.sh check-inventory || { echo WG_PIN_FAILURE; exit 1; }
    nft --check -f guard.nft
    if systemctl cat sankrav-wg.service >/dev/null 2>&1; then
      systemctl disable --now sankrav-wg.service
    fi
    install -d -m 700 /etc/sankrav-wg
    install -m 700 host.sh /etc/sankrav-wg/
    install -m 600 server.pub guard.nft peers /etc/sankrav-wg/
    install -m 600 peers "$store/"
    install -m 644 sankrav-wg.service /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now sankrav-wg.service
    systemctl is-active --quiet sankrav-wg.service
    echo 'Tunnel ready'
    ;;
  *) exit 2 ;;
esac
