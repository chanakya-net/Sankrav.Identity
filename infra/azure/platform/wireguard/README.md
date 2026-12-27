# POC Kubernetes access

The platform owner maintains the inventory and rehearses recovery. Keep 80 and 443 public.
Allow UDP 51820 for WireGuard. Keep Kubernetes on the private route to `10.250.64.1:6443`.

## Install or recover from a clean OS

From this directory on reviewed main on the Mac, export `POC_SUBSCRIPTION` and verify the subscription,
VM agent, backups, disk at LUN 10 and `platform.sh check`. Drain deployments. Never run against a clone
while the original endpoint exists.

1. On first installation only, run `./restore.sh init`. Verify the public key independently and pin it as
   `server.pub` in a private inventory outside Git. On replacement use the existing pin. Never initialize
   a missing disk during recovery or pass private keys through Run Command.
2. Keep `peers` beside the pin with one last octet and public key per line, separated by a space.
   Use the latest approved inventory over any older disk copy. Back it up independently with encryption.
   Keep the server private key on the retained disk. For loss or compromise follow [rekeying](#server-key-loss-or-compromise).
3. Verify both files contain only public keys, then run `./restore.sh restore "$inventory"`. Reconnect clients.
   Keep any recovery hold in place.
4. After each reboot or replacement use Azure Run Command to check `systemctl is-active sankrav-wg`,
   `tc filter show dev wg-k3s ingress` (allow 6443 then drop), `nft list table inet sankrav_wg`,
   `ip address show wg-k3s`, `wg show wg-k3s listen-port` and `k3s kubectl get --raw /readyz`.
   Investigate failures with `journalctl -u sankrav-wg`. Never log WireGuard configuration.
   Monitor manually. Retest the Mac, six peer registrations, HTTPS probes and backups before resuming.

## Peers and release switch

Assign `10.250.64.X/32` with 2 for Mac, 11 Identity, 12 Garage, 13 Retail and 14 Messages
(`dev-k3s`), 15 Messages `dev-k3s-broker` and 16 Identity `dev-platform`. For a new product review
the new octet in `host.sh` and allocate a separate protected peer.

Use unique keys from `wg genkey` and derive public keys via stdin with `wg pubkey`. Store private keys
only in the Mac profile or the matching main-only, reviewer-protected environment secret `WG_PRIVATE_KEY`.
Review quarterly. Rotate on personnel changes or suspected disclosure. Drain approvals and runs before
reconciling, except for emergency revocation. Revoke by removing the peer and reconciling immediately.
Verify denial before removing or replacing its client secret.

Keep `K3S_API_URL` and `K3S_CA_CERT` for public probes and TLS. Register the peer, set `WG_SERVER_PUBLIC_KEY`
then `K3S_PRIVATE_API_URL=https://10.250.64.1:6443` in that environment only. Verify the mapping and settings
before approving reviewed main. Never remove the private URL as a fallback or approve historical reruns.

## Mac

Use a mode 0600 profile inside a private directory. Set Address to 10.250.64.2/32, MTU 1380,
Endpoint to the public IPv4 on UDP 51820 and AllowedIPs to 10.250.64.1/32 only. Leave DNS untouched.
With Homebrew run `sudo wg-quick up "$HOME/.wireguard/sankrav.conf"` or replace `up` with `down`.
Alternatively import into the WireGuard app and enable On-Demand for Wi-Fi and Ethernet. Use one client at a time.
On device loss immediately revoke peer 2 and assess Kubernetes certificate exposure separately.

Make separate private copies of the viewer and RabbitMQ kubeconfigs. For each copy or a temporary owner file,
verify the CA and original public URL with TLS verification enabled, then before contacting the API run

```bash
cluster=$(kubectl --kubeconfig "$file" config view --minify -o jsonpath='{.clusters[0].name}')
kubectl --kubeconfig "$file" config set-cluster "$cluster" \
  --server=https://10.250.64.1:6443 --tls-server-name="$certified_public_ip"
kubectl --kubeconfig "$file" --request-timeout=10s auth whoami
```

Check expected rights and denials. Never set an owner context as default. Remove temporary copies and grants
and restore vault locks immediately.

## Emergency

Use Azure Run Command independently of Kubernetes to repair the service. To remove it, first ensure another
working management route, then run `systemctl disable --now sankrav-wg`, confirm the interface is gone,
and delete only `nft delete table inet sankrav_wg`. Revert the UDP rule through reviewed infrastructure code.
If Azure Run Command cannot restore access, an authorized operator may temporarily allow TCP 6443 only from a verified operator /32. Record an expiry, pause competing applies and use a temporary copy of the private context with the certified public IP as server. Remove the exception and temporary copy, check new connections fail
and reconcile drift. Keep runners paused until repaired. Never reopen 6443 globally or open SSH.

## Server key loss or compromise

Freeze releases. On the verified single VM, use root Bash through Run Command to quarantine the old key
directory on the retained disk. Do not print, copy or reuse it. If already absent, skip the move.

```bash
set -euo pipefail
if systemctl cat sankrav-wg.service >/dev/null 2>&1; then systemctl disable --now sankrav-wg; fi
if ip link show wg-k3s >/dev/null 2>&1; then exit 1; fi
actual=$(mountpoint --fs-devno /data)
expected=$(mountpoint --devno /dev/disk/azure/data/by-lun/10)
test "$actual" = "$expected"
test ! -L /data/wireguard
if test -d /data/wireguard; then
  quarantine=$(mktemp -d /data/.retired.XXXXXXXX)
  mv /data/wireguard "$quarantine/"
fi
```

Repeat first initialization, verify the new pin independently through the VM agent and replace it
in the inventory, the Mac profile and all six environment variables. Restore with the current peers,
verify all seven clients and retire quarantined material under the data retention policy.

## Automatic replacement

For an existing healthy VM use a fresh **Deploy Platform Dev → vm** dispatch from reviewed main.
Review the exact plan, pause releases and drain jobs. Confirm the static IP and managed data disk
will be retained and verify the cluster database, product file and application database backups.
All products will be down during replacement. Private access can take longer to recover.

Before the first replacement and after any key or peer change, verify the operator inventory against the
live VM. Set these **dev-platform environment variables** from the approved public inventory on the Mac.
Never correct a mismatch by trusting an unverified restored disk.

```bash
gh variable set WG_SERVER_PUBLIC_KEY -R chanakya-net/Sankrav.Identity --env dev-platform < "$inventory/server.pub"
gh variable set WG_PEERS_SHA256 -R chanakya-net/Sankrav.Identity --env dev-platform \
  --body "$(shasum -a 256 "$inventory/peers" | cut -d' ' -f1)"
```

For preflight failure repair the agent or tunnel via Azure. A timeout after apply can leave the VM running
without a tunnel. Pause releases and check the VM agent, setup, hold, kernel modules and pins. For an
interrupted install, confirm no package manager runs, inspect `dpkg --audit` and use `dpkg --configure -a`
if necessary. Use [manual recovery](#install-or-recover-from-a-clean-os) after repairs, on first installation,
on disk loss or after changes outside the workflow. An unchanged plan skips recovery. Never clear a hold to
restore the tunnel.

Before resuming, verify both Mac contexts, all six runner registrations and settings, products and backups.
Platform `check` covers only peer 16. Check each other handshake at its next approved operation.
Inspect the last release record first because failed login can mark history interrupted. Stop on failure.
Never dispatch a release solely to test access.

After changing access rules, use an authorized owner context over WireGuard to review each affected
GitHub OIDC user with `kubectl auth can-i --as=github:REPOSITORY_ID:ENVIRONMENT` and the appropriate
verb, resource and namespace. Confirm the expected permissions and test denials explicitly. Product runners
must not read kube-system secrets or patch deployments in another product. Check the broker separately.
Stop approvals if the results differ from the intended scope.
