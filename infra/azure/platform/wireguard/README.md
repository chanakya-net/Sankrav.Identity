# POC Kubernetes access

The platform owner maintains the peer inventory and tests recovery. Kubernetes clients must use the private route.
Keep 80 and 443 public at all stages. The added NSG rule is Internet UDP 51820 only.
The tunnel accepts only TCP 6443 at 10.250.64.1. Kubernetes still checks certificates or GitHub OIDC and RBAC.

## Install or recover from a clean OS

Use a reviewed main revision from this directory on the Mac. Confirm the POC subscription ID, working VM agent,
current backups, platform disk on LUN 10 and successful `platform.sh check`. Drain deployments first.
Export `POC_SUBSCRIPTION` explicitly. Never run this against a clone while the original endpoint exists.

1. Only on first installation, run `./restore.sh init`. It creates the key on the mounted disk and prints
   **only the public key**. Verify and pin it in `server.pub` in a private operator inventory outside Git.
   On a replacement use the existing independently pinned file. Never initialize a missing disk during recovery.
2. Maintain `peers` next to it, one last octet and public key per line separated by a space. Use the latest
   approved copy even if the retained disk has an older version. Keep an encrypted independent backup of the
   inventory. Keep the server private key on the retained disk. If lost or compromised, explicitly rekey with
   the endpoint stopped and update all seven pins before resuming. Never put a private key in Run Command.
3. Run `./restore.sh restore "$inventory"` after verifying both files contain only public keys.
   It installs wireguard-tools if needed and reconciles the service, firewall and peer list. This disconnects
   existing tunnels. Reconnect clients after restart. It does not release a cluster from recovery hold.
4. After every scheduled reboot or replacement, check `systemctl is-active sankrav-wg`,
   `tc filter show dev wg-k3s ingress` (allow 6443 then drop), `nft list table inet sankrav_wg`, `ip address show wg-k3s`, `wg show wg-k3s listen-port` and
   `k3s kubectl get --raw /readyz` via Azure Run Command. Investigate failures immediately with
   `journalctl -u sankrav-wg`. The unit retries after 30 seconds. Tunnel monitoring is manual. Retest the Mac and check the six peer registrations,
   HTTPS probes and backups before resuming releases. Never dump WireGuard configuration into logs.

## Peers and release switch

Use 10.250.64.X/32. Assign 2 to the Mac, 11 Identity, 12 Garage, 13 Retail, 14 Messages (all dev-k3s),
15 Messages dev-k3s-broker and 16 Identity dev-platform. Generate unique keys with `wg genkey` and derive
public keys with `wg pubkey` through stdin. Keep private keys only in the Mac profile or the matching
main-only, reviewer-protected environment secret `WG_PRIVATE_KEY`. Review quarterly, rotate on personnel
changes or suspected disclosure. Pause approvals and drain active runs before any reconciliation except emergency revocation. To revoke, remove the line and reconcile immediately, verify denial,
then replace or remove the client secret. A new product requires a reviewed additional octet in host.sh,
a separate protected peer and the same workflow checks. No VM replacement or K3s restart is needed.

Keep `K3S_API_URL` and `K3S_CA_CERT` for TLS and public web checks. After registering the peer, set
`WG_SERVER_PUBLIC_KEY` and finally `K3S_PRIVATE_API_URL=https://10.250.64.1:6443` only on that environment.
Drain old runs. Check the environment settings and peer mapping before approving a job from reviewed main.
Each cluster job verifies its own private connection and identity before making changes.
A missing or incorrect private URL stops the job. Never remove it as a fallback or approve old reruns.
The platform VM plan and apply path remains independent of the tunnel.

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

The approved Azure apply job uses Run Command independently of Kubernetes and never needs a runner peer key.
Before stopping the VM it verifies platform health, the mounted disk, stored and live keys, allowed addresses
and local API readiness. On a new OS it waits for the platform, checks the inventory digest and server pin,
then reinstalls WireGuard and verifies again. A disk reattachment on the original OS only verifies.
The saved plan determines which path runs, including replacements triggered by cloud-init changes.

A preflight failure leaves the VM running. Repair a broken agent or tunnel through Azure before retry.
A post-apply timeout or failure can leave a running VM without a tunnel. Keep releases paused, check VM
agent health, platform setup, recovery hold, kernel modules and the two pins. Use the manual Mac restore
above after correcting the cause. If a timeout interrupted a package install, first confirm no package
manager is running, inspect `dpkg --audit` and use `dpkg --configure -a` if required. Re-dispatching an unchanged plan will skip recovery. Never clear a hold
to get the tunnel back. Initial builds, disk loss and changes outside this workflow require manual recovery.

A successful job checks the API locally on the VM. Before resuming releases, reconnect the Mac if needed,
verify both contexts, check all six runner peer registrations and environment settings, check each product and confirm backups.
Confirm the handshake on each subsequent approved job. Do not dispatch a release just to test connectivity.

The temporary connectivity choices have been retired. Platform **check** exercises only peer 16.
After a rekey or replacement the first approved operation for each product or broker peer is its first
end-to-end test. A failed login can mark release history as interrupted. Review the last release record
and peer settings first. Pause on failure and investigate before approving more work.

After changing access rules, use an authorized owner context over WireGuard to review each affected
service account with `kubectl auth can-i --as=system:serviceaccount:NAMESPACE:NAME` and the appropriate
verb, resource and namespace. Confirm the expected permissions and test denials explicitly. Product runners
must not read kube-system secrets or patch deployments in another product. Check the broker separately.
Stop approvals if the results differ from the intended scope.
