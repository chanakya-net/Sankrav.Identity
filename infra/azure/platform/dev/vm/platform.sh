#!/usr/bin/env bash
# Runs as root on the platform VM. Every step can run again.
#   setup        At every start: mounts the data disk, installs k3s, recovers the cluster if needed, starts it and saves it.
#   save         Every day: stores the cluster's keys in the vault, publishes its public keys and backs up its database.
#   save-files   Every day: backs up the products' files.
#   prepare-folders  Every minute: makes the disks and folders for the files of new products.
#   status       Every 15 minutes: writes how full the disks are, when the last save worked and what does not run, for watch-platform.yml.
#   check        For the owner: confirms that the last start and save worked.
#   release [PRODUCT/APP...]  For the owner: starts a cluster that was restored from a backup, once the named apps' files are back too.
#   set-aside PRODUCT  For the owner: takes a product's disk away, so that its files can be restored.
#   restore-files PRODUCT [BACKUP]  For the owner: brings a product's files back from its newest backup, or from the given one.
#   start-empty  For the owner: continues with the cluster's keys but without its contents, when no backup exists.
#
# The cluster's signing key must never change, because every app identity in Azure trusts it. The script therefore stops, and
# changes nothing outside the VM, whenever it cannot prove which cluster this is.
set -euo pipefail
shopt -s inherit_errexit
umask 077
# The owner's commands arrive through Azure, which may set a shorter path.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Change both together. The checksum is in the release's sha256sum-amd64.txt on https://github.com/k3s-io/k3s/releases.
readonly K3S_VERSION=v1.37.4+k3s1
readonly K3S_SHA256=ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107

fail() {
  echo "$1" >&2
  exit 1
}

# BACKUP_URL, CLUSTER, DATA_DISK, FILES_URL, IDENTITY_ID, ISSUER, PUBLIC_IP, STATUS_URL and VAULT_URL
# shellcheck source=/dev/null
source /etc/platform/settings.env

# After a leak the cluster gets another name, and with it new keys. Nothing here then opens what the old one left behind.
readonly state=/data/$CLUSTER
readonly database=$state/server/db/state.db
readonly signing_key=$state/server/tls/service.key
# A recovered cluster is built here and then renamed to $state, so $state never holds half of one.
readonly staging=$state.staging
# Present until k3s has created the database of a cluster that starts without one.
readonly no_database_yet=$state/no-database-yet
readonly on_hold=/data/on-hold
readonly may_start_empty=/data/may-start-empty
readonly last_save=/data/last-save
readonly setup_done=/run/platform-setup-done
# With these and a database backup, a new VM continues as the same cluster: same signing keys, certificates and join token.
readonly credentials=(
  node/password
  server/cred/encryption-config.json
  server/tls/{client-ca,request-header-ca,server-ca}.{crt,key}
  server/tls/service.key
  token
)

# shellcheck source=azure.sh
source /usr/local/lib/platform/azure.sh
# shellcheck source=disk.sh
source /usr/local/lib/platform/disk.sh
# shellcheck source=product-disks.sh
source /usr/local/lib/platform/product-disks.sh
# shellcheck source=files.sh
source /usr/local/lib/platform/files.sh

work=$(mktemp -d)
readonly work
trap 'rm -rf "$work"' EXIT

install_tools() {
  # azure-vm-utils gives the data disk its fixed name. Azure's Ubuntu images normally include it.
  if hash age azure-nvme-id jq nft sqlite3 2> /dev/null; then
    return
  fi
  apt-get -o DPkg::Lock::Timeout=300 -qq update
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -qq install age azure-vm-utils jq nftables sqlite3
}

install_k3s() {
  local k3s=/usr/local/bin/k3s
  if sha256sum --check --status <<< "$K3S_SHA256  $k3s" 2> /dev/null; then
    return
  fi
  curl -sSfL --retry 5 -o "$work/k3s" "https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION/+/%2B}/k3s"
  sha256sum --check --quiet <<< "$K3S_SHA256  $work/k3s"
  install -m 755 "$work/k3s" "$k3s"
}

# k3s keeps downloaded images on the system disk, and only what must survive on the data disk.
link_state() {
  mkdir -p /var/lib/rancher/k3s /etc/rancher
  ln -sfn "$state/server" /var/lib/rancher/k3s/server
  ln -sfn "$state/node" /etc/rancher/node
}

check_database() {
  local result
  result=$(sqlite3 "$1" 'PRAGMA integrity_check; SELECT count(*) > 0 FROM kine;' 2>&1) || true
  [[ $result == $'ok\n1' ]] || fail "The cluster database $1 is empty or damaged."
}

unpack_credentials() {
  local file=$1 folder=$2
  rm -rf "$folder"
  mkdir -p "$folder"
  base64 --decode "$file" | tar -xz -C "$folder"
}

published_status() {
  storage "$work/published" "$ISSUER/$1"
}

# Compares a signing key with the one that Azure trusts, and changes nothing.
check_signing_key() {
  local key=$1 discovery keys modulus number
  discovery=$(published_status .well-known/openid-configuration)
  keys=$(published_status openid/v1/jwks)
  case "$discovery $keys" in
    "200 200" | "404 200")
      modulus=$(openssl rsa -in "$key" -noout -modulus)
      number=$(basenc --decode --base16 <<< "${modulus#Modulus=}" | basenc --base64url -w0 | tr -d =)
      jq -e --arg number "$number" 'any(.keys[]; .n == $number)' "$work/published" > /dev/null ||
        fail "This signing key is not the published one. This is another cluster's data."
      ;;
    "404 404")
      # The first save did not get as far as publishing.
      read_secret "$CLUSTER-credentials" "$work/newest"
      if [[ ! -e $work/newest ]]; then
        require_no_earlier_cluster
        return
      fi
      unpack_credentials "$work/newest" "$work/reference"
      cmp -s "$key" "$work/reference/server/tls/service.key" || fail "This signing key is not the one in the vault."
      ;;
    *) fail "The published keys are missing or not readable: HTTP $keys (sign-in document: HTTP $discovery)" ;;
  esac
}

# Only a cluster that never existed may get new keys.
require_no_earlier_cluster() {
  local backup discovery keys
  read_secret "$CLUSTER-credentials" "$work/earlier-credentials"
  read_secret "$CLUSTER-owner-kubeconfig" "$work/earlier-kubeconfig"
  backup=$(newest_backup)
  discovery=$(published_status .well-known/openid-configuration)
  keys=$(published_status openid/v1/jwks)
  if [[ -e $work/earlier-credentials || -e $work/earlier-kubeconfig || -n $backup || "$discovery $keys" != "404 404" ]]; then
    fail "A cluster existed before, but its keys are not in the vault. Recover $CLUSTER-credentials."
  fi
}

# Runs when the data disk holds nothing of a cluster.
recover() {
  local backup
  rm -rf "$staging"
  backup=$(newest_backup)
  if [[ -n $backup ]]; then
    restore "$backup"
    return
  fi

  read_secret "$CLUSTER-credentials" "$work/credentials"
  if [[ -e $work/credentials ]]; then
    [[ -e $may_start_empty ]] || fail "The vault has this cluster's keys, but there is no backup. See start-empty in the README."
    unpack_credentials "$work/credentials" "$staging"
    check_signing_key "$staging/server/tls/service.key"
    rm "$may_start_empty"
    echo "The cluster starts empty with its existing keys."
  else
    require_no_earlier_cluster
    mkdir -p "$staging/node" "$staging/server"
    openssl rand -hex 32 > "$staging/token"
    echo "This is the first start. k3s creates a new cluster."
  fi
  touch "$staging/${no_database_yet##*/}"
  install_staging
}

# The name of a backup holds the version of the keys that belong to it: TIME-VERSION.db.gz
restore() {
  local backup=$1 staged_database=$staging/server/db/state.db status version
  version=${backup#*-}
  version=${version%.db.gz}
  read_secret "$CLUSTER-credentials/$version" "$work/credentials"
  [[ -e $work/credentials ]] || fail "The vault does not have the keys for backup $backup. Recover $CLUSTER-credentials first."
  unpack_credentials "$work/credentials" "$staging"
  check_signing_key "$staging/server/tls/service.key"

  status=$(storage "$work/database.gz" "$BACKUP_URL/$backup")
  [[ $status == 200 ]] || fail "Downloading $backup failed: HTTP $status"
  mkdir "${staged_database%/*}"
  gunzip < "$work/database.gz" > "$staged_database"
  check_database "$staged_database"

  # The database names apps whose own files are not in this backup. They must not start without them.
  touch "$on_hold"
  install_staging
  echo "Restored $backup."
}

install_staging() {
  sync --file-system "$staging"
  mv --no-target-directory "$staging" "$state"
}

# Runs when the data disk holds a cluster, or part of one.
check_state() {
  if [[ -e $database ]]; then
    check_database "$database"
  elif [[ ! -e $no_database_yet ]] || compgen -G "$database-*" > /dev/null; then
    fail "The data disk holds part of a cluster, but not its database. See Recover in the README."
  fi

  if [[ -e $signing_key ]]; then
    check_signing_key "$signing_key"
  else
    require_no_earlier_cluster
  fi
}

setup() {
  rm -f "$setup_done"
  install_tools
  mount_data_disk
  link_state
  install_k3s
  # Products call each other at the public address. Azure does not send such calls back to the VM, so the VM answers them itself.
  ip address replace "$PUBLIC_IP/32" dev lo
  if [[ ! -e $state ]]; then
    recover
  fi
  if [[ -e $on_hold ]]; then
    echo "The cluster was restored and waits for the owner. See release in the README."
    # systemd does not try again after this code.
    exit 3
  fi

  check_state
  # A damaged disk stops only its own product: its folder is missing, so its apps wait, and platform-folders.service reports it. Not part
  # of a condition, because bash would then ignore errors inside.
  set +e
  (
    set -e
    mount_product_disks
  )
  set -e
  systemctl start k3s.service
  rm -f "$no_database_yet"
  k3s kubectl apply -f /etc/platform/github-access.yaml
  save
  touch "$setup_done"
  systemctl start --no-block platform-save-files.service
}

save() {
  local document version
  if [[ -e $on_hold ]]; then
    echo "The cluster is on hold, so nothing was saved."
    return
  fi
  systemctl is-active --quiet k3s.service || fail "k3s is not running, so nothing was saved."
  check_signing_key "$signing_key"

  # A consistent copy while k3s keeps running. Secrets inside it are encrypted with a key that is only in the vault.
  sqlite3 "$database" "VACUUM INTO '$work/state.db'"
  check_database "$work/state.db"
  gzip "$work/state.db"

  tar -C "$state" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -c "${credentials[@]}" | gzip -n |
    base64 -w0 > "$work/credentials"
  version=$(save_secret "$CLUSTER-credentials" "$work/credentials")
  sed "s/127\.0\.0\.1/$PUBLIC_IP/" /etc/rancher/k3s/k3s.yaml > "$work/kubeconfig"
  save_secret "$CLUSTER-owner-kubeconfig" "$work/kubeconfig" > /dev/null

  for document in openid/v1/jwks .well-known/openid-configuration; do
    k3s kubectl get --raw "/$document" > "$work/document"
    upload "$work/document" "$ISSUER/$document" application/json
  done
  upload "$work/state.db.gz" "$BACKUP_URL/$(date -u +%Y%m%dT%H%M%SZ)-$version.db.gz" application/gzip
  touch "$last_save"
  echo "Saved the cluster."
}

check() {
  local boot document newest
  [[ -e $setup_done ]] || fail "Setup has not finished since the VM started."

  boot=$(< /proc/sys/kernel/random/boot_id)
  k3s kubectl get nodes -o json > "$work/nodes"
  jq -e --arg boot "$boot" '.items | length == 1 and (.[0].status |
    .nodeInfo.bootID == $boot and any(.conditions[]; .type == "Ready" and .status == "True"))' "$work/nodes" > /dev/null ||
    fail "The node is not ready."

  for document in openid/v1/jwks .well-known/openid-configuration; do
    k3s kubectl get --raw "/$document" > "$work/current"
    # Without signing in, as Azure reads it.
    curl -sSf --retry 5 --max-time 30 -o "$work/public" "$ISSUER/$document"
    cmp -s "$work/current" "$work/public" || fail "The public $document is not current."
  done

  newest=$(newest_backup)
  [[ $newest > $(date -u -d '26 hours ago' +%Y%m%dT%H%M%SZ) ]] || fail "The newest backup is too old."
  echo "OK: setup finished, node ready, public keys current, newest backup $newest."
}

release() {
  [[ -e $on_hold ]] || fail "The cluster is not on hold."
  require_approved_files "$@"
  rm "$on_hold"
  systemctl restart --no-block platform-setup.service
}

start_empty() {
  mountpoint --quiet /data || fail "The data disk is not mounted."
  [[ ! -e $state ]] || fail "The data disk already holds a cluster, or part of one. See Recover in the README."
  touch "$may_start_empty"
  systemctl restart --no-block platform-setup.service
}

# How full a disk is, in percent. A disk is also full when it has no room for more file names.
used() {
  df --output=pcent,ipcent "$1" | tail -n 1 | tr -d '%' | xargs -n 1 | sort -n | tail -n 1
}

# What failed, and what does not run although it should.
broken_parts() {
  local unit
  systemctl list-units --failed --plain --no-legend 'platform-*' k3s.service | cut -d' ' -f1
  for unit in k3s.service platform-{folders,save,save-files,status}.timer; do
    if ! systemctl is-active --quiet "$unit"; then
      echo "$unit"
    fi
  done
  if [[ ! -e $setup_done ]]; then
    echo platform-setup.service
  fi
}

saved_at() {
  stat -c %Y "$1" 2> /dev/null || echo 0
}

report_disks() {
  local folder
  echo "system $(used /)"
  echo "data $(used /data)"
  for folder in "$products"/*; do
    if mountpoint --quiet "$folder"; then
      echo "${folder##*/}-files $(used "$folder")"
    fi
  done
}

report_status() {
  local broken disks_used
  mountpoint --quiet /data || fail "The data disk is not mounted."
  disks_used=$(report_disks)
  broken=$(broken_parts | sort -u)
  jq -n --argjson time "$(date +%s)" --arg disks "$disks_used" --arg broken "$broken" \
    --argjson cluster "$(saved_at "$last_save")" --argjson files "$(saved_at "$last_file_save")" '{
      time: $time,
      disk_percent: ($disks | split("\n") | map(split(" ") | { (.[0]): (.[1] | tonumber) }) | add),
      saved: { cluster: $cluster, files: $files },
      broken: ($broken | split("\n"))
    }' > "$work/status"
  upload "$work/status" "$STATUS_URL/platform.json" application/json
}

# Must not wait for a long setup, because a late status raises an alarm.
if [[ ${1:-} == status ]]; then
  report_status
  exit
fi

# One run at a time. The owner's commands wait for a running setup.
exec 9> /run/platform.lock
flock --wait 2400 9 || fail "Another run is still busy."

case ${1:-} in
  setup) setup ;;
  save) save ;;
  save-files) save_files ;;
  prepare-folders) prepare_folders ;;
  restore-files) restore_files "${2:-}" "${3:-}" ;;
  check) check ;;
  release) release "${@:2}" ;;
  set-aside) set_aside "${2:-}" ;;
  start-empty) start_empty ;;
  *) fail "Use one of the commands at the top of this file." ;;
esac
