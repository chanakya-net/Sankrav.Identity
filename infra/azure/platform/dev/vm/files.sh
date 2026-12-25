# shellcheck shell=bash disable=SC2154
# Sourced by platform.sh. Backs up the products' files in /data/products, which are not part of the cluster's database.

readonly products=/data/products
# Encrypts the files before they leave the VM. It is saved with the cluster's credentials, so storage access alone opens nothing.
readonly files_key=$state/files-key

create_files_key() {
  if [[ ! -e $files_key ]]; then
    age-keygen -o "$files_key" 2> /dev/null
  fi
}

# The name of a backup holds the version of the credentials with its key: TIME-VERSION.tar.gz.age
save_files() {
  local name version
  if [[ -e $on_hold ]]; then
    echo "The cluster is on hold, so no files were saved."
    return
  fi
  mountpoint --quiet /data || fail "The data disk is not mounted."
  mount_product_disks
  if ! compgen -G "$products/*/*" > /dev/null; then
    [[ -z $(newest_backup "$FILES_URL" tar.gz.age) ]] || fail "$products is empty, but there is a backup of it. Were the files lost?"
    mark_saved files
    echo "No product keeps files yet."
    return
  fi

  read_secret k3s-credentials "$work/credentials"
  version=$(jq -er '.id | split("/") | last' "$work/answer")
  unpack_credentials "$work/credentials" "$work/saved"
  cmp -s "$files_key" "$work/saved/files-key" || fail "The vault does not have the key for the files. Run save first."

  python3 -I /usr/local/lib/platform/copy-files.py "$products" "$work/files"
  tar -C "$work/files" -cz . | age --encrypt --recipient "$(age-keygen -y "$files_key")" -o "$work/files.age"
  name=$(date -u +%Y%m%dT%H%M%SZ)-$version.tar.gz.age
  upload "$work/files.age" "$FILES_URL/$name" application/octet-stream
  mark_saved files
  echo "Saved the products' files as $name."
}

# Never overwrites a file. If the products' folder exists, the restored one is put next to it.
restore_files() {
  local backup=${1:-} restored status target version
  target=/data/products.restored-$(date -u +%Y%m%dT%H%M%SZ)
  if [[ -z $backup ]]; then
    backup=$(newest_backup "$FILES_URL" tar.gz.age)
  fi
  [[ $backup =~ ^[0-9]{8}T[0-9]{6}Z-([0-9a-f]{32})\.tar\.gz\.age$ ]] || fail "There is no such backup of the products' files."
  version=${BASH_REMATCH[1]}

  read_secret "k3s-credentials/$version" "$work/credentials"
  [[ -e $work/credentials ]] || fail "The vault does not have the key for $backup. Recover k3s-credentials first."
  unpack_credentials "$work/credentials" "$work/saved"
  status=$(storage "$work/files.age" "$FILES_URL/$backup")
  [[ $status == 200 ]] || fail "Downloading $backup failed: HTTP $status"
  age --decrypt --identity "$work/saved/files-key" -o "$work/files.tar.gz" "$work/files.age"

  restored=/data/products.incomplete
  rm -rf "$restored"
  mkdir -m 755 "$restored"
  tar -xzp --same-owner -C "$restored" -f "$work/files.tar.gz"
  sync --file-system "$restored"
  mv --no-target-directory "$restored" "$target"
  if [[ ! -e $products ]]; then
    put_on_new_disks "$target"
    target=$products
  fi
  echo "Restored $backup to $target:"
  find "$target" -mindepth 2 -maxdepth 2 -type d | sort
}

# The disks are just large enough. They grow to the product's size once the cluster runs. If this is interrupted, remove
# $products and $disks and restore again.
put_on_new_disks() {
  local folder size
  for folder in "$1"/*; do
    size=$(du --summarize --block-size=1 "$folder" | cut -f1)
    make_product_disk "${folder##*/}" $((size * 5 / 4 + 64 * 1024 ** 2))
    cp --archive "$folder/." "$products/${folder##*/}/"
  done
  sync --file-system "$products"
  rm -rf "$1"
}
