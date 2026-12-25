# shellcheck shell=bash disable=SC2154
# Sourced by platform.sh. Backs up the products' files, which are not part of the cluster's database, and brings them back.
# A backup is one encrypted archive for each product: PRODUCT/TIME-DISKSIZE-KEYVERSION.tar.gz.age

# Encrypts the files before they leave the VM, so access to the storage alone opens nothing. A new cluster makes a new key. The vault
# keeps every version under one name, so older backups stay readable.
readonly files_key=$state/files-key
readonly last_file_save=/data/last-save-files
readonly restore_mount=/run/platform-restore
# Azure takes at most 5,000 MiB in one upload.
readonly largest_backup=$((4900 * 1024 ** 2))
# Stays free on the system disk while files are copied there.
readonly room_for_system=$((2 * 1024 ** 3))

# Writes the names of all file backups, oldest first.
list_file_backups() {
  list_blobs "$FILES_URL" '[a-z0-9-]+/\d{8}T\d{6}Z-\d+[MG]i-[0-9a-f]{32}\.tar\.gz\.age' > "$work/file-backups"
}

save_files() {
  local failed="" product status version=""
  if [[ -e $on_hold ]]; then
    echo "The cluster is on hold, so no files were saved."
    return
  fi
  mountpoint --quiet /data || fail "The data disk is not mounted."
  require_known_files
  if [[ -s $work/volumes ]]; then
    [[ -e $files_key ]] || age-keygen -o "$files_key" 2> /dev/null
    version=$(save_secret files-key "$files_key")
  fi

  while read -r product; do
    # One product must not stop the backup of the others. Not part of a condition, because bash would then ignore errors inside.
    set +e
    (
      set -e
      save_product "$product" "$version"
    )
    status=$?
    set -e
    ((status == 0)) || failed+=" $product"
  done < <(cut -f1 "$work/volumes" | uniq)
  [[ -z $failed ]] || fail "The files of these products were not saved:$failed"
  touch "$last_file_save"
  echo "Saved the files of every product."
}

# The volumes say what must be there. A disk or a backup without a volume means that something was lost.
require_known_files() {
  local image product
  list_volumes
  list_file_backups
  for image in "$disks"/*.img; do
    [[ -e $image ]] || continue
    require_volume "$(basename "$image" .img)"
  done
  while read -r product; do
    require_volume "$product"
  done < <(cut -d/ -f1 "$work/file-backups" | uniq)
}

require_volume() {
  grep -q "^$1"$'\t' "$work/volumes" || fail "$1 has a disk or a backup, but no volume. Run the platform workflow with products."
}

save_product() {
  local product=$1 version=$2 app apps=() copy name size volumes
  local target=$work/copy archive=$work/files.age
  require_mounted_disk "$product"
  volumes=$(grep "^$product"$'\t' "$work/volumes")
  while read -r _ app _ copy _; do
    require_folder "$product" "$app"
    apps+=("$app:$copy")
  done <<< "$volumes"
  size=$(awk 'NR == 1 { print $3 }' <<< "$volumes")

  rm -rf "$target" "$archive"
  mkdir "$target"
  require_room_to_copy "$product"
  copy_apart "$products/$product" "$target" "${apps[@]}"
  for app in "${apps[@]}"; do
    [[ -d $target/${app%%:*} ]] || fail "The backup of $product misses ${app%%:*}."
  done
  tar -C "$target" --numeric-owner -cz . | age --encrypt --recipient "$(age-keygen -y "$files_key")" -o "$archive"
  confirm_archive "$archive" "$files_key" "$target"
  (($(stat --format %s "$archive") <= largest_backup)) || fail "The backup of $product is too large for one upload."

  name=$product/$(date -u +%Y%m%dT%H%M%SZ)-$size-$version.tar.gz.age
  upload "$archive" "$FILES_URL/$name" application/octet-stream
  rm -rf "$target" "$archive"
  echo "Saved $name."
}

# A copy and its archive.
require_room_to_copy() {
  local free used
  used=$(df --output=used --block-size=1 "$products/$1" | tail -n 1)
  free=$(df --output=avail --block-size=1 "$work" | tail -n 1)
  ((free - 2 * used >= room_for_system)) || fail "The system disk has no room to copy the files of $1."
}

# An app controls its files, so the copy is made where nothing else can be read: no keys, no other product and no network.
copy_apart() {
  local source=$1 target=$2
  shift 2
  systemd-run --quiet --wait --pipe --collect --property=TemporaryFileSystem=/:ro \
    --property="BindReadOnlyPaths=/usr /bin /lib -/lib64 $source:/source" --property="BindPaths=$target:/target" \
    --property=PrivateNetwork=yes --property=PrivateDevices=yes --property=NoNewPrivileges=yes \
    --property="CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER" --property=RuntimeMaxSec=1h \
    /usr/bin/python3 -I /usr/local/lib/platform/copy-files.py /source /target "$@" < /dev/null
}

# Reads the archive back and compares how many files, folders and links it holds.
confirm_archive() {
  local archive=$1 key=$2 folder=$3 expected found
  expected=$(find "$folder" -printf x | wc -c)
  found=$(age --decrypt --identity "$key" "$archive" | tar -tz | wc -l)
  ((found == expected)) || fail "The archive holds $found of $expected files."
}

# Puts the files on a new disk, which gets its name only when it is complete. Never touches a disk that exists.
restore_files() {
  local product=${1:-} backup=${2:-} image size status version
  [[ $product =~ ^[a-z0-9-]+$ ]] || fail "Use: platform.sh restore-files PRODUCT [BACKUP]"
  image=$disks/$product.img
  mountpoint --quiet /data || fail "The data disk is not mounted."
  [[ ! -e $image ]] || fail "$image exists. Set it aside first. See the README."
  ! mountpoint --quiet "$products/$product" || fail "$products/$product is still mounted. Unmount it first."

  list_file_backups
  if [[ -z $backup ]]; then
    backup=$(grep "^$product/" "$work/file-backups" | tail -n 1) || fail "There is no backup of the files of $product."
  fi
  if [[ $backup != "$product"/* ]] || ! grep -qxF "$backup" "$work/file-backups"; then
    fail "There is no backup $backup of $product."
  fi
  [[ $backup =~ -([0-9]+[MG]i)-([0-9a-f]{32})\.tar\.gz\.age$ ]]
  size=$(numfmt --from=iec-i "${BASH_REMATCH[1]}")
  version=${BASH_REMATCH[2]}
  require_room "$image" "$size"
  read_secret "files-key/$version" "$work/files-key"
  [[ -e $work/files-key ]] || fail "The vault does not have the key for $backup."
  status=$(storage "$work/files.age" "$FILES_URL/$backup")
  [[ $status == 200 ]] || fail "Downloading $backup failed: HTTP $status"

  unpack_on_new_disk "$image" "$size"
  mount_product_disk "$product"
  echo "Restored $backup:"
  ls "$products/$product"
}

unpack_on_new_disk() {
  local image=$1 size=$2
  if mountpoint --quiet "$restore_mount"; then
    umount "$restore_mount"
  fi
  make_disk_image "$image.new" "$size"
  mkdir -p "$restore_mount"
  mount -o loop,nodev,nosuid "$image.new" "$restore_mount"
  rmdir "$restore_mount/lost+found"
  age --decrypt --identity "$work/files-key" "$work/files.age" |
    tar -xzp --same-owner --numeric-owner -C "$restore_mount"
  confirm_archive "$work/files.age" "$work/files-key" "$restore_mount"
  sync --file-system "$restore_mount"
  umount "$restore_mount"
  reserve_room "$image.new"
  mv "$image.new" "$image"
  sync --file-system "$disks"
}

# Before a restored cluster starts, every product with a backup needs its files.
require_restored_files() {
  local product
  list_file_backups
  while read -r product; do
    require_mounted_disk "$product"
  done < <(cut -d/ -f1 "$work/file-backups" | uniq)
}
