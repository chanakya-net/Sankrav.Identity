# shellcheck shell=bash disable=SC2154
# Sourced by platform.sh. Each product with files has its own small disk: a file of fixed size on the data disk, mounted at
# /data/products/PRODUCT. A product that fills it cannot take the room of the cluster's database or of another product.
#
# Sizes and folders come from the product's volumes in the cluster, which only the platform workflow may change. An app that starts
# with an empty folder would create new login keys or a new ledger. So a disk or folder that existed before is never made again, and
# the folders on a disk must be the ones that the cluster lists.

readonly products=/data/products
readonly disks=/data/disks
readonly made=platform.sankrav.com/made
# Without "noinit_itable", ext4 clears its tables in the background after it grew, and gives their room back while doing so.
readonly disk_options=loop,nodev,nosuid,noatime,noinit_itable
# Stays free for the cluster's database when a product gets a disk.
readonly room_for_cluster=$((5 * 1024 ** 3))

# Every list goes into a file before it is used. Bash does not notice when a command inside <(...) fails, and half a list looks complete.

# Runs a step for each product. One with a problem does not stop the others, but the result is a failure.
for_each_product() {
  local step=$1 failed="" product status
  shift
  for product in "$@"; do
    # Not part of a condition, because bash would then ignore errors inside.
    set +e
    (
      set -e
      "$step" "$product"
    )
    status=$?
    set -e
    ((status == 0)) || failed+=" $product"
  done
  [[ -z $failed ]] || fail "This did not work for:$failed"
}

# Writes one line for each app that keeps files: PRODUCT APP SIZE COPY VOLUME MADE. COPY is "live" or "export", see copy-files.py.
list_volumes() {
  k3s kubectl get persistentvolumes --selector platform.sankrav.com/product --output json > "$work/volumes.json"
  jq -r --arg made "$made" '.items | sort_by(.metadata.name)[] | .metadata.annotations as $notes | [
      .metadata.labels["platform.sankrav.com/product"], (.spec.local.path | split("/") | last),
      $notes["platform.sankrav.com/disk"], $notes["platform.sankrav.com/copy"], .metadata.name, ($notes[$made] // "no")
    ] | if all(type == "string" and . != "") then @tsv else error("A volume is incomplete: \(.)") end' \
    "$work/volumes.json" > "$work/volumes"
  cut -f1 "$work/volumes" | sort -u > "$work/listed-products"
  mapfile -t listed_products < "$work/listed-products"
}

# Writes the lines of one product, and the names of its apps. The steps for a product start with this.
select_volumes() {
  awk -v product="$1" '$1 == product' "$work/volumes" > "$work/product-volumes"
  [[ -s $work/product-volumes ]] || fail "The cluster lists no volumes of $1."
  cut -f2 "$work/product-volumes" | sort > "$work/product-apps"
}

# All volumes of a product name the size of its one disk.
listed_size() {
  local sizes
  sizes=$(cut -f3 "$work/product-volumes" | sort -u)
  [[ $sizes =~ ^[1-9][0-9]*Gi$ ]] || fail "The volumes of $1 do not agree on one size: ${sizes//$'\n'/, }"
  echo "$sizes"
}

list_disks() {
  local image
  for image in "$disks"/*.img; do
    if [[ -e $image ]]; then
      basename "$image" .img
    fi
  done > "$work/disks"
}

require_room() {
  local free
  free=$(df --output=avail --block-size=1 /data | tail -n 1)
  ((free - $2 >= room_for_cluster)) || fail "The data disk has no room for $1."
}

# How many bytes of a disk are not reserved on the data disk.
missing_room() {
  stat --format '%s %b %B' "$1" | awk '{ missing = $1 - $2 * $3; printf "%.0f\n", (missing > 0 ? missing : 0) }'
}

# ext4 can give room back when it clears blocks of its own. This reserves it again and changes no content.
reserve_room() {
  local image=$1 missing
  missing=$(missing_room "$image")
  if ((missing > 0)); then
    require_room "$image" "$missing"
    fallocate --length "$(stat --format %s "$image")" "$image"
    missing=$(missing_room "$image")
    ((missing == 0)) || fail "The room of $image is not reserved."
  fi
}

# A new disk is called PRODUCT.img.new until it is complete. One that still exists here was interrupted, and would take the room of the
# next attempt.
remove_unfinished_disks() {
  local image
  if mountpoint --quiet "$restore_mount"; then
    image=$(image_behind "$restore_mount" 2> /dev/null) || image=""
    [[ $image == "$disks"/*.img.new ]] || fail "Something else is mounted at $restore_mount. Nothing was changed."
    umount "$restore_mount"
  fi
  rm -f "$disks"/*.img.new
}

make_disk_image() {
  local image=$1 size=$2
  require_room "$image" "$size"
  mkdir -p "$disks"
  fallocate --length "$size" "$image"
  mkfs.ext4 -q -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 "$image"
  reserve_room "$image"
}

# Files in the folder of a disk that is not mounted would be hidden by it.
require_free_folder() {
  local content=""
  ! mountpoint --quiet "$products/$1" || fail "$products/$1 is still mounted. Set the disk aside first."
  if [[ -e $products/$1 ]]; then
    content=$(ls -A "$products/$1")
  fi
  [[ ! -L $products/$1 && -z $content ]] || fail "$products/$1 already holds files that are not on a disk of $1."
}

require_unused() {
  local devices
  devices=$(losetup --associated "$1")
  [[ -z $devices ]] || fail "$1 is still in use."
}

mount_product_disk() {
  local product=$1 image=$disks/$1.img status=0
  if mountpoint --quiet "$products/$product"; then
    return
  fi
  require_free_folder "$product"
  require_unused "$image"
  e2fsck -p "$image" > /dev/null || status=$?
  # 1 means that it repaired something.
  ((status <= 1)) || fail "The disk of $product is damaged. See e2fsck $image."
  install -d -m 755 "$products/$product"
  mount -o "$disk_options" "$image" "$products/$product"
  # It would look like the folder of an app.
  rmdir "$products/$product/lost+found" 2> /dev/null || true
}

mount_product_disks() {
  local names
  list_disks
  mapfile -t names < "$work/disks"
  for_each_product mount_product_disk "${names[@]}"
}

device_of() {
  findmnt --noheadings --output SOURCE --mountpoint "$1"
}

image_behind() {
  losetup --noheadings --output BACK-FILE "$(device_of "$1")"
}

# Confirms that the folder is the product's own disk, and not a folder on the data disk.
require_mounted_disk() {
  local product=$1 image=$disks/$1.img found
  [[ -e $image ]] || fail "The disk of $product is missing. Restore its files."
  mountpoint --quiet "$products/$product" || fail "The disk of $product is not mounted."
  found=$(image_behind "$products/$product")
  [[ $found == "$image" ]] || fail "$products/$product is not the disk of $product."
}

filesystem_size() {
  dumpe2fs -h "$(device_of "$products/$1")" 2> /dev/null |
    awk -F: '$1 == "Block count" { count = $2 } $1 == "Block size" { printf "%.0f\n", count * $2 }'
}

# The disk, its device and its file system have the size that the cluster lists.
require_listed_size() {
  local product=$1 device filesystem image size
  size=$(listed_size "$product")
  size=$(numfmt --from=iec-i "$size")
  image=$(stat --format %s "$disks/$product.img")
  device=$(blockdev --getsize64 "$(device_of "$products/$product")")
  filesystem=$(filesystem_size "$product")
  if [[ $image != "$size" || $device != "$size" || $filesystem != "$size" ]]; then
    fail "The disk of $product should have $size bytes, but has $image, its device $device and its file system $filesystem."
  fi
}

# Also completes a growth that was interrupted.
grow_product_disk() {
  local product=$1 image=$disks/$1.img current device filesystem size
  size=$(listed_size "$product")
  size=$(numfmt --from=iec-i "$size")
  current=$(stat --format %s "$image")
  ((size >= current)) || fail "The disk of $product cannot shrink from $current to $size bytes. Correct limits.files."
  if ((size > current)); then
    require_room "$image" $((size - current))
    fallocate --length "$size" "$image"
  fi
  device=$(device_of "$products/$product")
  current=$(blockdev --getsize64 "$device")
  if ((current < size)); then
    losetup --set-capacity "$device"
  fi
  filesystem=$(filesystem_size "$product")
  if ((filesystem < size)); then
    resize2fs "$device" > /dev/null 2>&1 || fail "The disk of $product did not grow."
  fi
  require_listed_size "$product"
  reserve_room "$image"
}

require_folder() {
  [[ -d $products/$1/$2 && ! -L $products/$1/$2 ]] || fail "The folder $products/$1/$2 is missing. Restore its files."
}

# Everything at the top of a product's disk.
folders_of() {
  find "$products/$1" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort
}

# Fails if the disk holds anything that the cluster does not list. Its files would be in no backup.
require_no_unlisted_folder() {
  local product=$1 unlisted
  folders_of "$product" > "$work/product-folders"
  unlisted=$(comm -23 "$work/product-folders" "$work/product-apps")
  [[ -z $unlisted ]] || fail "The disk of $product holds what the cluster does not list: ${unlisted//$'\n'/, }"
}

# A backup can be older than the cluster, so on a restored disk no missing folder is made.
require_complete_restore() {
  local app
  while read -r app; do
    [[ -d $products/$1/$app ]] || fail "The restored files of $1 have no folder $app. See Restore a product's files in the README."
  done < "$work/product-apps"
}

make_product_disk() {
  local product=$1 image=$disks/$1.img size
  size=$(listed_size "$product")
  require_free_folder "$product"
  list_file_backups
  if grep -qxF "$product" "$work/saved-products"; then
    fail "There is a backup of the files of $product, but no disk. Restore its files."
  fi
  remove_unfinished_disks
  make_disk_image "$image.new" "$(numfmt --from=iec-i "$size")"
  rm -f "$disks/$product.restored"
  mv "$image.new" "$image"
  echo "Made a disk of $size for $product."
}

prepare_product() {
  local app made_before product=$1 volume
  select_volumes "$product"
  if [[ ! -e $disks/$product.img ]]; then
    made_before=$(awk '$6 != "no"' "$work/product-volumes")
    [[ -z $made_before ]] || fail "The disk of $product is missing. Restore its files."
    make_product_disk "$product"
  fi
  mount_product_disk "$product"
  require_mounted_disk "$product"
  grow_product_disk "$product"
  require_no_unlisted_folder "$product"
  if [[ -e $disks/$product.restored ]]; then
    require_complete_restore "$product"
  fi
  while read -r _ app _ _ volume made_before; do
    if [[ $made_before == no && ! -e $products/$product/$app ]]; then
      install -d -m 755 "$products/$product/$app"
      sync --file-system "$products/$product"
    fi
    require_folder "$product" "$app"
    if [[ $made_before == no ]]; then
      k3s kubectl annotate persistentvolume "$volume" "$made=$(date -u +%Y-%m-%d)" > /dev/null < /dev/null
    fi
  done < "$work/product-volumes"
  rm -f "$disks/$product.restored"
}

# Runs every minute and makes the folders of new volumes. Until then their apps wait.
prepare_folders() {
  mountpoint --quiet /data || fail "The data disk is not mounted."
  list_volumes
  for_each_product prepare_product "${listed_products[@]}"
}

# Makes room for a restore. The disk stays on the data disk under another name.
set_aside() {
  local product=${1:-} image mounts target
  [[ $product =~ ^[a-z0-9-]+$ ]] || fail "Use: platform.sh set-aside PRODUCT"
  image=$disks/$product.img
  target=$disks/$product.set-aside-$(date -u +%Y%m%dT%H%M%SZ)
  [[ -e $image ]] || fail "$product has no disk."
  [[ ! -e $target ]] || fail "$target exists."
  if mountpoint --quiet "$products/$product"; then
    require_mounted_disk "$product"
    # Each pod has its own mount of the disk.
    mounts=$(grep -c " $(mountpoint --fs-devno "$products/$product") " /proc/self/mountinfo)
    ((mounts == 1)) || fail "An app of $product still uses the disk. Stop it first."
    umount "$products/$product"
  fi
  require_unused "$image"
  mv "$image" "$target"
  rm -f "$disks/$product.restored"
  echo "Set aside as $target."
}
