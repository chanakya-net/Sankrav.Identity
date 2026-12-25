# shellcheck shell=bash disable=SC2154
# Sourced by platform.sh. Each product with files has its own small disk: a file of fixed size on the data disk, mounted at
# /data/products/PRODUCT. A product that fills it cannot take the room of the cluster's database or of another product.
#
# Sizes and folders come from the product's volumes in the cluster, which only the platform workflow may change. An app that starts
# with an empty folder would create new login keys or a new ledger. So a disk or folder that existed before is never made again.

readonly products=/data/products
readonly disks=/data/disks
readonly made=platform.sankrav.com/made
# Stays free for the cluster's database when a product gets a disk.
readonly room_for_cluster=$((5 * 1024 ** 3))

# Writes one line for each app that keeps files: PRODUCT APP SIZE COPY VOLUME MADE ANY_MADE.
# COPY is "live" or "export", see copy-files.py. ANY_MADE says whether the product had a disk before.
list_volumes() {
  k3s kubectl get persistentvolumes --selector platform.sankrav.com/product --output json > "$work/volumes.json"
  jq -r --arg made "$made" '.items | group_by(.metadata.labels["platform.sankrav.com/product"])[]
    | (if any(.metadata.annotations[$made]) then "yes" else "no" end) as $any_made
    | sort_by(.metadata.name)[] | .metadata.annotations as $notes | [
      .metadata.labels["platform.sankrav.com/product"], (.spec.local.path | split("/") | last),
      $notes["platform.sankrav.com/disk"], $notes["platform.sankrav.com/copy"], .metadata.name, ($notes[$made] // "no"), $any_made
    ] | if all(type == "string" and . != "") then @tsv else error("A volume is incomplete: \(.)") end' \
    "$work/volumes.json" > "$work/volumes"
}

require_room() {
  local free
  free=$(df --output=avail --block-size=1 /data | tail -n 1)
  ((free - $2 >= room_for_cluster)) || fail "The data disk has no room for $1."
}

# How many bytes of a disk are not reserved on the data disk.
missing_room() {
  stat --format '%s %b %B' "$1" | awk '{ missing = $1 - $2 * $3; print (missing > 0 ? missing : 0) }'
}

# ext4 clears its own tables by giving their room back, when it is made and when it grows. This reserves it again and changes no content.
reserve_room() {
  local image=$1 missing
  missing=$(missing_room "$image")
  if ((missing > 0)); then
    require_room "$image" "$missing"
    fallocate --length "$(stat --format %s "$image")" "$image"
    [[ $(missing_room "$image") == 0 ]] || fail "The room of $image is not reserved."
  fi
}

make_disk_image() {
  local image=$1 size=$2
  rm -f "$image"
  require_room "$image" "$size"
  mkdir -p "$disks"
  fallocate --length "$size" "$image"
  mkfs.ext4 -q -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 "$image"
  reserve_room "$image"
}

mount_product_disk() {
  local product=$1 image=$disks/$1.img status=0
  if mountpoint --quiet "$products/$product"; then
    return
  fi
  e2fsck -p "$image" > /dev/null || status=$?
  # 1 means that it repaired something.
  ((status <= 1)) || fail "The disk of $product is damaged. See e2fsck $image."
  install -d -m 755 "$products/$product"
  mount -o loop,nodev,nosuid,noatime "$image" "$products/$product"
  # It would look like the folder of an app.
  rmdir "$products/$product/lost+found" 2> /dev/null || true
}

# A damaged disk stops only its own product: its folder is missing, so its apps wait, and platform-folders.service reports it.
mount_product_disks() {
  local image status
  for image in "$disks"/*.img; do
    [[ -e $image ]] || continue
    # Not part of a condition, because bash would then ignore errors inside.
    set +e
    (
      set -e
      mount_product_disk "$(basename "$image" .img)"
    )
    status=$?
    set -e
    ((status == 0)) || echo "$image was not mounted."
  done
}

# Confirms that the folder is the product's own disk, and not a folder on the data disk.
require_mounted_disk() {
  local product=$1 image=$disks/$1.img device
  [[ -e $image ]] || fail "The disk of $product is missing. Restore its files."
  device=$(findmnt --noheadings --output SOURCE --mountpoint "$products/$product") || fail "The disk of $product is not mounted."
  [[ $(losetup --noheadings --output BACK-FILE "$device") == "$image" ]] || fail "$products/$product is not the disk of $product."
}

require_folder() {
  [[ -d $products/$1/$2 && ! -L $products/$1/$2 ]] || fail "The folder $products/$1/$2 is missing. Restore its files."
}

# Also completes a growth that was interrupted.
grow_product_disk() {
  local product=$1 size=$2 image=$disks/$1.img current device filesystem
  current=$(stat --format %s "$image")
  if ((size > current)); then
    require_room "$image" $((size - current))
    fallocate --length "$size" "$image"
    current=$size
  fi
  device=$(findmnt --noheadings --output SOURCE --mountpoint "$products/$product")
  if (($(blockdev --getsize64 "$device") < current)); then
    losetup --set-capacity "$device"
  fi
  filesystem=$(dumpe2fs -h "$device" 2> /dev/null | awk -F: '$1 == "Block count" { count = $2 } $1 == "Block size" { print count * $2 }')
  if ((filesystem < current)); then
    resize2fs "$device" > /dev/null 2>&1 || fail "The disk of $product did not grow."
  fi
  reserve_room "$image"
}

make_product_disk() {
  local product=$1 size=$2 image=$disks/$1.img
  if [[ -d $products/$product && -n $(ls -A "$products/$product") ]]; then
    fail "$products/$product already holds files that are not on a disk of $product."
  fi
  list_file_backups
  if grep -q "^$product/" "$work/file-backups"; then
    fail "There is a backup of the files of $product, but no disk. Restore its files."
  fi
  make_disk_image "$image.new" "$size"
  mv "$image.new" "$image"
  echo "Made a disk of $((size / 1024 ** 2)) MB for $product."
}

# Runs every minute and makes the folders of new volumes. Until then their apps wait.
prepare_folders() {
  local any_made app made_before product size volume
  mountpoint --quiet /data || fail "The data disk is not mounted."
  list_volumes
  while read -r product app size _ volume made_before any_made; do
    size=$(numfmt --from=iec-i "$size")
    if [[ ! -e $disks/$product.img ]]; then
      [[ $any_made == no ]] || fail "The disk of $product is missing. Restore its files."
      make_product_disk "$product" "$size"
    fi
    mount_product_disk "$product"
    grow_product_disk "$product" "$size"
    require_mounted_disk "$product"
    if [[ $made_before == no ]]; then
      install -d -m 755 "$products/$product/$app"
      sync --file-system "$products/$product"
      k3s kubectl annotate persistentvolume "$volume" "$made=$(date -u +%Y-%m-%d)" > /dev/null
    fi
    require_folder "$product" "$app"
  done < "$work/volumes"
}
