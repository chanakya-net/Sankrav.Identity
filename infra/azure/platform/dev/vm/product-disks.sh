# shellcheck shell=bash disable=SC2154
# Sourced by platform.sh. Each product with files has its own small disk: a file of fixed size on the data disk, mounted at
# /data/products/PRODUCT. A product that fills it cannot take the room of the cluster's database or of another product.
#
# The size comes from the product's volumes in the cluster, which only the platform workflow may change. Once a folder was made, the
# volume says so, and a missing one is an error: an app that starts with an empty folder would create new login keys or a new ledger.

readonly disks=/data/disks
readonly made=platform.sankrav.com/made
# Stays free for the cluster's database when a product gets a disk.
readonly room_for_cluster=$((5 * 1024 ** 3))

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

mount_product_disks() {
  local image
  for image in "$disks"/*.img; do
    if [[ -e $image ]]; then
      mount_product_disk "$(basename "$image" .img)"
    fi
  done
}

make_product_disk() {
  local product=$1 size=$2 image=$disks/$1.img
  require_room "$product" "$size"
  mkdir -p "$disks"
  rm -f "$image.new"
  fallocate --length "$size" "$image.new"
  mkfs.ext4 -q "$image.new"
  mv "$image.new" "$image"
  mount_product_disk "$product"
  echo "Made a disk of $((size / 1024 ** 2)) MB for $product."
}

grow_product_disk() {
  local product=$1 size=$2 image=$disks/$1.img current device
  current=$(stat -c %s "$image")
  if ((size > current)); then
    require_room "$product" $((size - current))
    fallocate --length "$size" "$image"
    device=$(findmnt --noheadings --output SOURCE "$products/$product")
    losetup --set-capacity "$device"
    resize2fs "$device" 2> /dev/null
  fi
}

require_room() {
  local free
  free=$(df --output=avail --block-size=1 /data | tail -n 1)
  ((free - $2 >= room_for_cluster)) || fail "The data disk has no room for the files of $1."
}

# Runs every minute and makes the folders of new volumes. Until then their apps wait.
prepare_folders() {
  local name product app size was_made disk_was_made
  k3s kubectl get persistentvolumes --selector platform.sankrav.com/product --output json > "$work/volumes"
  jq -r --arg made "$made" '.items | group_by(.metadata.labels["platform.sankrav.com/product"])[]
    | any(.metadata.annotations[$made]) as $any_made
    | .[] | [.metadata.name, .metadata.labels["platform.sankrav.com/product"], (.spec.local.path | split("/") | last),
      .metadata.annotations["platform.sankrav.com/disk"], (.metadata.annotations[$made] // "no"), $any_made] | @tsv' \
    "$work/volumes" > "$work/folders"
  while read -r name product app size was_made disk_was_made; do
    size=$(numfmt --from=iec-i "$size")
    if [[ -e $disks/$product.img ]]; then
      mount_product_disk "$product"
      grow_product_disk "$product" "$size"
    elif [[ $disk_was_made == true ]]; then
      fail "The disk of $product is missing. Restore its files."
    else
      make_product_disk "$product" "$size"
    fi
    if [[ $was_made == no ]]; then
      install -d -m 755 "$products/$product/$app"
      sync --file-system "$products/$product"
      k3s kubectl annotate persistentvolume "$name" "$made=$(date -u +%Y-%m-%d)" > /dev/null
    fi
    [[ -d $products/$product/$app ]] || fail "The folder $products/$product/$app is missing. Restore its files."
  done < "$work/folders"
}
