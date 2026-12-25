# shellcheck shell=bash disable=SC2154
# Sourced by platform.sh. Prepares the data disk, and stops rather than touch a disk it does not recognise.

readonly disk_label=sankrav-data

mount_data_disk() {
  local contents uuid mounted expected
  [[ -b $DATA_DISK ]] || fail "The data disk is not attached yet."
  contents=$(wipefs --noheadings --output TYPE,LABEL "$DATA_DISK" | xargs)
  if [[ -z $contents ]]; then
    format_new_disk
  elif [[ $contents != "ext4 $disk_label" ]]; then
    fail "This is not the platform's data disk. It holds: $contents"
  fi

  if ! mountpoint --quiet /data; then
    uuid=$(blkid --probe --match-tag UUID --output value "$DATA_DISK")
    sed -i '\# /data ext4 #d' /etc/fstab
    echo "UUID=$uuid /data ext4 defaults,noatime,nofail 0 2" >> /etc/fstab
    systemctl daemon-reload
    mkdir -p /data
    mount /data
  fi
  mounted=$(mountpoint --fs-devno /data)
  expected=$(mountpoint --devno "$DATA_DISK")
  [[ $mounted == "$expected" ]] || fail "/data is mounted from another disk."
}

# Reads the whole disk once, which takes about five minutes for 32 GB. A damaged disk can start with zeros and still hold data.
format_new_disk() {
  local size
  size=$(blockdev --getsize64 "$DATA_DISK")
  echo "Checking that all $size bytes of the new data disk are empty."
  cmp --silent --bytes="$size" "$DATA_DISK" /dev/zero || fail "The data disk is not empty or not readable. It was not changed."
  mkfs.ext4 -q -L "$disk_label" "$DATA_DISK"
}
