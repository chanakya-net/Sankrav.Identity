# shellcheck shell=bash disable=SC2154
# Sourced by platform.sh. Calls Azure as the VM's own identity.

# Prints the HTTP status. The answer goes to the given file.
azure() {
  local resource=$1 answer=$2 token
  shift 2
  token=$(curl -sSf --retry 5 --max-time 30 -H Metadata:true --get http://169.254.169.254/metadata/identity/oauth2/token \
    -d api-version=2018-02-01 -d client_id="$IDENTITY_ID" --data-urlencode "resource=$resource" | jq -er .access_token)
  curl -sS --retry 5 --max-time 600 -o "$answer" -w '%{http_code}' \
    --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") "$@"
}

storage() {
  local now
  now=$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S GMT')
  azure https://storage.azure.com/ "$@" -H 'x-ms-version: 2023-11-03' -H "x-ms-date: $now"
}

# Leaves no file if the vault says that the secret does not exist. Any other problem stops the script.
read_secret() {
  local name=$1 file=$2 status
  status=$(azure https://vault.azure.net "$work/answer" "$VAULT_URL/secrets/$name?api-version=7.4")
  case $status in
    200) jq -ej .value "$work/answer" > "$file" ;;
    404) rm -f "$file" ;;
    *) fail "Reading $name from the vault failed: HTTP $status" ;;
  esac
}

# Prints the version that holds this content. Writes only if the content changed.
save_secret() {
  local name=$1 file=$2 size status
  size=$(stat -c %s "$file")
  # Key Vault refuses more than 25 KB.
  [[ $size -le 20000 ]] || fail "$name has grown to $size bytes, which is close to the vault's limit."

  read_secret "$name" "$work/current"
  if ! cmp -s "$file" "$work/current"; then
    jq -n --rawfile value "$file" '{value: $value}' > "$work/request"
    status=$(azure https://vault.azure.net "$work/answer" -X PUT -H 'Content-Type: application/json' \
      --data-binary "@$work/request" "$VAULT_URL/secrets/$name?api-version=7.4")
    [[ $status == 200 ]] || fail "Saving $name in the vault failed: HTTP $status"
  fi
  jq -er '.id | split("/") | last' "$work/answer"
}

upload() {
  local file=$1 url=$2 type=$3 status
  status=$(storage "$work/answer" -X PUT -H 'x-ms-blob-type: BlockBlob' -H "Content-Type: $type" --upload-file "$file" "$url")
  [[ $status == 201 ]] || fail "Uploading $url failed: HTTP $status"
}

# Prints the newest backup of the cluster, or nothing if Azure confirms that there is none.
newest_backup() {
  list_blobs "$BACKUP_URL" '\d{8}T\d{6}Z-[0-9a-f]{32}\.db\.gz' > "$work/backups"
  tail -n 1 "$work/backups"
}

# Prints the sorted names in a container. A name that does not match the pattern, or anything else unexpected, stops the script.
list_blobs() {
  local url=$1 pattern=$2 status
  status=$(storage "$work/list.xml" "$url?restype=container&comp=list")
  [[ $status == 200 ]] || fail "Listing the backups failed: HTTP $status"
  python3 -I - "$work/list.xml" "$pattern" << 'PYTHON'
import re, sys
import xml.etree.ElementTree as xml

answer = xml.parse(sys.argv[1]).getroot()
if answer.tag != "EnumerationResults" or answer.find("Blobs") is None or answer.findtext("NextMarker"):
    sys.exit("Azure did not return a complete list of backups.")
names = sorted(blob.findtext("Name") or "" for blob in answer.findall("Blobs/Blob"))
if not all(re.fullmatch(sys.argv[2], name) for name in names):
    sys.exit("The backup storage holds a file that is not a backup.")
for name in names:
    print(name)
PYTHON
}
