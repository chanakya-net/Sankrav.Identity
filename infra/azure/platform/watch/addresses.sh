#!/bin/bash
# Checks from outside that every address in addresses.txt answers and that its certificate is not about to expire.
set -euo pipefail
cd "$(dirname "$0")"

# cert-manager renews a certificate when a third of its life is left: 30 days now, and 15 days once Let's Encrypt issues them for 45.
readonly days_left=10
failed=0

problem() {
  echo "::error::$1"
  failed=1
}

# A release may interrupt an app for a few seconds, so this tries for about a minute. Being sent to another address is no answer.
answers() {
  local status
  status=$(curl -sSf --retry 6 --retry-delay 10 --retry-all-errors --max-time 10 --output /dev/null --write-out '%{http_code}' "$1") &&
    [[ $status == 2?? ]]
}

urls=$(grep -v '^#' "${1:-addresses.txt}") || { echo "::error::There are no addresses to check."; exit 1; }

while read -r url; do
  if [[ $url != https://* ]]; then
    problem "This is not a web address: $url"
    continue
  fi
  if ! answers "$url"; then
    problem "$url does not answer."
  fi
  host=$(cut -d/ -f3 <<< "$url")
  if ! openssl s_client -connect "$host:443" -servername "$host" < /dev/null 2> /dev/null |
    openssl x509 -noout -checkend $((days_left * 86400)) > /dev/null; then
    problem "The certificate of $host expires within $days_left days or is missing."
  fi
done <<< "$urls"

exit "$failed"
