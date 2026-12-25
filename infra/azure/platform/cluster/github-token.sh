#!/bin/bash
# Gives kubectl and helm a new GitHub token whenever the last one is about to expire. GitHub's tokens last five minutes.
set -euo pipefail
curl -sSf --retry 3 --max-time 20 -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sankrav-dev-k3s" |
  jq -e '{
    apiVersion: "client.authentication.k8s.io/v1",
    kind: "ExecCredential",
    status: { token: (.value // error("GitHub gave no token")), expirationTimestamp: (now + 240 | todate) }
  }'
