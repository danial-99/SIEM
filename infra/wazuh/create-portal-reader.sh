#!/usr/bin/env bash
# Creates the read-only indexer user the portal's Search page uses, and turns Search on in .env.
# The user can only read wazuh-* indices: no writes, no deletes, no security or cluster settings.
#
#   wsl -u root bash infra/wazuh/create-portal-reader.sh
#   docker compose up -d backend        # (from the repo, in PowerShell) to load the new settings
#
# Safe to re-run: it resets the reader's password and updates .env. No password is printed.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
WAZUH="${CG_WAZUH_DIR:-/opt/companyguard}/wazuh-docker/single-node"
ENV_FILE="$REPO/.env"
C=single-node-wazuh.indexer
USER_NAME=companyguard_reader

[ "$(id -u)" -eq 0 ] || { echo "Run as root (wsl -u root ...)." >&2; exit 1; }
[ -f "$ENV_FILE" ] || { echo "$ENV_FILE is missing. Run infra/make-portal-env.sh first." >&2; exit 1; }
ADMIN_PW=$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' "$WAZUH/config/credentials/indexer.env" | cut -d= -f2-)
[ -n "$ADMIN_PW" ] || { echo "Indexer admin password not found in $WAZUH/config/credentials/indexer.env" >&2; exit 1; }

rand() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
READER_PW="Cg.$(rand 28)-7x"

# Calls the security API inside the indexer container. Credentials and body go through stdin (curl -K -),
# so they never show up in a process list or in shell history.
api() {
  local method=$1 path=$2 body=$3
  local esc_pw esc_body
  esc_pw=$(printf '%s' "$ADMIN_PW" | sed 's/\\/\\\\/g; s/"/\\"/g')
  # A curl config value must stay on one line: drop the newlines of the pretty-printed JSON.
  esc_body=$(printf '%s' "$body" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g')
  # The indexer certificate only names "wazuh.indexer" (not localhost), so use that name for TLS to verify.
  printf 'user = "admin:%s"\nrequest = "%s"\nheader = "Content-Type: application/json"\ndata-binary = "%s"\nurl = "https://wazuh.indexer:9200%s"\n' \
    "$esc_pw" "$method" "$esc_body" "$path" \
  | docker exec -i "$C" curl -s -o /dev/null -w '%{http_code}' \
      --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem -K -
}

check() { case "$1" in 200|201) ;; *) echo "Failed: $2 (HTTP $1)" >&2; exit 1 ;; esac; }

# Pre-flight without credentials: TLS must verify and the indexer must answer (401 = up, needs login).
probe=$(docker exec "$C" curl -s -o /dev/null -w '%{http_code}' --cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem https://wazuh.indexer:9200/ || true)
[ "$probe" = "401" ] || { echo "The indexer is not reachable over verified TLS (HTTP $probe). Is Wazuh running? (start-lab.ps1)" >&2; exit 1; }

check "$(api PUT /_plugins/_security/api/roles/$USER_NAME '{
  "description": "CompanyGuard portal: read-only search on Wazuh data",
  "cluster_permissions": ["cluster_composite_ops_ro"],
  "index_permissions": [{
    "index_patterns": ["wazuh-*", ".ds-wazuh-*"],
    "allowed_actions": ["read", "indices:admin/resolve/index"]
  }]
}')" "create role"

check "$(api PUT /_plugins/_security/api/internalusers/$USER_NAME "{
  \"password\": \"$READER_PW\",
  \"description\": \"CompanyGuard portal (read-only)\"
}")" "create user"

check "$(api PUT /_plugins/_security/api/rolesmapping/$USER_NAME "{\"users\": [\"$USER_NAME\"]}")" "map role"

# Update .env without printing the password.
tmp=$(mktemp)
grep -v -E '^(CG_INDEXER_ENABLED|CG_INDEXER_PASSWORD)=' "$ENV_FILE" > "$tmp" || true
printf 'CG_INDEXER_ENABLED=true\nCG_INDEXER_PASSWORD=%s\n' "$READER_PW" >> "$tmp"
cat "$tmp" > "$ENV_FILE"
rm -f "$tmp"

echo "Created read-only user '$USER_NAME' and turned on Search in .env."
echo "Now reload the portal API:  docker compose up -d backend"
