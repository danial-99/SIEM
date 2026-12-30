#!/usr/bin/env bash
# Sets up a single-node Wazuh 5.0.0 lab (indexer + manager + dashboard) with
# generated certificates and random passwords. Run as root on a Linux host
# (on the laptop: the Ubuntu WSL distro with Docker Desktop integration).
#
#   sudo bash setup-wazuh.sh <agent-address> [<extra-agent-address> ...]
#
# <agent-address> is the IP that Wazuh agents will connect to (this machine's LAN IP).
# Safe to re-run: existing certificates and passwords are kept.
set -euo pipefail

WAZUH_VERSION="v5.0.0"
CERT_TOOL_URL="https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-5.0.0.sh"
# sha256 of the cert tool reviewed for this project (2026-12-29). A new download must match.
CERT_TOOL_SHA256="087ad70b9a5e5801c9958e525f1a6b2b44b1f4d8b24ef291c4dc37426612de8a"
BASE_DIR="${CG_WAZUH_DIR:-/opt/companyguard}"
HERE="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)." >&2; exit 1; }
[ $# -ge 1 ] || { echo "Usage: $0 <agent-address> [<extra-agent-address> ...]" >&2; exit 1; }
AGENT_IP="$1"; shift

current=$(cat /proc/sys/vm/max_map_count)
if [ "$current" -lt 262144 ]; then
  sysctl -w vm.max_map_count=262144
  echo "vm.max_map_count=262144" > /etc/sysctl.d/99-wazuh-max-map-count.conf
fi

mkdir -p "$BASE_DIR"
cd "$BASE_DIR"
if [ ! -d wazuh-docker ]; then
  git clone -q --depth 1 -b "$WAZUH_VERSION" https://github.com/wazuh/wazuh-docker.git
fi
cd wazuh-docker/single-node

if [ ! -f wazuh-certs-tool.sh ]; then
  curl -fsS -o wazuh-certs-tool.sh "$CERT_TOOL_URL"
fi
echo "${CERT_TOOL_SHA256}  wazuh-certs-tool.sh" | sha256sum -c - >/dev/null \
  || { echo "wazuh-certs-tool.sh checksum mismatch: review the new version before using it." >&2; exit 1; }

if [ ! -f config/root-ca/certs/root-ca.pem ]; then
  cat > config.yml <<YML
nodes:
  indexer:
    - name: wazuh.indexer
      dns: "wazuh.indexer"
  manager:
    - name: wazuh.manager
      ip: "${AGENT_IP}"
      dns:
        - "wazuh.manager"
  dashboard:
    - name: wazuh.dashboard
      dns: "wazuh.dashboard"
YML
  san=(--agent-san "$AGENT_IP")
  for extra in "$@"; do san+=(--agent-san "$extra"); done
  # "localhost" lets admin tools on this host call the manager API over TLS.
  bash ../tools/utils/deployment/certificates-conf.sh --cert --copy --priv "${san[@]}" --api-san localhost
else
  echo "Certificates already exist, keeping them."
fi

if [ ! -f config/credentials/indexer.env ]; then
  bash ../tools/utils/deployment/credentials-conf.sh
else
  echo "Credentials already exist, keeping them."
fi

cp "$HERE/docker-compose.override.yml" ./docker-compose.override.yml
docker compose up -d
echo
echo "Started. The first start takes about 2-5 minutes."
echo "Status:    docker compose -f $PWD/docker-compose.yml ps"
echo "Dashboard: https://localhost:8443  (user: admin)"
echo "Password:  grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' $PWD/config/credentials/indexer.env | cut -d= -f2-"
