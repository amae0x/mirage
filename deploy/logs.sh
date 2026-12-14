#!/usr/bin/env bash
# Copies the honeypot's logs to data/cloud/logs and lists the sessions.
# The logs hold addresses and passwords of real people: data/ is never committed.
set -euo pipefail
cd "$(dirname "$0")/.."

group="mirage"
address="$(az vm show --show-details --resource-group "$group" --name mirage-vm --query publicIps --output tsv)"
firewall="$(az network nsg list --resource-group "$group" --query '[0].name' --output tsv)"

# The admin port is open only for one address, and home addresses change
my_ip="$(curl -fsS https://api.ipify.org)"
[[ "$my_ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || { echo "Cannot find out my own address: $my_ip" >&2; exit 1; }
az network nsg rule update --resource-group "$group" --nsg-name "$firewall" --name admin \
    --source-address-prefixes "$my_ip/32" --output none

mkdir -p data/cloud/logs && chmod 700 data data/cloud
ssh -i "$HOME/.ssh/mirage_azure" -o IdentitiesOnly=yes -o ConnectTimeout=15 -p 22022 "ops@$address" \
    'sudo tar -C /var/lib/mirage/logs -cz .' | tar -C data/cloud/logs -xz --no-same-owner

MIRAGE_DATA_DIR=data/cloud python3 tools/replay.py
