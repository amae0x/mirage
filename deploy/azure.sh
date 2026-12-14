#!/usr/bin/env bash
# Creates the honeypot VM in its own Azure resource group.
#   az login && deploy/azure.sh [region] [size] [zone]
#   az group delete --name mirage        removes everything and stops the costs
set -euo pipefail
cd "$(dirname "$0")"

# A student subscription may use only a few regions, sizes and zones. To see yours:
#   az vm list-skus --location austriaeast --size Standard_B --all --output table
location="${1:-austriaeast}"
size="${2:-Standard_B2ats_v2}"
zone="${3:-2}"
group="mirage"
firewall="mirage-$location"  # Azure remembers the old region of a name for a while, so every region has its own
key="$HOME/.ssh/mirage_azure"

my_ip="$(curl -fsS https://api.ipify.org)"
[[ "$my_ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || { echo "Cannot find out my own address: $my_ip" >&2; exit 1; }
[ -f "$key" ] || ssh-keygen -q -t ed25519 -N "" -C mirage-admin -f "$key"

az group create --name "$group" --location "$location" --output none
az network nsg create --resource-group "$group" --name "$firewall" --output none

rule() { az network nsg rule create --resource-group "$group" --nsg-name "$firewall" --output none "$@"; }
rule --name honeypot --priority 100 --direction Inbound --access Allow --protocol Tcp \
     --source-address-prefixes Internet --destination-port-ranges 22
rule --name admin --priority 110 --direction Inbound --access Allow --protocol Tcp \
     --source-address-prefixes "$my_ip/32" --destination-port-ranges 22022
# The VM may download updates and nothing else: no SSH, mail or floods towards other people
rule --name updates --priority 100 --direction Outbound --access Allow --protocol Tcp \
     --destination-address-prefixes Internet --destination-port-ranges 80 443
rule --name no-way-out --priority 110 --direction Outbound --access Deny --protocol '*' \
     --destination-address-prefixes Internet --destination-port-ranges '*'

az vm create --resource-group "$group" --name mirage-vm --image Ubuntu2404 --size "$size" --zone "$zone" \
    --admin-username ops --ssh-key-values "$key.pub" --custom-data cloud-init.yaml \
    --nsg "$firewall" --public-ip-sku Standard --storage-sku StandardSSD_LRS \
    --query '{address: publicIpAddress, state: powerState}' --output table
