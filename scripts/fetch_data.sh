#!/usr/bin/env bash
# Download the datasets into data/. Skips files that are already there.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data

fetch() {  # fetch <url> <file>
    if [[ -f "data/$2" ]]; then echo "have $2"; return; fi
    echo "fetching $2"
    curl -fL --progress-bar -o "data/$2.part" "$1" && mv "data/$2.part" "data/$2"
}

# Recorded attack: Mimikatz dumping LSASS on WORKSTATION5 (OTRF Security Datasets, ~0.7 MB)
fetch https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip lsass.zip
unzip -n -q data/lsass.zip -d data

# MITRE ATT&CK Enterprise, STIX 2.1 (~55 MB). Note the version you use: techniques change.
fetch https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json enterprise-attack.json

# AIT Alert Data Set, labeled alerts (~96 MB). Pass --ait to download it.
if [[ "${1:-}" == "--ait" ]]; then
    fetch https://zenodo.org/records/8263181/files/ait_ads.zip ait_ads.zip
fi
