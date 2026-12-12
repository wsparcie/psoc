#!/usr/bin/env bash
# Install the pinned scanner binaries used by the job workers.
# Run in a container/VM with Go; nmap is installed via apt (root required).
set -euo pipefail

BIN="${TOOLS_BIN:-$HOME/.local/bin}"
mkdir -p "$BIN"
export GOBIN="$BIN"

echo "== ProjectDiscovery tools =="
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0
go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.8.0
go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0
go install github.com/projectdiscovery/httpx/cmd/httpx@v1.13.0
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1

echo "== ffuf =="
go install github.com/ffuf/ffuf/v2@v2.1.0

echo "== gitleaks =="
go install github.com/gitleaks/gitleaks/v8@v8.30.1

echo "== trufflehog (prebuilt) =="
TH_VERSION=3.100.1
TH_SHA256=b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69
curl -fsSL -o /tmp/trufflehog.tgz \
  "https://github.com/trufflesecurity/trufflehog/releases/download/v${TH_VERSION}/trufflehog_${TH_VERSION}_linux_amd64.tar.gz"
echo "${TH_SHA256}  /tmp/trufflehog.tgz" | sha256sum -c
tar xzf /tmp/trufflehog.tgz -C "$BIN" trufflehog
rm -f /tmp/trufflehog.tgz

echo "== nmap =="
sudo apt-get update -qq && sudo apt-get install -y -qq nmap

echo "Installed into $BIN:"
ls -1 "$BIN"/{subfinder,dnsx,naabu,katana,httpx,nuclei,ffuf,gitleaks,trufflehog,nmap} 2>/dev/null || true
