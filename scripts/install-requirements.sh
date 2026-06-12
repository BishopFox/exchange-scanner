#!/bin/bash

# This script installs required Debian packages, Python packages, and third-party tools
# If you're running on a different platform or architecture, you'll need to manually
#    install equivalents for your environment

# Set up tools directory
SCRIPT_PATH=$(dirname $(realpath "$0"))
TOOL_PATH="$SCRIPT_PATH/../tools"
mkdir -p $TOOL_PATH

# Python 3, pip, wget, zip, tar
sudo apt-get update && sudo apt-get install -y python3 python3-pip wget zip tar

# Python packages
python3 -m pip install -r "$SCRIPT_PATH/requirements.txt"

# DNSx
GOBIN=$TOOL_PATH go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.3


# Fingerprintx
GOBIN=$TOOL_PATH go install github.com/praetorian-inc/fingerprintx/cmd/fingerprintx@v1.1.19

# Exchange Server version table
python3 $SCRIPT_PATH/get-exchange-versions.py
