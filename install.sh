#!/bin/bash

# Bug Bounty Scanner Installation Script
# For Kali Linux and Debian-based systems

set -e

echo "=========================================="
echo "Bug Bounty Scanner - Installation Script"
echo "=========================================="
echo ""

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if running on Linux
if [[ ! "$OSTYPE" == "linux-gnu"* ]]; then
    echo -e "${RED}Error: This script is designed for Linux systems${NC}"
    exit 1
fi

# Check Python version
echo -e "${YELLOW}[*] Checking Python installation...${NC}"
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}Python 3 is not installed${NC}"
    exit 1
fi

PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
echo -e "${GREEN}[+] Python ${PYTHON_VERSION} found${NC}"

# Install Python dependencies
echo ""
echo -e "${YELLOW}[*] Installing Python dependencies...${NC}"
pip3 install -r requirements.txt
echo -e "${GREEN}[+] Python dependencies installed${NC}"

# Install system dependencies
echo ""
echo -e "${YELLOW}[*] Installing system dependencies...${NC}"

# Check if running with sudo
if [[ $EUID -eq 0 ]]; then
    apt-get update
    apt-get install -y dnsutils
else
    echo -e "${YELLOW}[*] Sudo required for system packages${NC}"
    sudo apt-get update
    sudo apt-get install -y dnsutils
fi

echo -e "${GREEN}[+] System dependencies installed${NC}"

# Install optional Go-based tools
echo ""
echo -e "${YELLOW}[*] Optional: Install advanced subdomain enumeration tools${NC}"
read -p "Install Amass, subfinder, and assetfinder? (y/n) " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo -e "${YELLOW}[*] Checking for Go installation...${NC}"

    if ! command -v go &> /dev/null; then
        echo -e "${YELLOW}[*] Go not found. Installing Go...${NC}"

        # Detect architecture
        if [[ $(uname -m) == "x86_64" ]]; then
            GO_ARCH="amd64"
        elif [[ $(uname -m) == "aarch64" ]]; then
            GO_ARCH="arm64"
        else
            echo -e "${RED}Unsupported architecture${NC}"
            GO_ARCH=""
        fi

        if [ -n "$GO_ARCH" ]; then
            GO_VERSION="1.21.0"
            cd /tmp
            wget https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz
            sudo tar -C /usr/local -xzf go${GO_VERSION}.linux-${GO_ARCH}.tar.gz
            echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
            export PATH=$PATH:/usr/local/go/bin
            go version
            echo -e "${GREEN}[+] Go installed${NC}"
        fi
    else
        GO_VERSION=$(go version | awk '{print $3}')
        echo -e "${GREEN}[+] Go ${GO_VERSION} found${NC}"
    fi

    # Install Go-based tools
    echo -e "${YELLOW}[*] Installing Amass...${NC}"
    go install -v github.com/OWASP/Amass/v3/...@latest 2>/dev/null && \
        echo -e "${GREEN}[+] Amass installed${NC}" || \
        echo -e "${YELLOW}[!] Amass installation skipped${NC}"

    echo -e "${YELLOW}[*] Installing subfinder...${NC}"
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>/dev/null && \
        echo -e "${GREEN}[+] subfinder installed${NC}" || \
        echo -e "${YELLOW}[!] subfinder installation skipped${NC}"

    echo -e "${YELLOW}[*] Installing assetfinder...${NC}"
    go install github.com/tomnomnom/assetfinder@latest 2>/dev/null && \
        echo -e "${GREEN}[+] assetfinder installed${NC}" || \
        echo -e "${YELLOW}[!] assetfinder installation skipped${NC}"

    # Add Go bin to PATH
    if ! grep -q "go/bin" ~/.bashrc; then
        echo 'export PATH=$PATH:$(go env GOPATH)/bin' >> ~/.bashrc
    fi

    echo -e "${GREEN}[+] Optional tools installation complete${NC}"
fi

# Make script executable
echo ""
echo -e "${YELLOW}[*] Setting permissions...${NC}"
chmod +x bug_bounty_scanner.py
echo -e "${GREEN}[+] Permissions set${NC}"

# Create necessary directories
echo ""
echo -e "${YELLOW}[*] Creating directory structure...${NC}"
mkdir -p reports
mkdir -p scans
mkdir -p audit_logs
echo -e "${GREEN}[+] Directories created${NC}"

# Verify installation
echo ""
echo -e "${YELLOW}[*] Verifying installation...${NC}"

# Check Python imports
python3 -c "import requests; print('[+] requests module OK')" || echo "[!] requests module missing"
python3 -c "import urllib3; print('[+] urllib3 module OK')" || echo "[!] urllib3 module missing"

# Check system tools
command -v dig &> /dev/null && echo "[+] dig command found" || echo "[!] dig command not found"

echo ""
echo -e "${GREEN}=========================================="
echo "Installation Complete!"
echo "==========================================${NC}"
echo ""
echo "Next steps:"
echo "1. Review README.md for detailed documentation"
echo "2. Check QUICKSTART.md for common use cases"
echo "3. Ensure you have proper authorization before testing"
echo ""
echo "Quick test:"
echo "  python3 bug_bounty_scanner.py --help"
echo ""
echo "Example usage:"
echo "  python3 bug_bounty_scanner.py example.com \\"
echo "    --authorized-by 'Your Name' \\"
echo "    --auth-date '2024-01-15'"
echo ""
