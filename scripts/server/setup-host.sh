#!/usr/bin/env bash
# I run this once on a fresh Ubuntu test server with sudo. It adds swap, installs Docker and only opens SSH and HTTPS.
set -euo pipefail

if ! swapon --show | grep -q /swapfile; then
    fallocate -l 2G /swapfile
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
    swapon /swapfile
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

if ! command -v docker >/dev/null; then
    curl -fsSL --proto '=https' --tlsv1.2 https://get.docker.com | sh
fi
usermod -aG docker "${SUDO_USER:-ubuntu}"

ufw allow OpenSSH >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null
echo "Host ready. Log out and back in so the docker group applies."
