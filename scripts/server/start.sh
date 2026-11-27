#!/usr/bin/env bash
# This runs on the test server. I generate the secrets here on the first start, so they never leave the server.
set -euo pipefail

cd "$(dirname "$0")/../.."
domain=${1:-}
[[ -f .env ]] || { echo "Copy .env with the EmailJS settings to the server first." >&2; exit 1; }

docker build -q -t securefin-api:local apps/api >/dev/null
run=(docker run --rm --network none -v "$PWD:/w" -w /w --user "$(id -u):$(id -g)" securefin-api:local python)
[[ -f .env.runtime ]] || "${run[@]}" scripts/prepare_local.py
[[ -f .env.ingress ]] || "${run[@]}" scripts/prepare_ingress.py --server-name gateway
chmod 644 .secrets/ingress-ca.pem

if [[ ! -f .env.server ]]; then
    [[ -n $domain ]] || { echo "First start needs the site domain: start.sh example.xyz" >&2; exit 1; }
    password=$(openssl rand -base64 18 | tr -d '/+=')
    hash=$(docker run --rm caddy:2 caddy hash-password --plaintext "$password")
    umask 077
    printf "SITE_DOMAIN=%s\nACCESS_USER=tester\nACCESS_HASH='%s'\nBFF_TRANSACTION_KEY=%s\n" \
        "$domain" "$hash" "$(openssl rand -hex 32)" > .env.server
    printf "https://%s\nuser: tester\npassword: %s\n" "$domain" "$password" > .secrets/tester-access.txt
    echo "Tester login saved in .secrets/tester-access.txt"
fi

docker compose --env-file .env.runtime --env-file .env.ingress --env-file .env.server \
    -f compose.backend.yml -f compose.ingress.yml -f compose.server.yml --profile mail up --build -d
