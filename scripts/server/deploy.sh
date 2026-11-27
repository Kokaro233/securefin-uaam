#!/usr/bin/env bash
# I run this on the Mac. It copies the committed source to the test server and restarts it there.
# usage: deploy.sh ubuntu@SERVER_IP [site-domain on first deploy]
set -euo pipefail

host=${1:?usage: deploy.sh ubuntu@SERVER_IP [site-domain]}
domain=${2:-}
ssh=(ssh -i "${SECUREFIN_SSH_KEY:-$HOME/.ssh/securefin_tencent}" "$host")
cd "$(git rev-parse --show-toplevel)"

git archive --format=tar HEAD | "${ssh[@]}" 'mkdir -p securefin && tar -x -C securefin'
if ! "${ssh[@]}" 'test -f securefin/.env'; then
    "${ssh[@]}" 'umask 077 && cat > securefin/.env' < .env
fi
"${ssh[@]}" "bash securefin/scripts/server/start.sh $domain"
