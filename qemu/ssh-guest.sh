#!/usr/bin/env bash
set -euo pipefail
cps_options=()
while (($#)) && [[ $1 != -- ]]; do
    cps_options+=("$1")
    shift
done
if [[ ${1:-} == -- ]]; then shift; fi
exec ssh -i /state/access_ed25519 -p 2222 -o 'UserKnownHostsFile=/state/guest-known-hosts' \
    -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=20 \
    "${cps_options[@]}" cpsvm@127.0.0.1 "$@"
