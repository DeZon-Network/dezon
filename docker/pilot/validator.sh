#!/bin/sh
set -eu
umask 077
until [ -s "$HOME/.pilot-start" ]; do sleep 0.1; done
read -r network index < "$HOME/.pilot-start"
case "$network" in dezon-testnet-1|dezon-rehearsal-1) ;; *) exit 2 ;; esac
case "$index" in [0-4]) ;; *) exit 2 ;; esac
dir="$HOME/.local/share/dezon/$network"
set -- dezon-beta serve "$dir" "$index" 18600
if [ -f "$dir/seeds.json" ]; then
    set -- "$@" --quic-bind 0.0.0.0:18601
elif grep -q '"hotstuff": true' "$dir/genesis.json"; then
    set -- "$@" --mesh-bind 0.0.0.0:18601
    for i in 0 1 2 3 4; do
        if [ "$index" != "$i" ]; then set -- "$@" --peer "http://v$i:18601"; fi
    done
fi
exec "$@"
