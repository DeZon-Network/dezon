#!/bin/sh
set -eu
umask 077
until [ -s "$HOME/.pilot-start" ]; do sleep 0.1; done
read -r network index < "$HOME/.pilot-start"
case "$network" in dezon-testnet-1|dezon-rehearsal-1) ;; *) exit 2 ;; esac
case "$index" in [0-4]) ;; *) exit 2 ;; esac
dir="$HOME/.local/share/dezon/$network"
exec dezon run "$dir" "$index" 18600 --quic-bind 0.0.0.0:18601
