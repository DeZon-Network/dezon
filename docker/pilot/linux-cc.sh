#!/bin/sh
exec clang --target=aarch64-unknown-linux-gnu --sysroot="$SYSROOT" -fuse-ld="$LLD" --gcc-toolchain="$SYSROOT/usr" -Wno-unused-command-line-argument "$@"
