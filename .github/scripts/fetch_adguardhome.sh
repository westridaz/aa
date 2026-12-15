#!/usr/bin/env bash
# Download the pinned upstream AdGuard Home releases listed in agent/testdata/adguardhome-pins.txt,
# verify each SHA-256, unpack them into a fresh directory and append `VAR=path` lines to
# $GITHUB_ENV (or print them when it is not set). Fails closed on any mismatch.
set -euo pipefail
pins="${1:-agent/testdata/adguardhome-pins.txt}"
dest="${2:-${RUNNER_TEMP:-/tmp}/adguardhome}"
rm -rf "$dest"; mkdir -p "$dest"
while read -r var tag sum; do
  case "$var" in ''|'#'*) continue ;; esac
  d="$dest/$tag"; mkdir -p "$d"
  url="https://github.com/AdguardTeam/AdGuardHome/releases/download/${tag}/AdGuardHome_linux_amd64.tar.gz"
  curl -fsSL --retry 3 -o "$d/agh.tar.gz" "$url"
  echo "$sum  $d/agh.tar.gz" | sha256sum -c - >&2
  tar -xzf "$d/agh.tar.gz" -C "$d"
  bin="$d/AdGuardHome/AdGuardHome"
  test -x "$bin"
  ver="$("$bin" --version)"
  echo "$tag: $ver" >&2
  case "$ver" in *"${tag}"*) ;; *) echo "binary reports '$ver', expected $tag" >&2; exit 1 ;; esac
  if [ -n "${GITHUB_ENV:-}" ]; then echo "$var=$bin" >> "$GITHUB_ENV"; else echo "$var=$bin"; fi
done < "$pins"
