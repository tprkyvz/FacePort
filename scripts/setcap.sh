#!/usr/bin/env bash
# Grants the built ./portscanner binary raw packet capture/injection
# privileges (cap_net_raw, cap_net_admin) without needing to run the whole
# dashboard as root. Must be re-run after every rebuild — setcap
# capabilities are tied to the file's inode, and `go build` produces a new
# one each time.
set -euo pipefail

BIN="${1:-./portscanner}"

if [ ! -f "$BIN" ]; then
  echo "error: $BIN not found — build it first (make build)" >&2
  exit 1
fi

# setcap/getcap live in /usr/sbin, which often isn't on a regular user's
# PATH even though the package (libcap2-bin) is installed.
find_bin() {
  command -v "$1" 2>/dev/null && return
  for dir in /usr/sbin /sbin /usr/local/sbin; do
    if [ -x "$dir/$1" ]; then
      echo "$dir/$1"
      return
    fi
  done
  return 1
}

SETCAP="$(find_bin setcap)" || { echo "error: setcap not found — install it (Debian/Ubuntu: apt install libcap2-bin)" >&2; exit 1; }
GETCAP="$(find_bin getcap)" || GETCAP=""

echo "applying cap_net_raw,cap_net_admin to $BIN (requires sudo)..."
sudo "$SETCAP" 'cap_net_raw,cap_net_admin+eip' "$BIN"
[ -n "$GETCAP" ] && "$GETCAP" "$BIN"
