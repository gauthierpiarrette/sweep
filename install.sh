#!/bin/bash
# Sweep installer for macOS. Installs for the current user only (no sudo, nothing system-wide).
#
#   From a copy or git clone of the sweep folder:   bash install.sh
#   From another Mac at home:          run `sweep share` on a Mac that has Sweep, then paste the
#                                      line it prints, e.g.  curl -fsSL http://Its-Name.local:8765/install | bash
#
# It finds Python 3 (or asks macOS to install Apple's Command Line Tools, which include it),
# then runs `sweep.py install`: the `sweep` command, plus Sweep.app in ~/Applications.
set -euo pipefail

SWEEP_URL="${SWEEP_URL:-}"

say() { printf '\033[1m%s\033[0m\n' "$*"; }

[ "$(uname -s)" = "Darwin" ] || { echo "Sweep only runs on macOS."; exit 1; }
[ "$(id -u)" != "0" ] || { echo "Run this as yourself, not with sudo."; exit 1; }

py_ok() { "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; }

find_python() {
  local c
  for c in /opt/homebrew/bin/python3 /usr/local/bin/python3 \
           /Library/Frameworks/Python.framework/Versions/Current/bin/python3 "$(command -v python3 || true)"; do
    # /usr/bin/python3 is only a stub until the Command Line Tools are installed: probing it
    # would pop up Apple's installer, so only use it once xcode-select reports the tools.
    [ -n "$c" ] && [ -x "$c" ] && [ "$c" != "/usr/bin/python3" ] && py_ok "$c" && { echo "$c"; return 0; }
  done
  if xcode-select -p >/dev/null 2>&1 && py_ok /usr/bin/python3; then echo /usr/bin/python3; return 0; fi
  return 1
}

if ! PY="$(find_python)"; then
  say "Sweep needs Python 3, which comes with Apple's free Command Line Tools."
  echo "A macOS window will open: click Install and wait for it to finish (a few minutes)."
  xcode-select --install >/dev/null 2>&1 || true
  for _ in $(seq 1 360); do            # wait up to 30 minutes
    sleep 5
    if PY="$(find_python)"; then break; fi
  done
  [ -n "${PY:-}" ] || { echo "Python is still missing. Run this installer again once the tools are installed."; exit 1; }
fi

HERE=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
if [ -n "$HERE" ] && [ -f "$HERE/sweep.py" ]; then
  SRC="$HERE/sweep.py"
  SOURCE="$HERE"
else
  [ -n "$SWEEP_URL" ] || { echo "sweep.py isn't next to this script. Run \`sweep share\` on a Mac that has Sweep and use the line it prints."; exit 1; }
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  say "Downloading Sweep from $SWEEP_URL"
  curl -fsSL "$SWEEP_URL/sweep.py" -o "$TMP/sweep.py"
  SRC="$TMP/sweep.py"
  SOURCE="$SWEEP_URL"
fi

say "Installing Sweep with $PY"
export SWEEP_SOURCE="$SOURCE"
# stdin may be the curl pipe, so read the "open now?" answer from the terminal when there is one.
if [ -t 1 ] && [ -r /dev/tty ] && [ -z "${SWEEP_NO_OPEN:-}" ]; then
  "$PY" "$SRC" install "$@" </dev/tty
else
  "$PY" "$SRC" install --yes "$@"
fi
