#!/usr/bin/env bash
# Tests everything against a fake fprintd on a private bus and a virtual display.
# The real sensor and stored prints are never touched. Needs xvfb-run or kwin_wayland.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD" PYTHONDONTWRITEBYTECODE=1
python3 -m unittest -q tests/test_core.py

if [ -z "${FAKE_LOG:-}" ]; then
  work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
  export FAKE_LOG="$work/log" SHOTS="${SHOTS:-$work}" FINGERPRINT_TESTER_RESULTS="$work/results"
  : > "$FAKE_LOG"; mkdir -p "$work/bin" "$SHOTS"
  printf '#!/bin/sh\ncase " $* " in *" -f "*) exec tail -s 0.02 -n0 -F "%s";; *) echo ready;; esac\n' \
    "$FAKE_LOG" > "$work/bin/journalctl"
  chmod +x "$work/bin/journalctl"
  export PATH="$work/bin:$PATH" WAYLAND_SOCKET_NAME="fptest-$$"
  status=0
  timeout -k 2 45 dbus-run-session -- bash -c '
    export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
    python3 tests/fake_fprintd.py & fake=$!
    export GSK_RENDERER=cairo GTK_A11Y=none
    if command -v xvfb-run >/dev/null; then
      trap "kill $fake 2>/dev/null" EXIT
      GDK_BACKEND=x11 timeout -k 2 40 xvfb-run -a python3 -u tests/test_app.py
      exit
    fi
    DBUS_SYSTEM_BUS_ADDRESS=unix:path=/dev/null QT_LOGGING_RULES="*=false" \
      kwin_wayland --virtual --width 1200 --height 900 --no-lockscreen --socket "$WAYLAND_SOCKET_NAME" >/dev/null 2>&1 & kwin=$!
    trap "kill $fake $kwin 2>/dev/null" EXIT
    for i in $(seq 50); do [ -S "$XDG_RUNTIME_DIR/$WAYLAND_SOCKET_NAME" ] && break; sleep 0.1; done
    GDK_BACKEND=wayland WAYLAND_DISPLAY="$WAYLAND_SOCKET_NAME" timeout -k 2 40 python3 -u tests/test_app.py' > "$work/out" 2>&1 < /dev/null || status=$?
  pkill -f -- "-F $FAKE_LOG" || true
  pkill -f -- "--socket $WAYLAND_SOCKET_NAME" || true
  grep -v "^dbus-daemon" "$work/out" || true; exit "$status"
fi
