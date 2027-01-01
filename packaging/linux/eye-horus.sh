#!/bin/sh
# Opens Eye Horus from the extracted folder; its data stays in data/ next to this file.
# --browser uses the usual browser, --terminal the interface inside the terminal.
here=$(cd "$(dirname "$0")" && pwd)
mode=--gui
case "${1:-}" in
    --terminal) mode=--dashboard; shift ;;
    --gui) shift ;;
    "") [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || mode=--dashboard ;;
esac
exec "$here/bin/eye_horus" $mode --data-dir "$here/data" "$@"
