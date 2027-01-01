#!/bin/sh
# Opens the dashboard from the extracted folder; its data stays in data/ next to this file.
here=$(cd "$(dirname "$0")" && pwd)
exec "$here/bin/eye_horus" --dashboard --data-dir "$here/data" "$@"
