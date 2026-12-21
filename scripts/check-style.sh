#!/bin/sh
set -eu
LC_ALL=C
export LC_ALL

cd "$(dirname "$0")/.."
max_width=$(awk '$1 == "max_width" { print $3 }' .rustfmt.toml)

find src tests -type d -name node_modules -prune -o \
  -type f -name '*.rs' -exec awk -v max_width="$max_width" '
  {
    line = $0
    # Count UTF-8 characters consistently, including with byte-oriented awk.
    gsub(/[\200-\277]/, "", line)
    width = length(line)
    if (width > max_width) {
      printf "%s:%d: %d characters exceeds %d\n", FILENAME, FNR, width, max_width
      failed = 1
    }
  }
  END { exit failed }
' {} +
