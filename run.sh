#!/bin/bash
# Entry point for a scheduled/manual SAA award inventory scrape.
set -euo pipefail
DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
cd "$DIR"
umask 077
PYTHON="${SAA_PYTHON:-python3}"
exec xvfb-run -a -s "-screen 0 1440x900x24" "$PYTHON" -u "$DIR/saa_scrape.py" "$@"
