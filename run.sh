#!/bin/bash
# Entry point for a scheduled/manual SAA award inventory scrape.
set -euo pipefail
cd /home/chris/saa_scraper
exec xvfb-run -a -s "-screen 0 1440x900x24" python3 -u /home/chris/saa_scraper/saa_scrape.py "$@"
