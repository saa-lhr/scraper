# SAA Voyager award inventory scraper

Scrapes South African Airways Voyager award availability for eight transatlantic
routes (LHR–BOS/JFK/IAD/EWR and their reverses, economy + business) from today
through the next 365 days and appends every snapshot to a local SQLite database.

## Method

Derived from `taekusawardsearch` (`scrapers/saa/voyager.py`,
`antibot/unblocker/saa.py`, `jobs/saa.py`), with the paid anti-bot APIs replaced:

* **Cloudflare Turnstile** (myvoyager login) — solved by real headful Google
  Chrome 159 under Xvfb, controlled via CDP using `websocket-client`. Reads the
  `cf-turnstile-response` token from the DOM. No CapSolver.
* **Imperva/Incapsula reese84** (book.flysaa.com award search) — solved by the
  same Chrome instance by loading the `Override.action` ENC deeplink generated
  by `tripFlow`. Chrome emulation matches the recorded macOS Chrome 159 HAR so
  the reese84 sensor issues a valid cookie rather than an hCaptcha challenge.
  No Hyper.
* **Email OTP** — read from `sunfire.mxrouting.net:993` (IMAP SSL), filtering
  `FROM @flysaa.com`, `SUBJECT "SAA Voyager Verification Code"`, and
  `TO "saa1@crhome.us"`.
* **Session reuse** — `authservice/auth/refresh` renews the 15-minute `ps-token`
  without a new OTP for 18 minutes; beyond that a full login runs.

All network traffic (myvoyager APIs and Amadeus `.action` endpoints) runs
through Chrome's own network stack (`fetch()` via `Runtime.evaluate`), so TLS
fingerprint, cookies and JS challenges stay coherent.

Egress uses the three supplied Webshare static residential proxies in rotation.
Imperva escalates to an hCaptcha challenge after roughly 10-20 rapid searches
from one IP; `ProxyManager` proactively switches exits every
`--uses-per-proxy` anchors (default 8) and puts any challenged IP into a
10-minute cooldown (`--cooldown`) before trying it again.

## Setup

Copy `config.example.json` to `config.json` and fill in the Voyager member
number/password, IMAP mailbox password, and residential proxy list. `config.json`
is gitignored so credentials stay off GitHub.

## Files

* `config.example.json` — template for `config.json` (credentials + proxies)
* `cdp.py` — minimal Chrome DevTools Protocol client, local proxy-auth
  forwarder, XHR/fetch capture hook
* `saa_scrape.py` — main scraper
* `run.sh` — `xvfb-run` + `flock` wrapper (prevents overlapping runs)
* `saa_awards.db` — append-only SQLite history
* `state.json` — current token and member profile (for refresh / lightLogin)
* `chrome_profile/` — persistent Chrome profile (cookies)
* `scrape.log` — run log

## Database

`award_flights` — one row per itinerary offer per run, with route, departure
date, cabin, RBD, miles, taxes, currency, seats left, flight numbers, operating
carriers, segment count, times and full JSON details. Primary key is
autoincrement; `UNIQUE(run_id, ...)` prevents duplicates within a run while
keeping every historical snapshot across runs. No rows are ever updated or
deleted.

`calendar_prices` — per-date miles + taxes from the FlexPricer CalendarMatrix
(±3 days around each weekly anchor), also append-only.

`scrape_runs` — one row per invocation with timing, status and counters.

## Usage

```bash
# Full sweep (all 6 routes, 365 days):
/home/chris/saa_scraper/run.sh

# Quick test (one route, first 3 weekly anchors):
/home/chris/saa_scraper/run.sh --routes LHR-JFK --limit-dates 3

# Inspect history:
sqlite3 /home/chris/saa_scraper/saa_awards.db \
  "SELECT scraped_at, origin, destination, departure_date, cabin, miles, taxes, flight_numbers
   FROM award_flights ORDER BY id DESC LIMIT 30;"
```

A full 8-route / 365-day sweep makes ~408 calendar anchors (~650 requests to
book.flysaa.com); with proxy cooldowns it can take 45-120 minutes.

Installed crontab for `chris` (system timezone UTC, four runs/day):

```
TZ=UTC
0 0,6,12,18 * * * /home/chris/saa_scraper/run.sh >> /home/chris/saa_scraper/cron.log 2>&1
```

Useful options: `--routes`, `--days`, `--limit-dates`, `--proxy`,
`--uses-per-proxy`, `--cooldown`, `--pace`, `--debug-save`.
`python3 query.py --summary` prints the cheapest award per route/date/cabin
from the most recent run.
