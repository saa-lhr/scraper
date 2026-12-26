# SAA Voyager award history

Personal Chrome/CDP scraper derived from `taekusawardsearch/scrapers/saa/voyager.py`.
No Hyper, CapSolver, paid CAPTCHA service, Playwright or Selenium.

## What it does

Default routes: LHR–BOS/JFK/IAD and their reverses; economy and business.
Dates are **UTC today through today + 365 days, inclusive**: 366 dates per route.
There is no 358-day cutoff and no weekly-anchor shortcut. Each date gets its own
search. An airline rejection beyond its booking window is recorded as such;
requesting a date does not guarantee the airline offers inventory that far out.

* **Turnstile:** locates the actual checkbox through Chrome's DOM protocol,
  including closed shadow roots and cross-origin iframe targets; sends mouse
  input with the iframe's display scaling accounted for. Requires a real
  response token before submitting credentials. Failure stops authentication.
* **OTP:** requests a verification email, then reads a fresh code via IMAP/TLS.
* **Authentication:** uses SAA's `authservice/auth/refresh` endpoint. A complete
  new access/refresh pair is saved atomically before further requests; the old
  refresh token is not reused after successful rotation. There is no artificial
  chain-length cap. Every authentication check also retrieves the member profile
  and account summary. This verifies authentication, **not flight availability**.
* **Between runs:** the `saa-session.service` keeper renews at 10 minutes under
  the same process lock as the scraper. It never initiates OTP logins. Without
  the keeper, a four-times-daily cron job cannot maintain a short-lived session
  during six-hour idle gaps. During sweeps, searches renew due tokens themselves.
* **Incapsula:** Chrome loads the fresh tripFlow deeplink and runs the site's
  real JavaScript/cookie flow. Login and search use the existing Linux-login /
  recorded-macOS-booking UA settings; those settings are not a universal solve.
  A blocked, missing, malformed or non-2xx response is an error, not zero seats.
  Image CAPTCHA escalation is not guaranteed to be solved.

A successful refresh does not promise six-month session survival. Server-side
revocation, refresh rejection or a prolonged outage can require Turnstile + OTP
again. Transport/challenge failures are not mislabeled as token rejection.

## Setup

Requires Linux, Google Chrome, `xvfb-run`, Python 3 and:

```sh
python3 -m pip install -r requirements.txt
cp config.example.json config.json
chmod 600 config.json
# Fill in Voyager membership, passwords, IMAP server and proxy credentials.
```

Never commit `config.json`, `state.json`, browser profiles, HARs or proxy lists.
CDP is local-only. State files and the wrapper's new runtime files are private.

```sh
# Explicit small test; exit 1 / partial by design because other dates are pending:
./run.sh --routes LHR-JFK --limit-dates 2

# Full six-route sweep (can take hours):
./run.sh

# Bounded live control / chosen date, not a complete sweep:
xvfb-run -a python3 smoke.py --force-refresh LHR-JFK:2027-03-17

# Offline regression tests:
python3 -m unittest -q test_scraper
```

Overlapping sweeps are rejected with exit 75. A run with any failed or untested
date is `partial` (nonzero exit), never `ok`. Fatal startup/login is `error`.
Retries are bounded (`--attempts`, default 2); proxy challenges use cooldowns.
Useful options: `--routes`, `--days` (0–365), `--limit-dates`, `--proxy`,
`--uses-per-proxy`, `--cooldown`, `--pace`.

### Scheduling on the VPS

Keep the session alive between sweeps:

```sh
sudo install -m 644 saa-session.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now saa-session.service
sudo journalctl -u saa-session.service -n 30
```

Existing four-times-daily `chris` cron schedule (UTC):

```cron
TZ=UTC
0 0,6,12,18 * * * /home/chris/saa_scraper/run.sh >> /home/chris/saa_scraper/cron.log 2>&1
```

## Append-only history and honest coverage

* `award_flights`: itinerary offers. Duplicates are suppressed within one run,
  but the same offer in later runs creates new rows; prior offers are retained.
* `calendar_prices`: calendar quotes, not proof that both cabins were searched.
* `search_observations`: a `pending` manifest for every route/date/cabin, followed
  by appended `available`, `no_seats` or `error` outcomes. The highest ID for a
  run/route/date/cabin is its current outcome. Pending/error is **unknown**, not
  unavailable. Code 66002 is accepted only without other errors and only for
  the date actually requested, not the surrounding week.
* `scrape_runs`: run status, timing and counters. Historical `anchors_*` columns
  now count daily searches, not weekly anchors. Smoke tests are always labeled
  partial and never prove a whole-year sweep.

```sh
python3 query.py --coverage
python3 query.py --summary
python3 query.py --latest 30
```

`--summary` uses the latest run, even if it has zero offers; it no longer silently
falls back to an older run with flights. `--latest` intentionally displays history.
Old pre-repair runs have no coverage manifest, so their `ok` label is not proof
of full-year coverage. Old rows are preserved rather than rewritten.

## Verified live during the December 26 repair

On the VPS, a cold Chrome session completed Turnstile interaction and an email
OTP login. A subsequent call rotated the pair and verified the authenticated
profile. The Incapsula/Amadeus path then returned **4 economy offers for
JNB–CPT, 2027-01-06** (a positive control, not an extra default route).
LHR–JFK 2027-03-17 and LHR–BOS 2027-12-26 returned genuine Amadeus code 66002.
These checks establish that the path can return inventory; they do not establish
availability for every requested transatlantic date, business-cabin success, or
a completed six-route year-long sweep.
