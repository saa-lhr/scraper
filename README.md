# SAA Voyager award history

Personal Chrome/CDP scraper derived from `taekusawardsearch/scrapers/saa/voyager.py`.
No Hyper, CapSolver, Playwright or Selenium. Optional paid NoneCap handles
hCAPTCHA only; Turnstile and reese84 still execute in Chrome.

## What it does

Default routes: LHR–BOS/JFK/IAD and their reverses, plus **JFK–FRA and FRA–JFK**;
economy and business (eight directions).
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
  Token-authenticated member APIs use `credentials: omit`: broad booking-domain
  cookies combined with two JWT refresh headers can cause a generic gateway400.
  This never clears the booking cookie jar. A real401 retires the rejected pair
  and permits one normal Turnstile/OTP login. Ambiguous refresh/profile failures
  are typed shared-session errors: stop on the current date, not retry the same
  broken refresh across every future date. Booking UA is restored even on error.
* **Between runs:** the `saa-session.service` keeper renews at 10 minutes under
  the same process lock as the scraper. It never initiates OTP logins. Without
  the keeper, a four-times-daily cron job cannot maintain a short-lived session
  during six-hour idle gaps. During sweeps, searches renew due tokens themselves.
* **Imperva/reese84:** `imperva.py` explicitly navigates a protected booking
  bootstrap page without an ENC link, executes the site's sensor in Chrome,
  observes its HTTP 200 token response, and requires the returned token to match
  the browser's installed `reese84` cookie. No sensor payloads are fabricated.
  Chrome durable network buffers preserve the sensor response across the site's
  automatic navigation. Merely finding an old cookie is not a successful solve.
  A protected Amadeus HTTP 200/structured-JSON response then verifies acceptance.
  The server's `renewInSec` schedules an actual bounded native renewal attempt.
  The same browser loads the observed same-origin sensor script, retaining all
  cookies. A fresh sensor HTTP200/token + matching cookie confirms renewal;
  an old cookie/backend400 does NOT. If no new receipt arrives, the provider
  deadline stays unchanged and a separate persisted 60-second retry timer is
  used. Native recovery gets a free-sensor grace period before paid CAPTCHA.
  No sensor payload is fabricated and renewal never deletes paid-clearance cookies.
* **Recovery:** keep the **same Chrome, proxy, booking UA and cookies** through
  recoverable network, upstream and tripFlow failures. Only an actually dead or
  unresponsive Chrome/CDP is reopened, still on the same proxy. Separate private
  profiles contain a 0600 `imperva-session.json` cookie/UA checkpoint so clean
  restarts can retain session-only clearance cookies. No P1 token or API key is
  checkpointed. A fresh protected response must confirm continued acceptance.
  Healthy sessions stay on their proxy. Two successive paid-clearance samples
  yielding fewer than **20 completed dates** request a **30-minute cooldown**;
  switching happens only AFTER the current challenge is solved and its date
  validated/stored. The next ready healthier/unused proxy restores its own
  checkpoint. An unresolved CAPTCHA never triggers rotation. If no proxy is
  ready, the run waits for the earliest cooldown while maintaining member tokens,
  rather than cycling around the pool or abandoning the unfinished run.
  Login temporarily uses its Linux UA, then restores the saved booking/solver UA.
* **Diagnostics:** hCAPTCHA markup, an explicit Imperva iframe/incident page,
  reese84 challenge HTML, HTTP 403/429, network failures and missing actions
  have distinct classifications. A normal page's Imperva sensor SCRIPT is not
  treated as a block. Incident wrappers wait for bounded child-frame inspection,
  including same-site nested/OOPIF DOM fallback; parent and child documents are
  tracked independently in response-arrival order. A wrapper alone never buys
  a solve or proves an IP ban. JSON/HTML/frame bodies/screenshots are private (0700 directory,
  0600 files) in `imperva-evidence/`; logs do not print cookie/bearer values.
  Blocked/missing/malformed responses remain errors, never zero seats.
* **hCAPTCHA / NoneCap:** reads each fresh widget's sitekey and rqdata, sends
  the same public authenticated proxy and current browser UA to NoneCap's v1
  solve API, polls within a deadline, then submits the single-use token through
  Chrome using the returned UA. It posts to the page's verification endpoint,
  then either resubmits its original opaque form or performs its iframe-parent
  reload flow in the correct frame context. A POST parent is reposted with its
  original search body, avoiding a browser resubmission prompt. Unknown/incomplete
  markup never purchases a speculative solve. An unchanged widget after submission
  is not proof of rejection and never purchases a duplicate token. HTTP200 at
  verification alone is not success: accepted feedback requires protected Amadeus
  JSON. Unresolved CAPTCHA, provider budget/auth/balance failures or an unresolved
  wrapper pause the scan (`blocked`) instead of skipping dates or changing exits.
  Provider failures/backoff, empty balance, and solve-budget exhaustion remain
  errors. Three consecutive target rejections disable further paid attempts
  for the process. Owner allowance is **16 submissions per rolling hour,
  100 per logical job (including resumes), and400 per UTC day**. Private0600
  `solve-budget.json` reserves before HTTP and survives process/cron restarts;
  first migration conservatively deduplicates the existing outcome audit.
  At the hour limit, wait on the SAME run/date and proxy, maintaining authentication;
  after waiting, request a fresh same-date challenge rather than buy an expired token.
  Job/day exhaustion pauses. The former six-short-grant hard stop is disabled by
  default (`global_short_grants: 0`); low yield still informs proxy cooldowns.
  Per-proxy cooldowns, counters and preferred exit persist in `proxy-health.json`.
  Idle gaps over30min are not labeled poor reputation. Only validated date
  completions count as work. No paid plan is purchased or activated by this code.
  No proxyless fallback, cross-session token reuse or secrets
  in logs. `nonecap-events.jsonl` is a private append-only outcome audit.
* **Route validation:** checks echoed airport pairs when present and checks
  every parsed itinerary's first/last airport, departure date and segment
  continuity before saving. A database-insertion guard catches bypasses too.
  Mismatches log requested vs returned route/date/stage and a private JSON
  evidence path under `route-evidence/` (0700/0600). Missing echoed route
  metadata is not fabricated into proof of a match. Existing wrong-route
  history is preserved, but `query.py` warns and excludes it by default;
  use `--include-invalid` for forensic inspection.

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

For optional NoneCap, copy `nonecap.example.json` to gitignored `nonecap.json`,
chmod it to 600, and supply the API key (or set `NONECAP_API_KEY`). The private
config controls `max_solves_per_run` (**100**, persistent logical-job limit),
`max_solves_per_hour` (**16**), `max_solves_per_day` (**400**, UTC), and
`timeout_seconds` (**150**). Resume/restart does NOT reset the job/hour/day
allowance. The client also has a100-attempt process ceiling. Failed
or ambiguous submissions are never blindly recreated; pending tasks are
cancelled when possible. API keys with billing/auth errors are disabled until
restart/configuration repair. Provider Retry-After delays are honored.

Never commit `config.json`, `nonecap.json`, `state.json`, browser profiles, HARs or proxy lists.
CDP is local-only. State files and the wrapper's new runtime files are private.

```sh
# Explicit small test; exit 1 / partial by design because other dates are pending:
./run.sh --routes LHR-JFK --limit-dates 2

# Full eight-direction sweep (can take hours):
./run.sh

# Bounded live control / chosen date, not a complete sweep:
xvfb-run -a python3 smoke.py --fresh-cookie-each-case LHR-JFK:2027-03-17

# Resume a stopped run without throwing away its verified dates/history:
./run.sh --resume-run 19

# Offline regression tests:
python3 -m unittest -q test_scraper test_imperva test_sweep_recovery test_nonecap test_frames test_proxy_health test_solve_budget test_session_locks
```

Overlapping sweeps are rejected immediately with exit 75, even if the first
sweep is waiting for the keeper. A sweep waits up to 180 seconds for a brief
keeper/maintenance operation (`--session-lock-wait` overrides this). A timeout
also exits 75 without creating a run; it does not queue or start a later retry.
A run with any failed or untested
date is `partial` (nonzero exit), never `ok`. Shared authentication failures
pause as `blocked`; other fatal startup failures are `error`.
Retries are bounded (`--attempts`, default 2), with one same-session free
renewal per attempt for actual reese84/cookie failures. Healthy Chrome survives
ordinary date errors. A broken Chrome is reopened inside the next guarded
attempt, on the same exit, and reopening failures consume that retry budget.
Ordinary exhausted dates remain errors; unresolved CAPTCHA/protection pauses
with later dates pending. The initial startup/login still fails fast rather
than repeatedly sending OTPs. A paused run closes cleanly after saving the
private cookie/UA checkpoint; it does not keep a live browser daemon running.
`--resume-run` reuses a complete daily manifest in an existing run, retaining
verified dates and retrying pending/error dates. It appends observations/offers;
only run metadata is updated. Never start it alongside another account job.
Useful options: `--routes`, `--days` (0–365), `--limit-dates`, `--proxy`,
`--pace`, `--resume-run`, `--cooldown` (low-yield rest duration). `--proxy` is
an initial preference, not permanent pinning; otherwise the persisted health
choice/config `proxy_index` is used. Legacy `--uses-per-proxy` count rotation
remains ignored. Private `config.json` can override the conservative defaults:

```json
"proxy_health": {
  "min_dates": 20,
  "short_grants": 2,
  "cooldown_seconds": 1800,
  "global_short_grants": 0,
  "window_seconds": 1800,
  "guard_seconds": 1800
}
```

Do not delete `solve-budget.json` or `proxy-health.json` to reset allowance.
Corrupt or unwritable state fails closed before paid submissions. Existing cookie/UA
checkpoints remain private in their respective profiles.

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

Scheduling uses two process locks:

* `.sweep.lock`: nonblocking singleton for sweeps, resumes and smoke tests,
  held while waiting **and** running. Additional sweeps never queue.
* `.run.lock`: unchanged shared account/session lock used by the keeper and
  all account workers. A sweep waits at most 180 seconds for maintenance, then
  starts only after acquiring it. No database run, login or paid solve starts
  while waiting. The keeper continues skipping when account work is active.

This avoids losing a six-hour cron opportunity to a seconds-long keeper refresh
(the December 28 noon collision). Existing keeper processes need no restart.
Never delete or replace either lock file to unlock it: the OS releases locks
when the owning process closes/exits; file existence alone is not a held lock.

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
python3 query.py --coverage --run-id 19  # explicitly inspect a resumed run
python3 query.py --summary
python3 query.py --latest 30
```

`--summary` uses the latest run, even if it has zero offers; it no longer silently
falls back to an older run with flights. `--latest` intentionally displays history.
Old pre-repair runs have no coverage manifest, so their `ok` label is not proof
of full-year coverage. Old rows are preserved rather than rewritten. In particular, rows 27–30 from
scheduled run 22 contain BKK–NRT segments incorrectly labeled LHR–BOS. They were
not control-test itineraries. Do not use them as LHR–BOS quotes; the query guard
now warns and filters them without deleting or overwriting them.

## Verified live during the December 26 repair

On the VPS, a cold Chrome session completed Turnstile interaction and an email
OTP login. A subsequent call rotated the pair and verified the authenticated
profile. The Incapsula/Amadeus path then returned **4 economy offers for
JNB–CPT, 2027-01-06** (a positive control, not an extra default route).
LHR–JFK 2027-03-17 and LHR–BOS 2027-12-26 returned genuine Amadeus code 66002.
These checks establish that the path can return inventory; they do not establish
availability for every requested transatlantic date, business-cabin success, or
a completed six-route year-long sweep.

The later explicit-bootstrap repair verified **two fresh mints from an initially
cookie-free Chrome profile**, with a different token on the second mint. In the
deployed acceptance check, `--fresh-cookie-each-case` again required fresh sensor
HTTP 200 responses and matching cookies, followed by protected Amadeus JSON:
JNB–CPT 2027-01-06 returned 4 economy offers; LHR–JFK 2027-02-08 and LHR–BOS
2027-12-20 returned code 66002. No paid solver was used. These are acquisition
and search-path checks, not a guarantee against every future block/hCAPTCHA.

### December 27: Cairo + NoneCap + route guards

Historical acceptance below used Cairo. Defaults now use JFK–FRA/FRA–JFK;
existing Cairo observations and saved run manifests remain unchanged.

A bounded staged acceptance check found **9 correctly routed JFK–CAI offers**
for 2027-01-11 (**6 economy, 3 business**), including complete connecting itineraries.
CAI–JFK 2027-01-12 triggered a real hCAPTCHA: NoneCap returned a solution, Chrome
submitted it through the original proxy, the protected Amadeus JSON response
arrived, and accepted feedback was recorded. That date had no seats. The same
browser subsequently returned 4 correct JNB–CPT control offers. One solve was
submitted (live-check cap 2), billed 10 credits according to the provider's later
receipt. This is one verified acceptance, not a universal solve guarantee.
