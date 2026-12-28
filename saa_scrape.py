#!/usr/bin/env python3
"""South African Airways Voyager award-inventory scraper for personal use.

Runs headful Google Chrome under Xvfb, controlled over CDP (no Playwright,
no Hyper, no CapSolver). Browser input handles interactive Turnstile; the
site's own JavaScript handles the Incapsula sensor. Both paths must produce
validated responses; challenges are never classified as empty inventory.
All HTTP traffic runs inside Chrome's network stack so TLS fingerprint,
cookies and JS challenges stay coherent.

OTP codes are read from the MXroute IMAP mailbox. Results are appended to a
SQLite database; existing rows are never overwritten.

Usage:
  xvfb-run -a -s "-screen 0 1440x900x24" python3 saa_scrape.py
  xvfb-run -a -s "-screen 0 1440x900x24" python3 saa_scrape.py --limit-dates 3 --routes LHR-JFK
"""
import argparse
import fcntl
import hashlib
import imaplib
import json
import os
import random
import re
import sqlite3
import signal
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import unquote, urlencode

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdp import Chrome
from imperva import ImpervaBrowser
import session_state
from auth_state import AuthenticationError
from session_locks import sweep_locks, LockUnavailable, DEFAULT_SESSION_WAIT, session_wait_seconds
from nonecap import NoneCapClient
from route_validation import validate_stored_row, RouteMismatch, save_evidence

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
HOME = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(HOME, "saa_awards.db")
STATE_PATH = os.path.join(HOME, "state.json")
PROFILE_DIR = os.path.join(HOME, "chrome_profile")
LOG_PATH = os.path.join(HOME, "scrape.log")
CONFIG_PATH = os.path.join(HOME, "config.json")
CDP_PORT = 19222

# Credentials and residential proxies live in the gitignored config.json
# (see config.example.json). Keep secrets out of version control.
try:
    with open(CONFIG_PATH) as _f:
        CONFIG = json.load(_f)
except FileNotFoundError:
    CONFIG = {}  # Permit offline parsing/tests without a secrets file.

MEMBER_ID = str(CONFIG.get("member_id", ""))
SAA_PASSWORD = CONFIG.get("saa_password", "")
EMAIL = CONFIG.get("email", "")
IMAP_SERVER = CONFIG.get("imap_server", "")
IMAP_PASSWORD = CONFIG.get("imap_password", "")
PROXIES = [tuple(p) for p in CONFIG.get("proxies", [])]
try:
    with open(os.path.join(HOME, "nonecap.json")) as _f:
        NONECAP_CONFIG = json.load(_f)
except FileNotFoundError:
    NONECAP_CONFIG = {}
_NONECAP_KEY = os.environ.get("NONECAP_API_KEY") or NONECAP_CONFIG.get("api_key")
NONECAP_CLIENT = None  # Initialized after log() is defined; shared across proxy rotations.
CLIENT_ID = "mpchl-client_id"
CLIENT_TYPE = "mpchl"
SECRET = "_SAAETEBTLLPTOMT"
MYVOYAGER_BASE = "https://myvoyager.flysaa.com"
MYVOYAGER_API = MYVOYAGER_BASE + "/api/"
AMADEUS_BASE = "https://book.flysaa.com/plnext/flysaaAwardDX/"
PAYMENT_PAGE = "https://voyager.flysaa.com/web/voyager/my-voyager/book-a-flight/payment"
TURNSTILE_SITEKEY = "0x4AAAAAADluV6HmXcTvFrdd"

DEFAULT_ROUTES = ["LHR-BOS", "LHR-JFK", "LHR-IAD", "BOS-LHR", "JFK-LHR", "IAD-LHR", "JFK-FRA", "FRA-JFK"]
HORIZON_DAYS = 365
REFRESH_AFTER = 10 * 60
CABINS = ("ECONOMY", "BUSINESS")
STAR_RBD_TO_CABIN = {"X": "ECONOMY", "I": "BUSINESS", "O": "FIRST"}

# Recorded booking identity from the user's HAR. A valid reese84 cookie does
# not rule out a separate hCAPTCHA challenge.
CHROME_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
CHROME_META = {
    "brands": [{"brand": "Google Chrome", "version": "159"},
               {"brand": "Not/A)Brand", "version": "8"},
               {"brand": "Chromium", "version": "159"}],
    "fullVersion": "159.0.8154.112",
    "platform": "macOS",
    "platformVersion": "15.6.0",
    "architecture": "arm",
    "model": "",
    "mobile": False,
}
# Use the Linux browser identity for login, then restore the booking identity
# (or NoneCap's returned UA) before protected booking traffic.
LINUX_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
LINUX_META = {
    "brands": CHROME_META["brands"],
    "fullVersion": CHROME_META["fullVersion"],
    "platform": "Linux",
    "platformVersion": "",
    "architecture": "x86",
    "model": "",
    "mobile": False,
}
BROWSER_TZ = "America/New_York"  # matches the US residential egress IPs
_SEPARATORS = re.compile(r"[,\s]+")
AMADEUS_DATETIME_FORMAT = "%b %d %Y %I:%M:%S %p"


def log(msg):
    line = f"[{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}] {msg}"
    print(line, flush=True)
    try:
        with open(LOG_PATH, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


if _NONECAP_KEY:
    NONECAP_CLIENT = NoneCapClient(_NONECAP_KEY,
        max_solves=int(NONECAP_CONFIG.get("max_solves_per_run", 100)),
        timeout=float(NONECAP_CONFIG.get("timeout_seconds", 150)), log=log,
        events_path=os.path.join(HOME, "nonecap-events.jsonl"))


def amadeus_strptime(s):
    if not isinstance(s, str):
        raise ValueError(f"unrecognized Amadeus datetime: {s!r}")
    return datetime.strptime(_SEPARATORS.sub(" ", s).strip(), AMADEUS_DATETIME_FORMAT)


def amadeus_dt_to_iso(s):
    return amadeus_strptime(s).strftime("%Y-%m-%dT%H:%M")


def amadeus_dt_to_date(s):
    return amadeus_strptime(s).strftime("%Y-%m-%d")


def amadeus_technical_stops(segment):
    try:
        count = int(segment.get("nbrOfStops") or 0)
    except (TypeError, ValueError):
        count = 0
    if count <= 0:
        return {}
    legs = segment.get("listLegs")
    airports = []
    for leg in (legs[:-1] if isinstance(legs, list) else []):
        off = leg.get("offPoint") if isinstance(leg, dict) else None
        code = off.get("locationCode") if isinstance(off, dict) else None
        if isinstance(code, str) and len(code) == 3 and code.isalpha():
            airports.append(code.upper())
    out = {"technicalStopCount": count}
    if airports:
        out["technicalStops"] = airports
    return out


# ---------------------------------------------------------------------------
# Database (append-only history)
# ---------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS scrape_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    routes TEXT,
    days_requested INTEGER,
    anchors_ok INTEGER DEFAULT 0,
    anchors_failed INTEGER DEFAULT 0,
    dispatchers_ok INTEGER DEFAULT 0,
    dispatchers_failed INTEGER DEFAULT 0,
    flights_inserted INTEGER DEFAULT 0,
    calendar_inserted INTEGER DEFAULT 0,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS award_flights (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    scraped_at TEXT NOT NULL,
    origin TEXT NOT NULL,
    destination TEXT NOT NULL,
    departure_date TEXT NOT NULL,
    cabin TEXT NOT NULL,
    rbd TEXT NOT NULL,
    miles INTEGER NOT NULL,
    taxes REAL NOT NULL,
    currency TEXT NOT NULL,
    seats_left INTEGER,
    flight_numbers TEXT NOT NULL,
    operating_carriers TEXT NOT NULL,
    segment_count INTEGER NOT NULL,
    departure_time TEXT,
    arrival_time TEXT,
    duration_minutes INTEGER,
    details_json TEXT NOT NULL,
    UNIQUE(run_id, origin, destination, departure_date, cabin, rbd, miles, taxes, flight_numbers)
);
CREATE INDEX IF NOT EXISTS idx_award_flights_route_date ON award_flights(origin, destination, departure_date, cabin);
CREATE INDEX IF NOT EXISTS idx_award_flights_scraped ON award_flights(scraped_at);
CREATE TABLE IF NOT EXISTS calendar_prices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    scraped_at TEXT NOT NULL,
    origin TEXT NOT NULL,
    destination TEXT NOT NULL,
    date TEXT NOT NULL,
    miles INTEGER NOT NULL,
    taxes REAL NOT NULL,
    currency TEXT NOT NULL,
    UNIQUE(run_id, origin, destination, date, miles, taxes, currency)
);
CREATE INDEX IF NOT EXISTS idx_calendar_route_date ON calendar_prices(origin, destination, date);
CREATE TABLE IF NOT EXISTS search_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    origin TEXT NOT NULL,
    destination TEXT NOT NULL,
    departure_date TEXT NOT NULL,
    cabin TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','available','no_seats','error')),
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_search_coverage
ON search_observations(run_id, origin, destination, departure_date, cabin, id);
"""


class DB:
    def __init__(self, path=DB_PATH):
        self.conn = sqlite3.connect(path, timeout=60)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def start_run(self, routes, days):
        cur = self.conn.execute(
            "INSERT INTO scrape_runs (started_at, status, routes, days_requested) VALUES (?, 'running', ?, ?)",
            (datetime.now(timezone.utc).isoformat(), ",".join(routes), days))
        self.conn.commit()
        return cur.lastrowid

    def finish_run(self, run_id, status, **counts):
        cols = ["finished_at", "status"] + list(counts)
        vals = [datetime.now(timezone.utc).isoformat(), status] + list(counts.values())
        self.conn.execute(f"UPDATE scrape_runs SET {', '.join(c + '=?' for c in cols)} WHERE id=?", vals + [run_id])
        self.conn.commit()

    def add_flights(self, run_id, rows):
        for row in rows:
            try:
                validate_stored_row({"origin": row[0], "destination": row[1], "departure_date": row[2], "details_json": row[-1]})
            except RouteMismatch as error:
                try:
                    path = save_evidence(os.path.join(HOME, "route-evidence"), error, details_json=row[-1])
                except OSError:
                    path = "capture_unavailable"
                log(f"{error}; evidence={path}; refusing database insert")
                raise
        now = datetime.now(timezone.utc).isoformat()
        before = self.conn.total_changes
        self.conn.executemany(
            """INSERT OR IGNORE INTO award_flights
               (run_id, scraped_at, origin, destination, departure_date, cabin, rbd, miles, taxes,
                currency, seats_left, flight_numbers, operating_carriers, segment_count,
                departure_time, arrival_time, duration_minutes, details_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [(run_id, now, *r) for r in rows])
        self.conn.commit()
        return self.conn.total_changes - before

    def add_calendar(self, run_id, origin, destination, cells):
        now = datetime.now(timezone.utc).isoformat()
        before = self.conn.total_changes
        self.conn.executemany(
            """INSERT OR IGNORE INTO calendar_prices
               (run_id, scraped_at, origin, destination, date, miles, taxes, currency)
               VALUES (?,?,?,?,?,?,?,?)""",
            [(run_id, now, origin, destination, *c) for c in cells])
        self.conn.commit()
        return self.conn.total_changes - before

    def observe(self, run_id, origin, destination, date, status, detail=None, flights=()):
        now = datetime.now(timezone.utc).isoformat()
        self.conn.executemany(
            """INSERT INTO search_observations
            (run_id, observed_at, origin, destination, departure_date, cabin, status, detail)
            VALUES (?,?,?,?,?,?,?,?)""",
            [(run_id, now, origin, destination, date, cabin,
              ("available" if any(f["cabin"] == cabin for f in flights) else "no_seats")
              if status == "complete" else status, detail) for cabin in CABINS])
        self.conn.commit()

    def close(self):
        self.conn.close()


# ---------------------------------------------------------------------------
# IMAP OTP
# ---------------------------------------------------------------------------
def fetch_otp(dt_sent, timeout=70):
    """Poll the MXroute mailbox for a fresh 'SAA Voyager Verification Code' email."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            m = imaplib.IMAP4_SSL(IMAP_SERVER, 993, timeout=25)
            try:
                m.login(EMAIL, IMAP_PASSWORD)
                m.select("INBOX")
                typ, data = m.search(
                    None,
                    f'(FROM @flysaa.com SUBJECT "SAA Voyager Verification Code" TO "{EMAIL}")')
                ids = (data[0] or b"").split()
                codes = []
                for uid in ids:
                    typ, raw = m.fetch(uid, "(RFC822)")
                    msg = raw[0][1].decode("utf-8", "replace")
                    dm = re.search(r"^Date:\s*(.+)$", msg, re.M)
                    dt = parsedate_to_datetime(dm.group(1)) if dm else None
                    if dt and dt < dt_sent - timedelta(seconds=20):
                        continue
                    codes.extend(re.findall(r'color:#FFFFFF">\s*(\d{6})', msg))
                if codes:
                    return codes[-1]
            finally:
                try:
                    m.logout()
                except Exception:
                    pass
        except Exception as e:
            log(f"IMAP poll error: {e}")
        time.sleep(3)
    return None


# ---------------------------------------------------------------------------
# Chrome / CDP helpers
# ---------------------------------------------------------------------------
class SAABrowser:
    def __init__(self, proxy=None, port=CDP_PORT):
        # Never carry a reese84 cookie across different proxy identities.
        identity = "direct" if proxy is None else hashlib.sha256(
            (str(proxy[0]) + ":" + str(proxy[1]) + "|" + str(proxy[2])).encode()).hexdigest()[:12]
        root = os.path.join(HOME, "chrome_profiles")
        os.makedirs(root, mode=0o700, exist_ok=True)
        os.chmod(root, 0o700)
        self.chrome = Chrome(os.path.join(root, identity), port=port, proxy=proxy, swiftshader=False)
        self.cdp = self.chrome.cdp
        self.cdp.call("Network.enable", {"maxTotalBufferSize": 64000000, "maxResourceBufferSize": 8000000, "maxPostDataSize": 1048576, "enableDurableMessages": True})
        self.cdp.call("Runtime.enable")
        self.session_path = os.path.join(root, identity, "imperva-session.json")
        saved_ua = session_state.load(self.session_path).get("user_agent")
        self.booking_user_agent = saved_ua if session_state.valid_ua(saved_ua) else CHROME_UA
        self.set_linux_ua()
        self.state = self._load_state()
        self.imperva = ImpervaBrowser(self.cdp, log, os.path.join(HOME, "imperva-evidence"),
            solver=NONECAP_CLIENT, proxy=proxy,
            get_user_agent=lambda: self.booking_user_agent,
            set_user_agent=self.set_booking_user_agent, state_path=self.session_path)

    def set_linux_ua(self):
        self.cdp.call("Emulation.setTimezoneOverride", {"timezoneId": BROWSER_TZ})
        self.cdp.call("Emulation.setUserAgentOverride", {
            "userAgent": LINUX_UA, "platform": "Linux x86_64",
            "userAgentMetadata": LINUX_META, "acceptLanguage": "en-US,en;q=0.9",
        })

    def set_booking_user_agent(self, user_agent):
        if not isinstance(user_agent, str) or not 20 <= len(user_agent) <= 500 or any(ord(c) < 32 for c in user_agent):
            raise ValueError("Invalid solver user agent")
        self.booking_user_agent = user_agent
        self.set_mac_ua()

    def set_mac_ua(self):
        if getattr(self, "booking_user_agent", None) and self.booking_user_agent != CHROME_UA:
            ua = self.booking_user_agent
            platform = "MacIntel" if "Macintosh" in ua else "Win32" if "Windows" in ua else "Linux x86_64"
            self.cdp.call("Emulation.setUserAgentOverride", {"userAgent": ua, "platform": platform, "acceptLanguage": "en-US,en;q=0.9"})
            return
        self.cdp.call("Emulation.setUserAgentOverride", {
            "userAgent": CHROME_UA, "platform": "MacIntel",
            "userAgentMetadata": CHROME_META, "acceptLanguage": "en-US,en;q=0.9",
        })

    @staticmethod
    def _load_state():
        if os.path.exists(STATE_PATH):
            try:
                with open(STATE_PATH) as f:
                    return json.load(f)
            except (ValueError, OSError):
                pass
        return {}

    def _save_state(self):
        tmp = STATE_PATH + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, STATE_PATH)

    def is_alive(self):
        if self.chrome.proc is None or self.chrome.proc.poll() is not None:
            return False
        try:
            self.cdp.call("Browser.getVersion", timeout=5)
            self.cdp.call("Runtime.evaluate", {"expression": "1", "returnByValue": True}, timeout=5)
            return True
        except Exception:
            return False

    def close(self):
        if getattr(self, "imperva", None):
            self.imperva.save_session()
            self.imperva._captcha_feedback("unknown", "browser_closed_before_verdict")
        self.chrome.close()

    def myvoyager_api(self, path, method="GET", payload=None, headers=None, referer=None):
        h = {"accept": "application/json, text/plain, */*",
             "accept-language": "en", "clienttype": CLIENT_TYPE}
        if referer:
            h["referer"] = referer
        if headers:
            h.update(headers)
        if payload is not None:
            h["content-type"] = "application/json"
        # These APIs authenticate with explicit bearer/app/Turnstile headers,
        # not booking cookies. Broad .flysaa.com Imperva cookies plus TWO JWT
        # refresh headers can exceed the member gateway's header limit.
        # Omission is per-request: the booking cookie jar is never cleared.
        out = self.cdp.js_fetch(MYVOYAGER_API + path, method=method, headers=h,
                                body=json.dumps(payload) if payload is not None else None, credentials="omit")
        return out

    def _wait_turnstile(self, timeout=180):
        """Interact with the widget and require a real response token."""
        deadline = time.monotonic() + timeout
        last_click = 0
        clicks = 0
        while time.monotonic() < deadline:
            tok = self.cdp.eval("""(() => {
              const el = document.querySelector('input[name="cf-turnstile-response"]');
              if (el && el.value) return el.value;
              try { const t = window.turnstile && window.turnstile.getResponse && window.turnstile.getResponse();
                    if (t) return t; } catch(e) {}
              return '';
            })()""")
            if tok:
                return tok
            if clicks < 4 and time.monotonic() - last_click >= 20:
                last_click = time.monotonic()
                try:
                    if self.cdp.click_challenge_checkbox():
                        clicks += 1
                        log(f"Turnstile: browser mouse click on checkbox ({clicks}/4)")
                except Exception as e:
                    log(f"Turnstile interaction not ready ({type(e).__name__})")
            time.sleep(1)
        return None

    def full_login(self):
        """Log in with a Chrome-solved Turnstile token and an IMAP OTP."""
        self.set_linux_ua()
        log("Logging in (Chrome Turnstile + IMAP OTP)")
        self.cdp.navigate(MYVOYAGER_BASE + "/member/auth/login", wait_until="domContentLoaded", timeout=60)
        token = self._wait_turnstile()
        if not token:
            diag = self.cdp.eval("""(() => ({
              hasTurnstile: typeof window.turnstile,
              widget: !!document.querySelector('input[name="cf-turnstile-response"]'),
              iframes: document.querySelectorAll('iframe').length
            }))()""")
            raise AuthenticationError(f"Cloudflare Turnstile token was not obtained ({diag})")
        login = self.myvoyager_api(
            "authservice/users/v2/login", "POST",
            {"object": {"membershipNumber": MEMBER_ID, "customerPassword": SAA_PASSWORD,
                        "partnerCode": "SA", "clientCode": "MP", "companyCode": "SA", "programCode": "VOYAG"}},
            {"clientid": CLIENT_ID, "secret": SECRET, "captchatype": "cloudflare", "captchatoken": token},
            MYVOYAGER_BASE + "/member/auth/login")
        temp_token = login["headers"].get("ps-temp_token")
        cust = ((login.get("json") or {}).get("object", {}).get("loginResponse") or {}).get("customerNumber")
        if not (temp_token and cust):
            raise AuthenticationError(f"password login failed (HTTP {login['status']}); no OTP sent", login['status'])
        dt_sent = datetime.now(timezone.utc) - timedelta(seconds=2)
        send = self.myvoyager_api(
            "member-service/prdt/member/token/v1/create", "POST",
            {"object": {"companyCode": "SA", "programCode": "VOYAG", "membershipNumber": MEMBER_ID,
                        "tokenMode": "E", "resend": False, "partnerCode": "SA", "clientCode": "MP"}},
            {"authorization": "Bearer " + temp_token},
            MYVOYAGER_BASE + "/member/auth/two-factor-authentication")
        if (send["json"].get("object") or {}).get("tokenGenerationStatus") != "SUCCESS":
            raise AuthenticationError(f"OTP send failed (HTTP {send['status']}); response kept private")
        time.sleep(5)
        code = fetch_otp(dt_sent)
        if not code:
            raise AuthenticationError("OTP email not found in mailbox")
        gen = self.myvoyager_api(
            "authservice/v1/generate-token", "POST",
            {"object": {"companyCode": "SA", "programCode": "VOYAG", "customerNumber": cust,
                        "tokenType": "ML", "tokenMode": "E", "partnerCode": "SA", "clientCode": "MP"}},
            {"authorization": "Bearer " + temp_token, "mfatoken": code,
             "clientid": CLIENT_ID, "secret": SECRET},
            MYVOYAGER_BASE + "/member/auth/two-factor-authentication")
        if not gen["json"].get("success"):
            raise AuthenticationError(f"OTP rejected (HTTP {gen['status']})", gen['status'])
        accesskey = gen["headers"].get("accesskey")
        cid = (gen["json"].get("loginResponse") or {}).get("cid")
        tok_res = self.myvoyager_api("authservice/auth/getToken", "GET",
                                     headers={"accesskey": accesskey, "cid": cid},
                                     referer=MYVOYAGER_BASE + "/member/auth/two-factor-authentication")
        ps_token = tok_res["headers"].get("ps-token")
        if not (tok_res["json"].get("success") and ps_token and tok_res["headers"].get("ps-refreshtoken")):
            raise AuthenticationError(f"getToken failed (HTTP {tok_res['status']})", tok_res['status'])
        self.state["ps_token"] = ps_token
        self.state["refresh_token"] = tok_res["headers"].get("ps-refreshtoken")
        self.state["issued_at"] = time.time()
        self.state["refreshes"] = 0
        self._save_state()  # Persist the rotated pair before any further network request.
        self._load_profile(ps_token)
        log("Login OK (OTP)")
        return True

    def _load_profile(self, ps_token):
        auth = {"authorization": "Bearer " + ps_token}
        ref = MYVOYAGER_BASE + "/member/dashboard"
        profile = self.myvoyager_api("member-service/prdt/member/v1/profile/retrieve", "POST",
                                     {"object": {"companyCode": "SA", "programCode": "VOYAG",
                                                 "membershipNumber": MEMBER_ID}}, auth, ref)
        summary = self.myvoyager_api("member-service/prdt/member/v1/account-summary", "POST",
                                     {"object": {"companyCode": "SA", "programCode": "VOYAG",
                                                 "membershipNumber": MEMBER_ID,
                                                 "isBonusRequired": "Y", "tierOptionsRequired": True}}, auth, ref)
        if not (profile["status"] == 200 and summary["status"] == 200
                and profile["json"].get("object", {}).get("memberAccount", {}).get("memberProfile", {}).get("individualInfo")
                and summary["json"].get("object")):
            raise AuthenticationError(f"Authenticated member profile/summary not verified (HTTP {profile['status']}/{summary['status']})",
                                      401 if 401 in (profile['status'], summary['status']) else None)
        self.state["profile"] = profile["json"]
        self.state["summary"] = summary["json"]
        self._save_state()

    def ensure_login(self, force_refresh=False, allow_full_login=True):
        try:
            return self._ensure_login(force_refresh=force_refresh, allow_full_login=allow_full_login)
        except AuthenticationError:
            raise
        except Exception:
            # Transport/page/login failures are SESSION failures, not hundreds
            # of independent date failures. Do not echo tokens or raw replies.
            raise AuthenticationError("Authentication context/login unresolved; scan must pause") from None
        finally:
            try:
                self.set_mac_ua()
            except Exception:
                pass  # Do not mask the original failure if CDP itself died.

    def _ensure_login(self, force_refresh=False, allow_full_login=True):
        """Chain rotated pairs without an artificial chain limit.

        A challenge/transport error is not an authentication rejection. Persist
        each complete pair before profile validation; never retry a spent pair.
        The process lock in main also serializes the between-sweeps keeper.
        """
        self.set_linux_ua()
        self.cdp.navigate(MYVOYAGER_BASE + "/member/auth/login", wait_until="domContentLoaded", timeout=60)
        tok, rt = self.state.get("ps_token"), self.state.get("refresh_token")
        if tok and rt:
            due = time.time() - self.state.get("issued_at", 0) >= REFRESH_AFTER
            if force_refresh or due:
                ref = self.myvoyager_api(
                    "authservice/auth/refresh", "GET",
                    headers={"authorization": "Bearer " + tok, "refreshtoken": rt,
                             "clientid": CLIENT_ID, "secret": SECRET},
                    referer=MYVOYAGER_BASE + "/member/dashboard")
                h, answer = ref.get("headers", {}), ref.get("json") or {}
                if ref["status"] == 200 and answer.get("success") is True and h.get("ps-token") and h.get("ps-refreshtoken"):
                    self.state.update(ps_token=h["ps-token"], refresh_token=h["ps-refreshtoken"],
                                      issued_at=time.time(), refreshes=int(self.state.get("refreshes") or 0) + 1)
                    self._save_state()
                    tok = self.state["ps_token"]
                    log(f"Authentication token pair rotated (chain={self.state['refreshes']}; no OTP required)")
                elif ref["status"] == 200 and answer.get("success") is True:
                    self.state.pop("ps_token", None)
                    self.state.pop("refresh_token", None)
                    self._save_state()
                    raise AuthenticationError("Refresh returned an incomplete rotated pair; refusing to reuse the old pair")
                elif ref["status"] == 401 or (ref["status"] == 200 and answer.get("success") is False):
                    self.state.pop("ps_token", None)
                    self.state.pop("refresh_token", None)
                    self._save_state()
                    tok = None
                    log(f"SAA rejected refresh (HTTP {ref['status']}); fresh login required")
                else:
                    raise AuthenticationError(f"Refresh unresolved (HTTP {ref['status']}); scan paused, not an authentication verdict", ref['status'])
            if tok:
                try:
                    self._load_profile(tok)  # Validate the bearer, not just the refresh response.
                except AuthenticationError as error:
                    if error.status == 401 and not force_refresh:
                        return self._ensure_login(force_refresh=True, allow_full_login=allow_full_login)
                    raise
                if not getattr(self, "_capture_installed", False):
                    self.cdp.install_capture()
                    self._capture_installed = True
                log("Authenticated profile verified; availability not yet checked")
                return True
        if not allow_full_login:
            raise AuthenticationError("No renewable session; keeper will not send OTPs")
        ok = self.full_login()
        if not getattr(self, "_capture_installed", False):
            self.cdp.install_capture()
            self._capture_installed = True
        return ok

    @property
    def ps_token(self):
        return self.state["ps_token"]

    def light_login(self):
        """Build the tripFlow lightLogin profile blob (from scrapers/saa/voyager.py)."""
        info = (self.state["profile"]["object"]["memberAccount"]["memberProfile"]["individualInfo"])
        summary = self.state["summary"]["object"]
        contacts = {c.get("addressType"): c for c in (info.get("memberContactInfos") or []) if c}
        home = contacts.get("H") or next(iter(contacts.values()), {})
        mcc = home.get("mobileISDCode") or "+1"
        mobile = home.get("mobileNumber") or ""
        try:
            dob = datetime.strptime(info.get("dateOfBirth") or "", "%d-%b-%Y").strftime("%Y%m%d0000")
        except (ValueError, TypeError):
            dob = "199001010000"
        miles = 0
        for pd in summary.get("pointDetails") or []:
            if pd.get("pointType") == "SAAML":
                miles = int(pd.get("points") or 0)
        return {
            "DIRECT_LOGIN": "YES", "PASSWORD_2": "amadeus", "PASSWORD_1": "amadeus",
            "DELIVERY_TYPE": "ETCKT", "NUMBER_OF_PROFILES": "1",
            "TITLE_1": info.get("title") or "MR", "SUFFIX_1": "",
            "FIRST_NAME_1": info.get("givenName") or "", "LAST_NAME_1": info.get("familyName") or "",
            "MIDDLE_NAME_1": "", "DATE_OF_BIRTH_1": dob, "GENDER_1": info.get("gender") or "M",
            "NATIONALITY_1": info.get("memberNationality") or "US",
            "PREF_AIR_FREQ_AIRLINE_1_1": "SA", "PREF_AIR_FREQ_NUMBER_1_1": MEMBER_ID,
            "CONTACT_POINT_MOBILE_1_OC": mcc, "CONTACT_POINT_MOBILE": mobile,
            "CONTACT_POINT_EMAIL_1": home.get("emailAddress") or EMAIL,
            "CONTACT_POINT_MOBILE_PHONE_1": f"{mcc} {mobile}",
            "CONTACT_POINT_HOME_PHONE_OC": mcc, "CONTACT_POINT_HOME_PHONE": mobile,
            "CONTACT_POINT_HOME_PHONE_1": f"{mcc} {mobile}",
            "CONTACT_POINT_BUSINESS_PHONE_1": "",
            "AIR_CC_ADDRESS_FIRSTLINE": "NA NA", "AIR_CC_ADDRESS_STATE": "NA",
            "AIR_CC_ADDRESS_CITY": "NA", "AIR_CC_ADDRESS_ZIPCODE": home.get("zipCode") or "60607",
            "AIR_CC_ADDRESS_COUNTRY": home.get("country") or "US",
            "PREF_AIR_FREQ_LEVEL_1_1": summary.get("tierCode") or "100",
            "PREF_AIR_FREQ_LEVEL_NAME_1_1": summary.get("tierName") or "Blue",
            "PREF_AIR_FREQ_MILES_1_1": str(miles), "PREF_AIR_FREQ_TIER_MILES_1_1": "0",
            "PREF_AIR_FREQ_REQ_POINTS_1_1": "20000",
            "PREF_AIR_FREQ_NEXT_LEVEL_1_1": "Silver-S_Silver",
            "PREF_AIR_FREQ_SECTOR_1_1": "0", "USER_ID": MEMBER_ID,
            "PAYMENT_TYPE": "CC1", "status": "status",
        }

    def trip_flow(self, origin, destination, dep_date, retry=True):
        """Mint the Amadeus Override.action ENC deeplink for one route+date."""
        if time.time() - self.state.get("issued_at", 0) >= REFRESH_AFTER:
            self.ensure_login()
        self.cdp.navigate(MYVOYAGER_BASE + "/member/dashboard", wait_until="domContentLoaded", timeout=60)
        payload = {"object": {
            "companyCode": "SA", "programCode": "VOYAG", "membershipNumber": MEMBER_ID,
            "LANGUAGE": "EN", "SO_SITE_FP_CONVERT_TO_MILES": "TRUE",
            "DATE_RANGE_QUALIFIER_1": "C", "COUNTRY_SITE": "US",
            "SO_SITE_AWARD_CONVERTER_MODE": "MILES", "DATE_RANGE_VALUE_1": "0",
            "B_LOCATION_1": origin, "E_LOCATION_1": destination,
            "B_DATE_1": dep_date.strftime("%Y%m%d0000"),
            "TRIP_TYPE": "O", "TRAVELLER_TYPE_1": "ADT",
            "CABIN_CLASS": "E", "CABIN": "E", "PAYMENT_PAGE": PAYMENT_PAGE,
            "MILES_PAY_OPTION": "certificate", "lightLogin": self.light_login(),
        }}
        out = self.myvoyager_api("master-service/impl/external/flight/tripFlow", "POST", payload,
                                 {"authorization": "Bearer " + self.ps_token},
                                 MYVOYAGER_BASE + "/member/dashboard")
        tr = (out["json"].get("object") or {}).get("tripFlowResponse") or {}
        if out["status"] == 401 and retry:
            self.ensure_login(force_refresh=True)
            return self.trip_flow(origin, destination, dep_date, retry=False)
        if not tr.get("params"):
            if out["status"] == 401:
                raise AuthenticationError("tripFlow failed (HTTP 401) after bounded session recovery", 401)
            raise RuntimeError(f"tripFlow failed (HTTP {out['status']}); no usable deeplink")
        return tr


# ---------------------------------------------------------------------------
# Amadeus FPR / Dispatcher
# ---------------------------------------------------------------------------
def wait_for_action(cdp, action_name, timeout=50):
    """Navigate already started; wait for an Amadeus .action JSON response (captured by JS hook)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            cap = cdp.captured(action_name)
        except Exception:
            cap = None
        if cap and cap.get("text"):
            try:
                result = json.loads(cap["text"])
                if not isinstance(result, dict):
                    return {"_raw": "unexpected JSON type", "_status": cap.get("status")}
                result["_status"] = cap.get("status")
                return result
            except ValueError:
                return {"_raw": cap["text"], "_url": cap.get("url", ""), "_status": cap.get("status")}
        time.sleep(0.7)
    return None


def fpr_error_codes(fpr):
    errs = (fpr.get("data", {}).get("pageDefinitionConfig", {}).get("pageData", {})
            .get("errorList", {}).get("globalErrors", {}).get("E", []))
    return [str(e.get("code")) for e in errs if isinstance(e, dict) and e.get("code") is not None]


def parse_calendar(fpr):
    """Return list of (YYYY-MM-DD, miles, tax, currency) from CalendarMatrix."""
    data = fpr.get("data", {}).get("pageDefinitionConfig", {}).get("pageData", {})
    cal = data.get("business", {}).get("CalendarMatrix", {})
    currency = (cal.get("currencyBean") or {}).get("code", "")
    out = []
    for cell in cal.get("listCells", []):
        try:
            date_str = amadeus_dt_to_date(cell.get("outboundDate"))
        except ValueError:
            continue
        tp = cell.get("totalPrice") or {}
        if not tp:
            continue
        miles = int(float((tp.get("totalMiles") or {}).get("amount") or 0))
        cash = float((tp.get("totalAmount") or {}).get("amount") or 0)
        cur = ((tp.get("totalAmount") or {}).get("currency") or {}).get("code") or currency or "USD"
        out.append((date_str, miles, round(cash, 2), cur))
    return out


def parse_availability(fpr):
    """Parse FlexPricerAvailabilityDispatcherPui/availability response.

    Mirrors SAAVoyagerClient._parse_flex_pricer_results from taekusawardsearch.
    Returns (parsed_results, error).
    """
    data = fpr.get("data", {}).get("pageDefinitionConfig", {}).get("pageData", {})
    errs = data.get("errorList", {}).get("globalErrors", {}).get("E", [])
    if errs:
        msg = str(errs[0].get("message") or "Unknown SAA availability error")
        if {str(e.get("code")) for e in errs} == {"66002"}:
            return [], None
        return [], msg
    availability = data.get("business", {}).get("Availability", {})
    if not availability.get("proposedBounds"):
        return [], "Missing Availability.proposedBounds; not evidence of no seats"
    if not isinstance(availability.get("matrix", {}).get("rows"), dict) or not isinstance(availability.get("recommendationList"), list):
        return [], "Incomplete Availability matrix/recommendations"
    currency = availability.get("currencyBean", {}).get("code", "USD") or "USD"
    bounded_results = []
    for bound in availability["proposedBounds"]:
        results_map = {}
        for group in bound.get("proposedFlightsGroup", []):
            segments = []
            for seg in group["segments"]:
                airline = seg["airline"]["code"]
                segments.append({
                    "originCode": seg["beginLocation"]["locationCode"],
                    "destinationCode": seg["endLocation"]["locationCode"],
                    "departureTime": amadeus_dt_to_iso(seg["beginDate"]),
                    "arrivalTime": amadeus_dt_to_iso(seg["endDate"]),
                    "marketingCarrier": airline,
                    "operatingCarrier": airline,
                    "flightNumber": seg["flightNumber"],
                    "duration": int(seg.get("segmentTime", 0) / 60000),
                    "equipmentCode": (seg.get("equipment") or {}).get("code", ""),
                    **amadeus_technical_stops(seg),
                })
            raw = group["segments"]
            for i in range(len(segments) - 1):
                try:
                    arrival = amadeus_strptime(raw[i].get("endDateGMT"))
                    departure = amadeus_strptime(raw[i + 1].get("beginDateGMT"))
                    segments[i]["layoverDuration"] = int((departure - arrival).total_seconds() // 60)
                except ValueError:
                    continue
            results_map[group["proposedBoundId"]] = {
                "departureTime": segments[0]["departureTime"],
                "arrivalTime": segments[-1]["arrivalTime"],
                "segments": segments,
            }
        bounded_results.append(results_map)

    parsed = []
    matrix_rows = availability.get("matrix", {}).get("rows", {})
    reco_list = availability.get("recommendationList", [])
    for row in matrix_rows.values():
        for cell in row.get("listCells", []):
            recs = cell.get("recommendationsIndex", [])
            if not recs:
                continue
            reco = reco_list[recs[0]] if 0 <= recs[0] < len(reco_list) else None
            if not reco:
                continue
            miles = reco.get("bounds", [{}])[0].get("boundAmount", {}).get("milesCost", 0)
            taxes = float(reco.get("bounds", [{}])[0].get("boundAmount", {}).get("totalAmount", 0))
            for index, cf in enumerate(cell.get("flights", [])):
                fid = cf["flightId"]
                if index >= len(bounded_results) or fid not in bounded_results[index]:
                    continue
                itin = dict(bounded_results[index][fid])
                itin["segments"] = [dict(segment) for segment in itin["segments"]]
                rbd = cf.get("rbd", "")
                cabin = STAR_RBD_TO_CABIN.get(rbd)
                if cabin is None:
                    return [], f"Unrecognized award booking class: {rbd!r}"
                if cabin not in CABINS:
                    continue
                itin["rbd"] = rbd
                itin["cabin"] = cabin
                itin["miles"] = int(miles or 0)
                itin["taxes"] = round(taxes, 2)
                itin["currency"] = currency
                itin["seatsLeft"] = cf.get("numberOfSeatsLeft", 0)
                for seg in itin["segments"]:
                    seg["cabinName"] = cabin
                    seg["bookingCode"] = rbd
                parsed.append(itin)
    return parsed, None


def amadeus_post(cdp, resource, payload, jsessionid=None, headers=None, timeout=60):
    """POST form-encoded data to book.flysaa.com from the Override.action page."""
    h = {"content-type": "application/x-www-form-urlencoded;charset=UTF-8",
         "accept": "*/*", "origin": "https://book.flysaa.com",
         "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors",
         "sec-fetch-dest": "empty", "priority": "u=1, i",
         "x-requested-with": "XMLHttpRequest"}
    if headers:
        h.update(headers)
    body = urlencode(payload) if isinstance(payload, dict) else payload
    url = AMADEUS_BASE + resource
    if jsessionid:
        url += ";jsessionid=" + jsessionid
    h["referer"] = AMADEUS_BASE + "Override.action"
    response = cdp.js_fetch(url, method="POST", headers=h, body=body, timeout=timeout, raw=True)
    response["requestBody"] = body
    return response


def dispatcher_params(fpr, date_str=None):
    """Build FlexPricerAvailabilityDispatcherPui payload from FPR's prevDMin."""
    data = fpr.get("data", {}).get("pageDefinitionConfig", {}).get("pageData", {})
    prev = (data.get("business", {}).get("CalendarMatrix", {}) or {}).get("prevDMin", {}) or {}
    if not prev:
        return None
    params = dict(prev)
    params.update({
        "PAGE_TICKET": "0", "DISPLAY_TYPE": "1", "SELECTED_AIRLINE": "undefined",
        "PRICING_TYPE": "I", "FORCE_CALENDAR": "FALSE", "DATE_RANGE_VALUE_1": "0",
        "PLTG_IS_UPSELL": "undefined",
    })
    if date_str:
        dt = datetime.strptime(date_str, "%Y-%m-%d")
        params["B_DATE_1"] = dt.strftime("%Y%m%d0000")
        params["DATE_RANGE_VALUE_2"] = "0"
        params["B_DATE_2"] = "NaNaNaNaNaN"
    else:
        params["DATE_RANGE_VALUE_2"] = "0"
        params["B_DATE_2"] = "NaNaNaNaNaN"
    params.pop("GATEWAY_INTERNAL_ACTION", None)
    params["isOverrideAction"] = "false"
    params["_t"] = str(int(time.time() * 1000))
    params["X-Accept-Charset"] = "iso-8859-1"
    return params


def is_blocked_page(fpr):
    if not isinstance(fpr, dict):
        return True
    raw = fpr.get("_raw") or ""
    if raw:
        return True  # any HTML response from an .action endpoint is a challenge/block
    if any(k in str(fpr.get("_url", "")) for k in ("_Incapsula_Resource", "hcaptcha")):
        return True
    status = fpr.get("_status")
    return status is not None and not 200 <= status < 300


class ProxyManager:
    """Legacy manual helper; production sweep uses persistent proxy_health policy."""

    def __init__(self, count, initial=0, cooldown=600, max_uses=8):
        self.count = count
        self.current = initial % count
        self.cooldown = cooldown
        self.max_uses = max_uses
        self.cooled_until = [0.0] * count
        self.uses = [0] * count

    def available(self):
        now = time.time()
        return [i for i in range(self.count) if self.cooled_until[i] <= now]

    def mark_blocked(self, idx, reason="request failure"):
        i = idx % self.count
        self.cooled_until[i] = time.time() + self.cooldown
        self.uses[i] = 0
        log(f"Proxy index {i} cooling down for {self.cooldown}s ({reason})")

    def next_proxy(self, blocked=False, reason="request failure"):
        if blocked:
            self.mark_blocked(self.current, reason)
        free = self.available()
        if not free:
            log(f"All proxies cooling down; waiting {max(0, min(self.cooled_until) - time.time()):.0f}s")
            while not free:
                # Cooperatively renew bearer tokens during long cooldowns.
                if getattr(self, "wait_hook", None):
                    self.wait_hook()
                time.sleep(min(30, max(0.1, min(self.cooled_until) - time.time())))
                free = self.available()
        # Prefer the least-used free proxy, excluding the current one when rotating.
        others = [i for i in free if i != self.current] or free
        others.sort(key=lambda i: (self.uses[i], self.cooled_until[i], i))
        self.current = others[0]
        return self.current

    def note_use(self):
        self.uses[self.current % self.count] += 1


# ---------------------------------------------------------------------------
# Main sweep
# ---------------------------------------------------------------------------
def keep_session_alive():
    """Renew between sweeps under the same process lock; never send OTP here."""
    last_report = None
    while True:
        try:
            with open(os.path.join(HOME, ".run.lock"), "a") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    time.sleep(30)
                    continue
                state = SAABrowser._load_state()
                if state.get("refresh_token") and time.time() - state.get("issued_at", 0) >= REFRESH_AFTER:
                    browser = SAABrowser(proxy=PROXIES[int(CONFIG.get("proxy_index", 0))], port=CDP_PORT)
                    try:
                        browser.ensure_login(force_refresh=True, allow_full_login=False)
                    finally:
                        browser.close()
                    last_report = None
        except Exception as exc:
            message = f"Session keeper: {type(exc).__name__}: {str(exc)[:200]}"
            if message != last_report:
                log(message)
                last_report = message
        time.sleep(30)


def main():
    p = argparse.ArgumentParser(description="SAA Voyager award inventory scraper (append-only SQLite history)")
    p.add_argument("--routes", help="Comma-separated routes, e.g. LHR-JFK,BOS-LHR (default: all 8)")
    p.add_argument("--days", type=int, default=HORIZON_DAYS, help="Days from today to sweep (default 365)")
    p.add_argument("--limit-dates", type=int, default=0, help="Test first N dates; deliberately marks the run partial")
    p.add_argument("--attempts", type=int, default=2, help="Bounded attempts per date")
    p.add_argument("--keepalive", action="store_true", help="Keep rotating existing session between scheduled sweeps; no OTPs")
    p.add_argument("--proxy", type=int, default=None, help="Initial proxy preference; otherwise use persisted health choice/config proxy_index")
    p.add_argument("--cooldown", type=int, default=None, help="Low-yield proxy rest in seconds (default 1800 or proxy_health config)")
    p.add_argument("--uses-per-proxy", type=int, default=0, help="Deprecated count-based rotation; measured health switching is automatic")
    p.add_argument("--resume-run", type=int, help="Resume an interrupted/partial run, retrying pending/error dates only")
    p.add_argument("--pace", type=float, default=1.0, help="Seconds between daily searches")
    p.add_argument("--session-lock-wait", type=session_wait_seconds, default=DEFAULT_SESSION_WAIT,
                   help="Seconds to wait for an in-progress keeper/maintenance operation (default 180; other sweeps never queue)")
    args = p.parse_args()
    if not CONFIG or not PROXIES:
        p.error("Copy config.example.json to config.json and supply credentials/proxies first")
    if (not 0 <= args.days <= HORIZON_DAYS or args.limit_dates < 0 or args.attempts < 1 or args.pace < 0
            or args.cooldown is not None and args.cooldown < 0):
        p.error("Invalid date horizon, limit, attempts or pace")
    if args.keepalive:
        return keep_session_alive()
    from sweep import run_sweep
    try:
        with sweep_locks(HOME, wait_seconds=args.session_lock_wait, log=log):
            return run_sweep(sys.modules[__name__], args)
    except LockUnavailable as error:
        log(str(error))
        return 75


if __name__ == "__main__":
    def _stop_signal(signum, frame):
        raise KeyboardInterrupt
    # Background shells may inherit SIGINT=ignored. Restore a graceful stop so
    # a controlled restart records the run as interrupted and closes Chrome.
    signal.signal(signal.SIGINT, _stop_signal)
    signal.signal(signal.SIGTERM, _stop_signal)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
