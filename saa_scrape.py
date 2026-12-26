#!/usr/bin/env python3
"""South African Airways Voyager award-inventory scraper for personal use.

Runs headful Google Chrome under Xvfb, controlled over CDP (no Playwright,
no Hyper, no CapSolver). Chrome's real browser environment solves:
  * Cloudflare Turnstile on myvoyager.flysaa.com login
  * Imperva/Incapsula reese84 on book.flysaa.com award search
All HTTP traffic runs inside Chrome's network stack so TLS fingerprint,
cookies and JS challenges stay coherent.

OTP codes are read from the MXroute IMAP mailbox. Results are appended to a
SQLite database; existing rows are never overwritten.

Usage:
  xvfb-run -a -s "-screen 0 1440x900x24" python3 saa_scrape.py
  xvfb-run -a -s "-screen 0 1440x900x24" python3 saa_scrape.py --limit-dates 3 --routes LHR-JFK
"""
import argparse
import imaplib
import json
import os
import random
import re
import sqlite3
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import unquote, urlencode

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdp import Chrome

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
except (OSError, ValueError) as _e:
    raise SystemExit(f"Cannot read {CONFIG_PATH}; copy config.example.json and fill in credentials: {_e}")

MEMBER_ID = str(CONFIG["member_id"])
SAA_PASSWORD = CONFIG["saa_password"]
EMAIL = CONFIG["email"]
IMAP_SERVER = CONFIG["imap_server"]
IMAP_PASSWORD = CONFIG["imap_password"]
PROXIES = [tuple(p) for p in CONFIG["proxies"]]
CLIENT_ID = "mpchl-client_id"
CLIENT_TYPE = "mpchl"
SECRET = "_SAAETEBTLLPTOMT"
MYVOYAGER_BASE = "https://myvoyager.flysaa.com"
MYVOYAGER_API = MYVOYAGER_BASE + "/api/"
AMADEUS_BASE = "https://book.flysaa.com/plnext/flysaaAwardDX/"
PAYMENT_PAGE = "https://voyager.flysaa.com/web/voyager/my-voyager/book-a-flight/payment"
TURNSTILE_SITEKEY = "0x4AAAAAADluV6HmXcTvFrdd"

DEFAULT_ROUTES = ["LHR-BOS", "LHR-JFK", "LHR-IAD", "LHR-EWR",
                  "BOS-LHR", "JFK-LHR", "IAD-LHR", "EWR-LHR"]
BOOKING_WINDOW = 358
HORIZON_DAYS = 365
MAX_REFRESH_CHAIN = 2  # ~30 min; then fresh Turnstile + OTP login
CABINS = ("ECONOMY", "BUSINESS")
STAR_RBD_TO_CABIN = {"X": "ECONOMY", "I": "BUSINESS", "O": "FIRST"}

# Match the user's macOS Chrome 159 HAR so Imperva's reese84 sensor produces
# a valid cookie instead of escalating to an hCaptcha challenge.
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
_SEPARATORS = re.compile(r"[,\s]+")
AMADEUS_DATETIME_FORMAT = "%b %d %Y %I:%M:%S %p"


def log(msg):
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    try:
        with open(LOG_PATH, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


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
        self.chrome = Chrome(PROFILE_DIR, port=port, proxy=proxy)
        self.cdp = self.chrome.cdp
        self.cdp.call("Network.enable")
        self.cdp.call("Runtime.enable")
        self.cdp.call("Emulation.setUserAgentOverride", {
            "userAgent": CHROME_UA, "platform": "MacIntel",
            "userAgentMetadata": CHROME_META, "acceptLanguage": "en-US,en;q=0.9",
        })
        self.cdp.install_capture()
        self.state = self._load_state()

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
        with open(tmp, "w") as f:
            json.dump(self.state, f)
        os.replace(tmp, STATE_PATH)

    def close(self):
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
        out = self.cdp.js_fetch(MYVOYAGER_API + path, method=method, headers=h,
                                body=json.dumps(payload) if payload is not None else None)
        return out

    def _wait_turnstile(self, timeout=100):
        deadline = time.time() + timeout
        started = time.time()
        triggered = False
        while time.time() < deadline:
            tok = self.cdp.eval("""(() => {
              const el = document.querySelector('input[name="cf-turnstile-response"]');
              if (el && el.value) return el.value;
              try { const t = window.turnstile && window.turnstile.getResponse && window.turnstile.getResponse();
                    if (t) return t; } catch(e) {}
              return '';
            })()""")
            if tok:
                return tok
            # Some Turnstile modes wait for an explicit execute() call.
            if not triggered and time.time() - started > 25:
                triggered = True
                self.cdp.eval("(() => { try { window.turnstile.execute(); } catch(e) {} })()")
            time.sleep(1)
        return None

    def full_login(self):
        """Log in with a Chrome-solved Turnstile token and an IMAP OTP."""
        log("Logging in (Chrome Turnstile + IMAP OTP)")
        self.cdp.navigate(MYVOYAGER_BASE + "/member/auth/login", wait_until="domContentLoaded", timeout=60)
        token = self._wait_turnstile()
        if not token:
            diag = self.cdp.eval("""(() => ({
              hasTurnstile: typeof window.turnstile,
              widget: !!document.querySelector('input[name="cf-turnstile-response"]'),
              iframes: document.querySelectorAll('iframe').length
            }))()""")
            raise RuntimeError(f"Cloudflare Turnstile token was not obtained ({diag})")
        login = self.myvoyager_api(
            "authservice/users/v2/login", "POST",
            {"object": {"membershipNumber": MEMBER_ID, "customerPassword": SAA_PASSWORD,
                        "partnerCode": "SA", "clientCode": "MP", "companyCode": "SA", "programCode": "VOYAG"}},
            {"clientid": CLIENT_ID, "secret": SECRET, "captchatype": "cloudflare", "captchatoken": token},
            MYVOYAGER_BASE + "/member/auth/login")
        temp_token = login["headers"].get("ps-temp_token")
        cust = (login["json"].get("object", {}).get("loginResponse") or {}).get("customerNumber")
        if not (temp_token and cust):
            raise RuntimeError(f"password login failed ({login['status']}): {login['body'][:250]}")
        dt_sent = datetime.now(timezone.utc) - timedelta(seconds=2)
        send = self.myvoyager_api(
            "member-service/prdt/member/token/v1/create", "POST",
            {"object": {"companyCode": "SA", "programCode": "VOYAG", "membershipNumber": MEMBER_ID,
                        "tokenMode": "E", "resend": False, "partnerCode": "SA", "clientCode": "MP"}},
            {"authorization": "Bearer " + temp_token},
            MYVOYAGER_BASE + "/member/auth/two-factor-authentication")
        if (send["json"].get("object") or {}).get("tokenGenerationStatus") != "SUCCESS":
            raise RuntimeError(f"OTP send failed ({send['status']}): {send['body'][:250]}")
        time.sleep(5)
        code = fetch_otp(dt_sent)
        if not code:
            raise RuntimeError("OTP email not found in mailbox")
        gen = self.myvoyager_api(
            "authservice/v1/generate-token", "POST",
            {"object": {"companyCode": "SA", "programCode": "VOYAG", "customerNumber": cust,
                        "tokenType": "ML", "tokenMode": "E", "partnerCode": "SA", "clientCode": "MP"}},
            {"authorization": "Bearer " + temp_token, "mfatoken": code,
             "clientid": CLIENT_ID, "secret": SECRET},
            MYVOYAGER_BASE + "/member/auth/two-factor-authentication")
        if not gen["json"].get("success"):
            raise RuntimeError(f"OTP rejected ({gen['status']}): {gen['body'][:250]}")
        accesskey = gen["headers"].get("accesskey")
        cid = (gen["json"].get("loginResponse") or {}).get("cid")
        tok_res = self.myvoyager_api("authservice/auth/getToken", "GET",
                                     headers={"accesskey": accesskey, "cid": cid},
                                     referer=MYVOYAGER_BASE + "/member/auth/two-factor-authentication")
        ps_token = tok_res["headers"].get("ps-token")
        if not (tok_res["json"].get("success") and ps_token):
            raise RuntimeError(f"getToken failed ({tok_res['status']}): {tok_res['body'][:250]}")
        self.state["ps_token"] = ps_token
        self.state["refresh_token"] = tok_res["headers"].get("ps-refreshtoken")
        self.state["issued_at"] = time.time()
        self.state["refreshes"] = 0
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
        if not (profile["json"].get("object") and summary["json"].get("object")):
            raise RuntimeError("could not load member profile / summary")
        self.state["profile"] = profile["json"]
        self.state["summary"] = summary["json"]
        self._save_state()

    def ensure_login(self):
        """Renew the session without an OTP using single-use refresh tokens,
        but bound the refresh chain so a fresh OTP login happens every ~30 min
        (SAA's ps-token lives ~15 min per refresh; see taekusawardsearch CLAUDE.md)."""
        self.cdp.navigate(MYVOYAGER_BASE + "/member/dashboard", wait_until="domContentLoaded", timeout=60)
        tok = self.state.get("ps_token")
        rt = self.state.get("refresh_token")
        issued = self.state.get("issued_at") or 0
        refreshes = int(self.state.get("refreshes") or 0)
        if tok and rt and refreshes < MAX_REFRESH_CHAIN and time.time() - issued < 18 * 60:
            ref = self.myvoyager_api(
                "authservice/auth/refresh", "GET",
                headers={"authorization": "Bearer " + tok, "refreshtoken": rt,
                         "clientid": CLIENT_ID, "secret": SECRET},
                referer=MYVOYAGER_BASE + "/member/dashboard")
            if ref["status"] == 200 and ref["json"].get("success") and ref["headers"].get("ps-token"):
                self.state["ps_token"] = ref["headers"]["ps-token"]
                self.state["refresh_token"] = ref["headers"].get("ps-refreshtoken")
                self.state["issued_at"] = time.time()
                self.state["refreshes"] = refreshes + 1
                self._save_state()
                log(f"Login refreshed without OTP ({self.state['refreshes']}/{MAX_REFRESH_CHAIN})")
                return True
            log("Refresh token rejected; logging in with OTP")
        elif refreshes >= MAX_REFRESH_CHAIN:
            log(f"Refresh chain reached {MAX_REFRESH_CHAIN}; logging in with OTP")
        return self.full_login()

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

    def trip_flow(self, origin, destination, dep_date):
        """Mint the Amadeus Override.action ENC deeplink for one route+date."""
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
        if out["status"] == 401:
            self.ensure_login()
            return self.trip_flow(origin, destination, dep_date)
        if not tr.get("params"):
            raise RuntimeError(f"tripFlow failed ({out['status']}): {out['body'][:250]}")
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
                return json.loads(cap["text"])
            except ValueError:
                return {"_raw": cap["text"], "_url": cap.get("url", "")}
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
        msg = errs[0].get("message", "unknown error")
        if "no seats available" in msg.lower():
            return [], None
        return [], msg
    availability = data.get("business", {}).get("Availability", {})
    if not availability.get("proposedBounds"):
        return [], None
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
                rbd = cf.get("rbd", "")
                cabin = STAR_RBD_TO_CABIN.get(rbd, "ECONOMY")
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
    return cdp.js_fetch(url, method="POST", headers=h, body=body, timeout=timeout)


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
    return fpr.get("_status") in (403, 429)


class ProxyManager:
    """Rotate the residential exits and cool down any IP Imperva escalates to hCaptcha."""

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

    def mark_blocked(self, idx):
        i = idx % self.count
        self.cooled_until[i] = time.time() + self.cooldown
        self.uses[i] = 0
        log(f"Proxy {PROXIES[i][0]} cooling down for {self.cooldown}s (Imperva challenge)")

    def next_proxy(self, blocked=False):
        if blocked:
            self.mark_blocked(self.current)
        free = self.available()
        if not free:
            wait = min(self.cooled_until) - time.time()
            log(f"All proxies cooling down; waiting {wait:.0f}s")
            time.sleep(min(wait, 900))
            free = self.available() or list(range(self.count))
            self.uses = [0] * self.count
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
def run_sweep(args):
    db = DB()
    routes = [r.strip().upper() for r in args.routes.split(",") if r.strip()] if args.routes else DEFAULT_ROUTES
    today = datetime.now().date()
    end_date = today + timedelta(days=min(args.days, HORIZON_DAYS))
    run_id = db.start_run(routes, args.days)
    log(f"Run #{run_id}: routes={routes}, today={today}, horizon={end_date}")

    # Anchor dates: day 4 stride 7 so CalendarMatrix (±3 days) covers every date.
    anchors = [(today + timedelta(days=i)).strftime("%Y-%m-%d")
               for i in range(4, min(args.days, BOOKING_WINDOW), 7)]
    if args.limit_dates:
        anchors = anchors[:args.limit_dates]

    pm = ProxyManager(len(PROXIES), initial=args.proxy, cooldown=args.cooldown,
                      max_uses=args.uses_per_proxy)
    browser = None
    stats = dict(anchors_ok=0, anchors_failed=0, dispatchers_ok=0,
                 dispatchers_failed=0, flights_inserted=0, calendar_inserted=0)
    status = "ok"
    try:
        def open_browser(px_idx):
            """Start Chrome on a proxy and authenticate, rotating on login failure."""
            nonlocal browser
            for attempt in range(len(PROXIES)):
                idx = (px_idx + attempt) % len(PROXIES)
                if browser:
                    browser.close()
                    browser = None
                px = PROXIES[idx]
                log(f"Starting Chrome via residential proxy {px[0]}:{px[1]}")
                browser = SAABrowser(proxy=px, port=CDP_PORT + (idx % 3))
                try:
                    browser.ensure_login()
                    pm.current = idx
                    pm.uses[idx] = 0
                    return
                except Exception as e:
                    log(f"Login failed on {px[0]} (attempt {attempt + 1}/{len(PROXIES)}): {e}")
            raise RuntimeError("Could not log in on any residential proxy")

        open_browser(pm.current)
        visited = set()
        for route in routes:
            origin, destination = route.split("-")
            log(f"=== {origin}-{destination}: {len(anchors)} anchors")
            for anchor in anchors:
                adate = datetime.strptime(anchor, "%Y-%m-%d").date()
                if adate > end_date:
                    continue
                # Rotate egress before Imperva's per-IP reputation degrades into hCaptcha.
                if pm.uses[pm.current] >= pm.max_uses:
                    try:
                        open_browser(pm.next_proxy())
                    except Exception as e:
                        log(f"proactive proxy rotation failed: {e}")
                fpr = None
                for attempt in range(4):
                    try:
                        tr = browser.trip_flow(origin, destination, adate)
                    except Exception as e:
                        log(f"[{route} {anchor}] tripFlow error: {e}")
                        try:
                            open_browser(pm.next_proxy(blocked=True))
                        except Exception as e2:
                            log(f"re-login failed: {e2}")
                        continue
                    deeplink = (tr.get("url") or AMADEUS_BASE + "Override.action") + "?" + urlencode(tr["params"])
                    # Let Chrome load the deeplink and solve Incapsula/reese84.
                    browser.cdp._events.clear()
                    try:
                        browser.cdp.navigate(deeplink, wait_until="none", timeout=60)
                        fpr = wait_for_action(browser.cdp, "FlexPricerAwardAvailability.action", timeout=55)
                    except Exception as e:
                        log(f"[{route} {anchor}] navigation error: {e}")
                        fpr = None
                    if args.debug_save and fpr and is_blocked_page(fpr):
                        with open(os.path.join(HOME, f"blocked_{origin}{destination}_{anchor}_a{attempt}.json"), "w") as f:
                            json.dump(fpr, f)
                    if fpr and not is_blocked_page(fpr):
                        pm.note_use()
                        break
                    log(f"[{route} {anchor}] FPR blocked/unreadable (attempt {attempt + 1}/4); rotating proxy")
                    fpr = None
                    try:
                        open_browser(pm.next_proxy(blocked=True))
                    except Exception as e:
                        log(f"re-login failed: {e}")
                if not fpr:
                    stats["anchors_failed"] += 1
                    log(f"[{route} {anchor}] giving up after 4 attempts")
                    continue
                if args.debug_save:
                    with open(os.path.join(HOME, f"fpr_{origin}{destination}_{anchor}.json"), "w") as f:
                        json.dump(fpr, f)
                codes = fpr_error_codes(fpr)
                if "66002" in codes:
                    stats["anchors_ok"] += 1
                    log(f"[{route} {anchor}] no seats (66002)")
                    continue
                cells = parse_calendar(fpr)
                if cells:
                    stats["calendar_inserted"] += db.add_calendar(
                        run_id, origin, destination, cells)
                stats["anchors_ok"] += 1
                log(f"[{route} {anchor}] calendar cells={len(cells)}, errors={codes}, "
                    f"session={str(fpr.get('sessionId'))[:20]}")

                dp = dispatcher_params(fpr)
                if not dp:
                    log(f"[{route} {anchor}] no prevDMin; skipping dispatcher")
                    continue
                # One dispatcher call for the anchor's selected date, plus one per
                # calendar-priced date in ±3 days that has not been visited.
                dates = sorted({d for d, *_ in cells})
                if dp.get("B_DATE_1"):
                    try:
                        dates.append(amadeus_dt_to_date(dp["B_DATE_1"]) if " " in str(dp["B_DATE_1"])
                                     else datetime.strptime(str(dp["B_DATE_1"])[:8], "%Y%m%d").strftime("%Y-%m-%d"))
                    except ValueError:
                        pass
                for d in sorted(set(dates)):
                    key = (route, d)
                    if key in visited:
                        continue
                    visited.add(key)
                    p = dict(dp)
                    p["B_DATE_1"] = datetime.strptime(d, "%Y-%m-%d").strftime("%Y%m%d0000")
                    p["PAGE_TICKET"] = "0"
                    out = amadeus_post(browser.cdp, "FlexPricerAvailabilityDispatcherPui.action", p,
                                       jsessionid=fpr.get("sessionId"))
                    try:
                        avail = json.loads(out["body"])
                    except ValueError:
                        stats["dispatchers_failed"] += 1
                        log(f"[{route} {d}] dispatcher non-JSON ({out['status']}): {out['body'][:150]}")
                        continue
                    if is_blocked_page(avail):
                        stats["dispatchers_failed"] += 1
                        log(f"[{route} {d}] dispatcher blocked")
                        continue
                    flights, err = parse_availability(avail)
                    if err:
                        stats["dispatchers_failed"] += 1
                        log(f"[{route} {d}] dispatcher error: {err}")
                        continue
                    stats["dispatchers_ok"] += 1
                    rows = []
                    for fl in flights:
                        segs = fl["segments"]
                        rows.append((
                            origin, destination, fl["departureTime"][:10], fl["cabin"], fl["rbd"],
                            fl["miles"], fl["taxes"], "USD" if fl["currency"] == "USD" else fl["currency"],
                            fl["seatsLeft"],
                            ",".join(s["operatingCarrier"] + s["flightNumber"] for s in segs),
                            ",".join(sorted({s["operatingCarrier"] for s in segs})),
                            len(segs), fl["departureTime"], fl["arrivalTime"],
                            fl.get("duration"), json.dumps(fl),
                        ))
                    if rows:
                        n = db.add_flights(run_id, rows)
                        stats["flights_inserted"] += n
                        log(f"[{route} {d}] {len(rows)} offers ({n} new)")
                    else:
                        log(f"[{route} {d}] 0 offers")
                if args.pace:
                    time.sleep(args.pace)
    except KeyboardInterrupt:
        status = "interrupted"
    except Exception as e:
        status = "error"
        log(f"FATAL: {e!r}")
        import traceback
        log(traceback.format_exc())
    finally:
        if browser:
            browser.close()
        db.finish_run(run_id, status, **stats)
        db.close()
        log(f"Run #{run_id} finished ({status}): {stats}")


def main():
    p = argparse.ArgumentParser(description="SAA Voyager award inventory scraper (append-only SQLite history)")
    p.add_argument("--routes", help="Comma-separated routes, e.g. LHR-JFK,BOS-LHR (default: all 8)")
    p.add_argument("--days", type=int, default=HORIZON_DAYS, help="Days from today to sweep (default 365)")
    p.add_argument("--limit-dates", type=int, default=0, help="Cap number of anchor dates (for testing)")
    p.add_argument("--proxy", type=int, default=0, help="Initial proxy index (0-2)")
    p.add_argument("--cooldown", type=int, default=600, help="Seconds to cool down a proxy after an Imperva challenge")
    p.add_argument("--uses-per-proxy", type=int, default=8, help="Anchors per proxy before proactive rotation")
    p.add_argument("--pace", type=float, default=1.0, help="Seconds between anchors")
    p.add_argument("--debug-save", action="store_true", help="Save raw FPR JSON per anchor")
    args = p.parse_args()
    run_sweep(args)


if __name__ == "__main__":
    main()
