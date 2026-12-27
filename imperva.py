"""Browser-executed Imperva bootstrap. No generated/fabricated sensor payloads.

Only the site's JavaScript produces tokens. A sensor response and matching
browser cookie prove acquisition; a valid protected response proves acceptance.
Tokens and ENC URLs are never included in public diagnostics.
"""
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit
import uuid

from hcaptcha import HcaptchaFlow, parse_challenge
from nonecap import NoneCapError

BOOK_ORIGIN = "https://book.flysaa.com"
BOOTSTRAP_URL = BOOK_ORIGIN + "/plnext/flysaaAwardDX/Override.action"
ACTION_NAMES = ("FlexPricerAwardAvailability.action", "FlexPricerAvailabilityDispatcherPui.action")


def classify(status, text):
    text = (text or "").lower()
    if (re.search(r'<(?:iframe|script)[^>]+(?:src|data-src)=[\"\'][^\"\']*(?:hcaptcha\.com|hcaptcha\.net)', text)
            or ('h-captcha' in text and 'data-sitekey' in text)):
        return "hcaptcha"
    if status == 429:
        return "rate_limit"
    if "reese84-resubmit-data" in text or "pardon our interruption" in text:
        return "reese84"
    # A normal Amadeus page also loads /_Incapsula_Resource as a SCRIPT.
    # That is not a block. Require a challenge iframe or explicit incident page.
    if (re.search(r'<iframe[^>]+src=[\"\'][^\"\']*/_incapsula_resource', text)
            or "incapsula incident id" in text):
        return "imperva_block"
    if status == 403:
        return "http_forbidden"
    if not status:
        return "transport"
    if status >= 500:
        return "upstream_error"
    return "unexpected_response"


class ImpervaError(RuntimeError):
    def __init__(self, kind, status=None, artifact=None):
        self.kind, self.status, self.artifact = kind, status, artifact
        message = f"Booking protection unresolved: {kind}"
        if status is not None:
            message += f" (HTTP {status})"
        if artifact:
            message += f"; evidence={artifact}"
        super().__init__(message)

    @property
    def cooldown(self):
        return self.kind in {"hcaptcha", "rate_limit", "imperva_block", "http_forbidden", "sensor_rejected", "reese84", "hcaptcha_rejected", "hcaptcha_solver_failed"}

    @property
    def recoverable(self):
        return self.kind in {"reese84", "imperva_block", "http_forbidden", "unexpected_response", "missing_action", "cookie_missing", "sensor_timeout", "sensor_rejected"}


class ImpervaBrowser:
    def __init__(self, cdp, log, evidence_dir, timeout=75, *, solver=None, proxy=None, get_user_agent=None, set_user_agent=None):
        self.cdp, self.log = cdp, log
        self.evidence_dir = Path(evidence_dir)
        self.timeout = timeout
        self.token = None
        self.renew_at = 0
        self.sensor_status = None
        self.sensor_received_at = None
        self.renew_seconds = None
        self.cookie_verified = False
        self.solver = solver
        self.pending_captcha = None
        self.captcha_attempts = 0
        self.solver_error = None
        self.hcaptcha = HcaptchaFlow(cdp, solver, proxy, get_user_agent, set_user_agent, log,
                                     before_resubmit=self._reset_network) if solver else None
        self._reset_network()

    def _reset_network(self):
        self.requests = {}
        self.finished = set()
        self.actions = {}
        self.document = None
        self.protected_accepted = False
        self.last_html = None
        self.failures = []
        self.sensor_failure = None
        self.sensor_statuses = []
        self.cdp._events.clear()

    def cookie_values(self):
        return {c["value"] for c in self.cdp.cookies(BOOTSTRAP_URL)
                if c.get("name") == "reese84" and c.get("value")
                and (c.get("expires", -1) <= 0 or c["expires"] > time.time())}

    def clear_cookie(self):
        for cookie in self.cdp.cookies(BOOTSTRAP_URL):
            if cookie.get("name") == "reese84":
                self.cdp.call("Network.deleteCookies", {"name": "reese84", "domain": cookie["domain"], "path": cookie["path"]})
        self.cookie_verified = False
        self.token = None
        self.renew_at = 0

    def _body(self, request_id):
        result = self.cdp.call("Network.getResponseBody", {"requestId": request_id}, timeout=10)
        body = result.get("body", "")
        return base64.b64decode(body).decode("utf-8", "replace") if result.get("base64Encoded") else body

    def poll(self):
        # CDP receives events while processing commands, without a second thread
        # racing commands on the websocket. Read bodies only AFTER loadingFinished.
        self.cdp.call("Page.getFrameTree", timeout=10)
        events, self.cdp._events = self.cdp._events, []
        for event in events:
            p = event.get("params", {})
            rid = p.get("requestId")
            method = event.get("method")
            if method == "Network.requestWillBeSent":
                req = p.get("request", {})
                if urlsplit(req.get("url", "")).hostname == "book.flysaa.com":
                    self.requests[rid] = {"method": req.get("method"), "url": req.get("url", "")}
            elif method == "Network.responseReceived":
                response = p.get("response", {})
                if urlsplit(response.get("url", "")).hostname == "book.flysaa.com":
                    self.requests.setdefault(rid, {}).update(url=response["url"], status=int(response["status"]), type=p.get("type"))
            elif method == "Network.loadingFinished" and rid in self.requests:
                self.finished.add(rid)
            elif method == "Network.loadingFailed" and rid in self.requests:
                self.failures.append(p.get("errorText", "network failure"))
                self.requests.pop(rid, None)
        for rid in list(self.finished):
            request = self.requests.get(rid, {})
            path = urlsplit(request.get("url", "")).path.split(";")[0]
            action = next((a for a in ACTION_NAMES if path.endswith("/" + a)), None)
            sensor_candidate = request.get("method") == "POST" and request.get("type") in ("XHR", "Fetch") and ".action" not in path
            needs_body = action or sensor_candidate or request.get("type") == "Document"
            if not needs_body:
                self.finished.discard(rid)
                self.requests.pop(rid, None)
                continue
            try:
                text = self._body(rid)
            except Exception:
                # Body buffers may be evicted across navigation. A cookie alone
                # is NOT promoted to verified acquisition when that happens.
                self.finished.discard(rid)
                self.requests.pop(rid, None)
                continue
            status = request.get("status", 0)
            try:
                obj = json.loads(text)
            except (ValueError, TypeError):
                obj = None
            if sensor_candidate:
                self.sensor_statuses.append(status)
                if status == 200 and isinstance(obj, dict) and isinstance(obj.get("token"), str) and obj["token"]:
                    self.token = obj["token"]
                    self.sensor_status = status
                    self.sensor_received_at = time.time()
                    seconds = obj.get("renewInSec")
                    self.renew_seconds = seconds if isinstance(seconds, (float, int)) and not isinstance(seconds, bool) and seconds > 0 else 600
                    # Renew a little before the provider's stated deadline.
                    self.renew_at = time.monotonic() + max(1, self.renew_seconds - min(30, self.renew_seconds / 10))
                elif status >= 400 or (isinstance(obj, dict) and obj.get("error")):
                    self.sensor_failure = ImpervaError("rate_limit" if status == 429 else "sensor_rejected", status)
            if action:
                self.actions[action] = {"status": status, "json": obj, "text": text, "url": request["url"]}
            if request.get("type") == "Document":
                self.document = {"status": status, "json": obj, "text": text, "url": request["url"]}
            if obj is None and ("<html" in text.lower() or "pardon our interruption" in text.lower()):
                self.last_html = text
            self.finished.discard(rid)
            self.requests.pop(rid, None)
        self.failures = self.failures[-10:]
        self.sensor_statuses = self.sensor_statuses[-10:]

    def _captcha_feedback(self, outcome, reason):
        if self.pending_captcha:
            result, self.pending_captcha = self.pending_captcha, None
            self.solver.feedback(result.id, outcome, reason)

    def _solve_hcaptcha(self, response):
        self._captcha_feedback("rejected", "hcaptcha_reappeared")
        if not self.hcaptcha:
            raise ImpervaError("hcaptcha", response.get("status"))
        if self.captcha_attempts >= 1:
            raise ImpervaError("hcaptcha_rejected", response.get("status"))
        try:
            parent_url = self.cdp.eval("location.href")
            challenge = parse_challenge(response["text"], response.get("url") or parent_url, parent_url=parent_url)
            self.captcha_attempts += 1
            self.log("NoneCap: solving fresh hCAPTCHA on the same proxy/browser")
            self.pending_captcha = self.hcaptcha.submit(challenge)
        except NoneCapError as error:
            self.solver_error = error.code
            self.log(f"NoneCap: {error.code}; HTTP={error.status}")
            raise ImpervaError("hcaptcha_solver_failed", error.status) from None

    def _verify_cookie(self):
        if self.cookie_verified and self.cookie_values() == {self.token}:
            return
        if self.pending_captcha and self.cookie_values():
            # Some verification flows exchange the cookie. The protected backend
            # response proves acceptance; require a fresh sensor mint next time.
            self.cookie_verified = False
            self.token = None
            self.renew_at = 0
            self.log("Imperva: cookie exchanged during captcha verification; fresh sensor mint required before next search")
            return
        raise ImpervaError("cookie_missing")

    def bootstrap(self, force=False):
        if not force and self.cookie_verified and time.monotonic() < self.renew_at and self.cookie_values() == {self.token}:
            return
        self.captcha_attempts = 0
        self.clear_cookie()
        self.sensor_status = None
        self.sensor_received_at = None
        self._reset_network()
        self.log("Imperva: acquiring a fresh reese84 cookie with the site's JavaScript (same proxy/browser)")
        self.cdp.navigate(BOOTSTRAP_URL, wait_until="none")
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            self.poll()
            if self.token and self.cookie_values() == {self.token}:
                self.cookie_verified = True
                self.log(f"Imperva: sensor HTTP {self.sensor_status}; returned token matches installed reese84 cookie; renewInSec={self.renew_seconds}")
                return
            if self.sensor_failure:
                raise self.sensor_failure
            if self.document:
                kind = classify(self.document["status"], self.document["text"])
                if kind == "hcaptcha":
                    self._solve_hcaptcha(self.document)
                    deadline = time.monotonic() + self.timeout
                    continue
                if kind == "rate_limit":
                    raise ImpervaError(kind, self.document["status"])
            time.sleep(0.3)
        raise ImpervaError("transport" if self.failures and not self.sensor_statuses else "sensor_timeout")

    def navigate(self, url):
        self.captcha_attempts = 0
        self._reset_network()
        self.cdp.navigate(url, wait_until="none")

    def wait_action(self, action, timeout=65):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.poll()
            response = self.actions.get(action)
            if response:
                status, obj = response["status"], response["json"]
                if status != 200 or not isinstance(obj, dict):
                    self.last_html = response["text"] if obj is None else self.last_html
                    kind = classify(status, response["text"])
                    if kind == "hcaptcha":
                        self._solve_hcaptcha(response)
                        deadline = time.monotonic() + timeout
                        continue
                    self._captcha_feedback("error" if status == 429 or status >= 500 else "unknown", kind)
                    raise ImpervaError(kind, status)
                data = obj.get("data")
                config = data.get("pageDefinitionConfig") if isinstance(data, dict) else None
                page = config.get("pageData") if isinstance(config, dict) else None
                if not isinstance(page, dict) or not ("business" in page or "errorList" in page):
                    raise ImpervaError("unexpected_response", status)
                self._verify_cookie()
                self._captcha_feedback("accepted", "protected_amadeus_json")
                self.protected_accepted = True
                proof = "verified reese84 cookie" if self.cookie_verified else "captcha-verified session"
                self.log(f"Imperva: protected Amadeus response HTTP 200/JSON accepted with {proof}")
                obj["_status"] = status
                return obj
            if self.document:
                kind = classify(self.document["status"], self.document["text"])
                if kind == "hcaptcha":
                    self._solve_hcaptcha(self.document)
                    deadline = time.monotonic() + timeout
                    continue
                if kind in {"rate_limit", "reese84", "imperva_block", "http_forbidden"}:
                    self._captcha_feedback("unknown", kind)
                    raise ImpervaError(kind, self.document["status"])
            time.sleep(0.3)
        self._captcha_feedback("error" if self.failures else "unknown", "protected_response_missing")
        raise ImpervaError("transport" if self.failures else "missing_action")

    def check_response(self, response):
        self.poll()
        try:
            obj = json.loads(response.get("body", ""))
        except (ValueError, TypeError):
            obj = None
        if response.get("status") != 200 or not isinstance(obj, dict):
            self.last_html = response.get("body") if obj is None else self.last_html
            kind = classify(response.get("status", 0), response.get("body", ""))
            if kind == "hcaptcha":
                self._solve_hcaptcha({"text": response.get("body", ""), "url": response.get("finalUrl"), "status": response.get("status", 0)})
                return self.wait_action("FlexPricerAvailabilityDispatcherPui.action")
            raise ImpervaError(kind, response.get("status", 0))
        self._verify_cookie()
        self._captcha_feedback("accepted", "protected_dispatcher_json")
        return obj

    def evidence(self, error):
        """Private artifacts; public logs get a path and classification only."""
        self.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.evidence_dir, 0o700)
        name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        prefix = self.evidence_dir / name
        summary = {"kind": error.kind, "status": error.status,
                   "sensor_status": self.sensor_status, "sensor_received_at": self.sensor_received_at,
                   "sensor_statuses": self.sensor_statuses, "renewInSec": self.renew_seconds,
                   "cookie_present": bool(self.cookie_values()), "cookie_acquisition_verified": self.cookie_verified,
                   "protected_response_accepted": self.protected_accepted, "network_errors": self.failures,
                   "nonecap_error": self.solver_error}
        for ext, content in (("json", json.dumps(summary, indent=2).encode()),
                             ("html", (self.last_html or "").encode())):
            fd = os.open(str(prefix) + "." + ext, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(content)
        try:
            shot = self.cdp.call("Page.captureScreenshot", {"format": "png"}, timeout=10)
            fd = os.open(str(prefix) + ".png", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(base64.b64decode(shot["data"]))
        except Exception:
            pass
        return str(prefix) + ".json"
