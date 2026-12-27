"""Small bounded NoneCap v1 client. API key, tokens and proxy credentials never logged."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

BASE = "https://api.nonecap.com/v1"
TERMINAL = {"solved", "failed", "cancelled", "expired"}


def safe_code(value):
    return value if isinstance(value, str) and re.fullmatch(r"[a-z0-9_]{1,80}", value) else "unknown_error"


class NoneCapError(RuntimeError):
    def __init__(self, code, status=None, retry_after=0):
        self.code, self.status, self.retry_after = safe_code(code), status, retry_after
        super().__init__(f"NoneCap {self.code}" + (f" (HTTP {status})" if status else ""))


@dataclass
class Solution:
    id: str
    token: str = field(repr=False)
    user_agent: str | None = None
    resp_key: str | None = field(default=None, repr=False)
    credits: int | None = None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NoneCapClient:
    def __init__(self, api_key, *, max_solves=100, timeout=150, log=lambda msg: None, events_path=None, transport=None, before_submit=None):
        self.api_key, self.max_solves, self.timeout = api_key, max_solves, timeout
        self.log, self.events_path = log, events_path
        self.transport = transport or self._http
        self.before_submit = before_submit
        self.submitted = 0
        self.disabled = None
        self.next_allowed = 0
        self.rejections = 0
        self.opener = urllib.request.build_opener(NoRedirect())

    def _http(self, method, path, payload=None, timeout=30):
        request = urllib.request.Request(BASE + path, method=method,
            headers={"Authorization": "Bearer " + self.api_key, "Accept": "application/json", "Content-Type": "application/json"},
            data=json.dumps(payload).encode() if payload is not None else None)
        try:
            with self.opener.open(request, timeout=timeout) as response:
                return response.status, dict(response.headers), json.loads(response.read(1024 * 1024))
        except urllib.error.HTTPError as error:
            try:
                body = json.loads(error.read(65536))
            except (ValueError, OSError):
                body = {}
            return error.code, dict(error.headers), body
        except (OSError, ValueError, urllib.error.URLError):
            # A POST may have reached the provider; never blindly resubmit it.
            raise NoneCapError("transport_ambiguous" if method == "POST" else "transport") from None

    def _request(self, method, path, payload=None, timeout=30):
        status, headers, body = self.transport(method, path, payload, timeout=timeout)
        if not 200 <= status < 300:
            code = safe_code((body.get("error") or {}).get("code")) if isinstance(body, dict) else "invalid_response"
            try:
                retry = max(0, float(next((v for k, v in headers.items() if k.lower() == "retry-after"), 30)))
            except (ValueError, TypeError):
                retry = 30
            if status in (401, 402, 403):
                self.disabled = code  # Avoid repeated billed/auth attempts until configuration/restart.
            if status in (429, 503):
                self.next_allowed = time.monotonic() + retry
            raise NoneCapError(code, status, retry)
        if not isinstance(body, dict):
            raise NoneCapError("invalid_response", status)
        return body

    def _record(self, event):
        if not self.events_path:
            return
        record = {"at": datetime.now(timezone.utc).isoformat(), **event}
        try:
            fd = os.open(self.events_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(record) + "\n")
        except OSError:
            self.log("NoneCap: local audit write failed")

    def solve(self, *, sitekey, url, proxy, user_agent, rqdata=None):
        if self.disabled:
            raise NoneCapError(self.disabled)
        if self.submitted >= self.max_solves:
            raise NoneCapError("local_solve_budget_exhausted")
        if time.monotonic() < self.next_allowed:
            raise NoneCapError("provider_backoff", retry_after=self.next_allowed - time.monotonic())
        try:
            uuid.UUID(sitekey)
        except (ValueError, TypeError, AttributeError):
            raise NoneCapError("invalid_sitekey") from None
        if urllib.parse.urlsplit(url).scheme != "https" or not proxy:
            raise NoneCapError("invalid_target_or_proxy")
        host, port, username, password = proxy
        payload = {"type": "hcaptcha_enterprise" if rqdata else "hcaptcha", "sitekey": sitekey, "url": url,
                   "user_agent": user_agent,
                   "proxy": {"scheme": "http", "host": host, "port": int(port), "username": username, "password": password}}
        if rqdata:
            payload["rqdata"] = rqdata
        if self.before_submit:
            self.before_submit(proxy)
        deadline = time.monotonic() + self.timeout
        self.submitted += 1
        solve_id = None
        done = False
        try:
            result = self._request("POST", "/solves?wait=20", payload, timeout=min(30, self.timeout))
            while True:
                ident = result.get("id")
                if not isinstance(ident, str) or not re.fullmatch(r"solve_[A-Za-z0-9]+", ident):
                    raise NoneCapError("invalid_solve_id")
                if solve_id and ident != solve_id:
                    raise NoneCapError("solve_id_changed")
                solve_id = ident
                status = result.get("status")
                if status in TERMINAL:
                    done = True
                    credits = result.get("credits_charged")
                    credits = credits if isinstance(credits, int) and not isinstance(credits, bool) and credits >= 0 else None
                    self._record({"solve_id": solve_id, "status": status, "credits_charged": credits,
                                  "error": safe_code((result.get("error") or {}).get("code")) if result.get("error") else None})
                    if status != "solved":
                        raise NoneCapError((result.get("error") or {}).get("code", status))
                    token = result.get("token")
                    if not isinstance(token, str) or not token.startswith("P1_"):
                        raise NoneCapError("missing_token")
                    finished = result.get("finished_at")
                    if finished:
                        try:
                            age = (datetime.now(timezone.utc) - datetime.fromisoformat(finished.replace("Z", "+00:00"))).total_seconds()
                        except (TypeError, ValueError):
                            raise NoneCapError("invalid_token_timestamp") from None
                        if age > 90 or age < -60:
                            self.feedback(solve_id, "unused", "token_not_fresh")
                            raise NoneCapError("expired_token")
                    self.log(f"NoneCap: solve {solve_id} completed; credits={credits}")
                    return Solution(solve_id, token, result.get("user_agent"), result.get("resp_key"), credits)
                if status not in ("pending", "solving"):
                    raise NoneCapError("invalid_solve_status")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise NoneCapError("local_timeout")
                time.sleep(min(1, remaining))
                result = self._request("GET", f"/solves/{solve_id}?wait=20", timeout=max(1, min(30, remaining)))
        finally:
            if solve_id and not done:
                try:
                    self._request("DELETE", "/solves/" + solve_id, timeout=10)
                except Exception:
                    self.log("NoneCap: pending solve cancellation could not be confirmed")

    def feedback(self, solve_id, outcome, reason):
        self._record({"solve_id": solve_id, "outcome": outcome, "reason": reason})
        if outcome == "rejected":
            self.rejections += 1
            if self.rejections >= 3:
                self.disabled = "local_rejection_circuit_open"
        elif outcome == "accepted":
            self.rejections = 0
        try:
            self._request("POST", f"/solves/{solve_id}/feedback", {"outcome": outcome, "reason": reason}, timeout=10)
        except Exception:
            self.log("NoneCap: outcome feedback could not be confirmed")
