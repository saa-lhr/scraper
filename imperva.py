"""Frame-aware native Imperva recovery, preserving one browser/proxy session.

Only confirmed hCAPTCHA markup may invoke NoneCap. A wrapper waits for its
children; a successful paid solve's cookies/UA are kept across requests.
"""
import base64
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit, urljoin, parse_qs
import uuid

from book_requests import replay, allowed
from hcaptcha import HcaptchaFlow, parse_challenge
from nonecap import NoneCapError
import session_state

BOOK_ORIGIN = "https://book.flysaa.com"
BOOTSTRAP_URL = BOOK_ORIGIN + "/plnext/flysaaAwardDX/Override.action"
ACTION_NAMES = ("FlexPricerAwardAvailability.action", "FlexPricerAvailabilityDispatcherPui.action")


def classify(status, text):
    text = (text or "").lower()
    if (re.search(r'<(?:iframe|script)[^>]+(?:src|data-src)=[\"\'][^\"\']*(?:hcaptcha\.com|hcaptcha\.net)', text)
            or ('h-captcha' in text and 'data-sitekey' in text)):
        return "hcaptcha"
    if "reese84-resubmit-data" in text or "pardon our interruption" in text:
        return "reese84"
    if (re.search(r'<iframe[^>]+src=[\"\'][^\"\']*/_incapsula_resource', text)
            or "incapsula incident id" in text):
        return "imperva_block"  # Wrapper classification, NOT an immediate denial verdict.
    if status == 429:
        return "rate_limit"
    if status == 403:
        return "http_forbidden"
    if not status:
        return "transport"
    if status >= 500:
        return "upstream_error"
    return "unexpected_response"


def protected_json(obj):
    data = obj.get("data") if isinstance(obj, dict) else None
    config = data.get("pageDefinitionConfig") if isinstance(data, dict) else None
    page = config.get("pageData") if isinstance(config, dict) else None
    return isinstance(page, dict) and ("business" in page or "errorList" in page)


def sensor_url(url):
    try:
        u = urlsplit(url or "")
        return (u.scheme == "https" and u.hostname == "book.flysaa.com" and u.port in (None, 443)
                and not u.username and ".action" not in u.path and u.path != "/_Incapsula_Resource")
    except ValueError:
        return False


class ScriptSources(HTMLParser):
    def __init__(self):
        super().__init__(); self.urls = []

    def handle_starttag(self, tag, attrs):
        if tag == "script" and dict(attrs).get("src"):
            self.urls.append(dict(attrs)["src"])


class ImpervaError(RuntimeError):
    def __init__(self, kind, status=None, artifact=None, retry_after=0):
        self.kind, self.status, self.artifact = kind, status, artifact
        self.retry_after = retry_after
        message = f"Booking protection unresolved: {kind}"
        if status is not None:
            message += f" (HTTP {status})"
        if artifact:
            message += f"; evidence={artifact}"
        super().__init__(message)

    @property
    def cooldown(self):
        return False  # Never change exits to avoid a challenge.

    @property
    def recoverable(self):
        return self.kind in {"reese84", "cookie_missing", "sensor_timeout", "sensor_rejected"}

    @property
    def pause_scan(self):
        return self.kind in {"hcaptcha", "hcaptcha_rejected", "hcaptcha_solver_failed", "hcaptcha_unresolved", "iframe_unresolved",
                             "imperva_block", "http_forbidden", "rate_limit"}


class ImpervaBrowser:
    def __init__(self, cdp, log, evidence_dir, timeout=75, *, solver=None, proxy=None,
                 get_user_agent=None, set_user_agent=None, state_path=None, frame_wait=25, renewal_timeout=20):
        self.cdp, self.log = cdp, log
        self.evidence_dir, self.state_path = Path(evidence_dir), state_path
        self.timeout, self.frame_wait, self.renewal_timeout = timeout, frame_wait, renewal_timeout
        self.script_urls, self.sensor_script_url, self.sensor_path = {}, None, None
        self.renewal_retry_at = self.renewal_retry_epoch = 0
        self.get_user_agent = get_user_agent
        self.token = None
        self.renew_at = self.renew_epoch = 0
        self.sensor_status = self.sensor_received_at = self.renew_seconds = self.sensor_token = None
        self.sensor_sequence = 0
        self.cookie_verified = False
        self.solver, self.pending_captcha = solver, None
        self.captcha_attempts, self.solver_error = 0, None
        self.last_accepted = self.accepted_token = self.accepted_ua = None
        self.sessions, self.contexts, self.frame_tree = {}, {}, {}
        self.main_frame_id, self.top_url, self.top_request = None, BOOTSTRAP_URL, None
        self.paid_challenges = set()
        self.pending_challenge = None
        self.challenge_frame = None
        self.expected_action = None
        self.widget_since = None
        self.request_sequence = 0
        self.hcaptcha = HcaptchaFlow(cdp, solver, proxy, get_user_agent, set_user_agent, log,
                                     before_resubmit=self._reset_network) if solver else None
        self._reset_network()
        self._restore_session()
        try:
            self.cdp.call("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True})
            self.cdp.call("Target.setDiscoverTargets", {"discover": True})
        except Exception:
            pass  # Same-process frames remain visible through Page/Runtime.

    def _reset_network(self):
        self.requests, self.finished, self.actions, self.documents = {}, [], {}, {}
        self.document = None  # Compatibility alias: MAIN document only.
        self.protected_accepted = False
        self.last_html = None
        self.failures, self.sensor_statuses = [], []
        self.sensor_failure = None
        self.wrapper_since = None
        self.native_replays = 0
        self.cdp._events.clear()

    def cookie_values(self):
        return {c["value"] for c in self.cdp.cookies(BOOTSTRAP_URL)
                if c.get("name") == "reese84" and c.get("value")
                and (c.get("expires", -1) <= 0 or c["expires"] > time.time())}

    def _restore_session(self):
        state = session_state.load(self.state_path)
        if not state or time.time() - state.get("saved_at", 0) > 86400:
            return
        cookies = session_state.cookie_params(state.get("cookies", []))
        if cookies:
            # Restore session-only cookies lost on a clean Chrome exit, without
            # overwriting newer cookies already in this profile.
            current = {(c["name"], c["domain"], c["path"]) for c in self.cdp.cookies(BOOTSTRAP_URL)}
            missing = [c for c in cookies if (c["name"], c["domain"], c["path"]) not in current]
            if missing:
                self.cdp.call("Network.setCookies", {"cookies": missing})
        candidate = state.get("sensor_script_url")
        self.sensor_script_url = candidate if sensor_url(candidate) else None
        self.renewal_retry_epoch = state.get("renewal_retry_after") or 0
        self.renewal_retry_at = time.monotonic() + max(0, self.renewal_retry_epoch - time.time())
        values = self.cookie_values()
        if len(values) == 1 and session_state.fingerprint(next(iter(values))) == state.get("reese_sha256"):
            self.token = next(iter(values))
            same_ua = self.get_user_agent is None or self.get_user_agent() == state.get("user_agent")
            self.cookie_verified = bool(state.get("last_accepted")) and same_ua
            self.last_accepted = state.get("last_accepted")
            self.accepted_token = self.token if self.last_accepted else None
            self.accepted_ua = state.get("user_agent") if self.last_accepted else None
            self.renew_epoch = state.get("renew_after") or 0
            self.renew_at = time.monotonic() + max(0, self.renew_epoch - time.time())
            self.log("Imperva: restored same-proxy cookie checkpoint; protected response will confirm continued acceptance")

    def save_session(self):
        if not self.state_path or not self.get_user_agent:
            return
        try:
            ua = self.get_user_agent()
            accepted = self.last_accepted if self.token == self.accepted_token and ua == self.accepted_ua else None
            session_state.save(self.state_path, cookies=self.cdp.cookies(BOOTSTRAP_URL),
                user_agent=ua, renew_after=self.renew_epoch, last_accepted=accepted,
                sensor_script_url=self.sensor_script_url, renewal_retry_after=self.renewal_retry_epoch)
        except Exception:
            self.log("Imperva: session checkpoint could not be saved")

    def clear_cookie(self):
        """Explicit diagnostics only; normal bootstrap/recovery NEVER clears cookies."""
        for cookie in self.cdp.cookies(BOOTSTRAP_URL):
            if cookie.get("name") == "reese84":
                self.cdp.call("Network.deleteCookies", {"name": "reese84", "domain": cookie["domain"], "path": cookie["path"]})
        self.cookie_verified, self.token = False, None
        self.renew_at = self.renew_epoch = 0
        self.last_accepted = None

    def _body(self, key):
        sid, rid = key
        kwargs = {"session_id": sid} if sid else {}
        result = self.cdp.call("Network.getResponseBody", {"requestId": rid}, timeout=10, **kwargs)
        text = result.get("body", "")
        return base64.b64decode(text).decode("utf-8", "replace") if result.get("base64Encoded") else text

    def _tree(self, tree, parent=None):
        frame = tree.get("frame", {})
        if frame.get("id"):
            self.frame_tree[frame["id"]] = {**frame, "parent": parent}
            if parent is None:
                self.main_frame_id, self.top_url = frame["id"], frame.get("url") or self.top_url
        for child in tree.get("childFrames", []):
            self._tree(child, frame.get("id"))

    def _record_response(self, request, text):
        status = request.get("status", 0)
        try:
            obj = json.loads(text)
        except (ValueError, TypeError):
            obj = None
        path = urlsplit(request.get("url", "")).path.split(";")[0]
        action = next((a for a in ACTION_NAMES if path.endswith("/" + a)), None)
        frame = request.get("frame_id") or self.main_frame_id or "main"
        response = {**request, "status": status, "json": obj, "text": text,
                    "frame_id": frame, "seen_at": time.monotonic()}
        if request.get("method") == "POST" and request.get("type") in ("XHR", "Fetch") and ".action" not in path:
            self.sensor_statuses.append(status)
            if (status == 200 and isinstance(obj, dict) and isinstance(obj.get("token"), str) and obj["token"]
                    and isinstance(obj.get("renewInSec"), (int, float)) and obj["renewInSec"] > 0):
                self.sensor_sequence += 1
                self.token, self.sensor_status, self.sensor_received_at = obj["token"], status, time.time()
                self.sensor_token = self.token
                self.sensor_path = path
                if path in self.script_urls:
                    self.sensor_script_url = self.script_urls[path]
                self.renewal_retry_at = self.renewal_retry_epoch = 0
                seconds = obj.get("renewInSec")
                self.renew_seconds = seconds if isinstance(seconds, (float, int)) and not isinstance(seconds, bool) and seconds > 0 else 600
                delay = max(1, self.renew_seconds - min(30, self.renew_seconds / 10))
                self.renew_at, self.renew_epoch = time.monotonic() + delay, time.time() + delay
                self.cookie_verified = self.cookie_values() == {self.token}
            elif status >= 400:
                self.sensor_failure = ImpervaError("rate_limit" if status == 429 else "sensor_rejected", status)
        if not action and self.pending_captcha and path == "/_Incapsula_Resource" and isinstance(obj, dict):
            page = (obj.get("data") or {}).get("pageDefinitionConfig", {}).get("pageData")
            if isinstance(page, dict) and (request.get("session_id"), frame) == self.challenge_frame:
                action = self.expected_action
        if action and self.actions.get(action, {}).get("sequence", -1) <= request.get("sequence", 0):
            self.actions[action] = response
        previous = self.documents.get((request.get("session_id"), frame), {})
        if request.get("type") == "Document" and previous.get("sequence", -1) <= request.get("sequence", 0):
            self._remember_scripts(text, request.get("url", BOOTSTRAP_URL))
            self.documents[(request.get("session_id"), frame)] = response
            if frame == (self.main_frame_id or "main"):
                self.document = response
                self.top_request = {"url": request["url"], "method": request.get("method", "GET"), "body": request.get("body")}
        if obj is None and ("<html" in text.lower() or "pardon our interruption" in text.lower()):
            self.last_html = text

    def poll(self):
        tree = self.cdp.call("Page.getFrameTree", timeout=10)
        self.frame_tree = {}
        self._tree(tree.get("frameTree", {}))
        for sid, info in self.sessions.items():
            fid, url = info.get("targetId"), info.get("url", "")
            if fid and fid not in self.frame_tree and urlsplit(url).hostname == "book.flysaa.com":
                self.frame_tree[fid] = {"id": fid, "url": url, "parent": self.main_frame_id}
        events, self.cdp._events = self.cdp._events, []
        for event in events:
            p, sid = event.get("params", {}), event.get("sessionId")
            method, rid = event.get("method"), p.get("requestId")
            key = (sid, rid)
            if method == "Target.attachedToTarget" and p.get("targetInfo", {}).get("type") == "iframe":
                child = p["sessionId"]
                self.sessions[child] = p["targetInfo"]
                try:
                    self.cdp.call("Network.enable", {"maxTotalBufferSize": 16000000, "enableDurableMessages": True}, session_id=child, timeout=5)
                    self.cdp.call("Runtime.enable", session_id=child, timeout=5)
                except Exception:
                    pass  # Loading/detached iframe, not a broken browser.
            elif method == "Target.targetInfoChanged":
                info = p.get("targetInfo", {})
                for child, current in list(self.sessions.items()):
                    if current.get("targetId") == info.get("targetId"):
                        self.sessions[child] = info
            elif method == "Target.detachedFromTarget":
                child = p.get("sessionId")
                self.sessions.pop(child, None)
                self.documents = {k: v for k, v in self.documents.items() if k[0] != child}
            elif method == "Page.frameDetached":
                fid = p.get("frameId")
                self.documents = {k: v for k, v in self.documents.items() if k[1] != fid}
                self.contexts = {k: v for k, v in self.contexts.items() if k[1] != fid}
                self.requests = {k: v for k, v in self.requests.items() if v.get("frame_id") != fid}
            elif method == "Runtime.executionContextCreated":
                context = p.get("context", {}); aux = context.get("auxData", {})
                if aux.get("frameId") and aux.get("isDefault"):
                    self.contexts[(sid, aux["frameId"])] = context["id"]
            elif method == "Runtime.executionContextsCleared":
                self.contexts = {k: v for k, v in self.contexts.items() if k[0] != sid}
            elif method == "Network.requestWillBeSent":
                req = p.get("request", {})
                if urlsplit(req.get("url", "")).hostname == "book.flysaa.com":
                    self.request_sequence += 1
                    self.requests[key] = {"sequence": self.request_sequence, "url": req["url"], "method": req.get("method", "GET"), "body": req.get("postData"),
                        "frame_id": p.get("frameId"), "loader_id": p.get("loaderId"), "session_id": sid,
                        "has_post_data": req.get("hasPostData", False)}
            elif method == "Network.responseReceived" and key in self.requests:
                r = p.get("response", {})
                self.requests[key].update(url=r.get("url", self.requests[key]["url"]), status=int(r.get("status", 0)), type=p.get("type"))
                if p.get("type") == "Script":
                    self._remember_script(r.get("url", ""))
            elif method == "Network.loadingFinished" and key in self.requests and key not in self.finished:
                self.finished.append(key)  # Arrival order, never an unordered set.
            elif method == "Network.loadingFailed" and key in self.requests:
                self.failures.append(p.get("errorText", "network failure")); self.requests.pop(key, None)
        for key in list(self.finished):
            req = self.requests.get(key)
            if req:
                path = urlsplit(req.get("url", "")).path
                interested = req.get("type") == "Document" or ".action" in path or req.get("method") == "POST"
                if interested:
                    try:
                        if req.get("has_post_data") and req.get("body") is None:
                            kwargs = {"session_id": key[0]} if key[0] else {}
                            req["body"] = self.cdp.call("Network.getRequestPostData", {"requestId": key[1]}, **kwargs).get("postData")
                        self._record_response(req, self._body(key))
                    except Exception:
                        pass  # Do not promote an unavailable body into a successful solve.
            self.finished.remove(key); self.requests.pop(key, None)
        self.failures, self.sensor_statuses = self.failures[-10:], self.sensor_statuses[-10:]

    def _remember_script(self, url):
        if sensor_url(url):
            path = urlsplit(url).path
            self.script_urls[path] = url
            if path == self.sensor_path or parse_qs(urlsplit(url).query).get("d") == ["book.flysaa.com"]:
                self.sensor_script_url = url

    def _remember_scripts(self, html, base):
        parser = ScriptSources()
        parser.feed(html)
        for src in parser.urls:
            self._remember_script(urljoin(base, src))

    def _observe_children(self):
        """Read same-site iframe DOMs when network capture missed an early load.

        This uses each frame's execution context; it never fetches a challenge
        through a new HTTP client/session and never reads third-party widgets.
        """
        for fid, frame in self.frame_tree.items():
            url = frame.get("url", "")
            if urlsplit(url).hostname != "book.flysaa.com":
                continue
            existing = next((r for (_, f), r in self.documents.items() if f == fid), None)
            sid = next((s for s, info in self.sessions.items() if info.get("targetId") == fid or info.get("url") == url), None)
            ctx = self.contexts.get((sid, fid))
            try:
                if ctx is None:
                    if sid:
                        ctx = None  # Default context of an attached OOPIF.
                    else:
                        ctx = self.cdp.call("Page.createIsolatedWorld", {"frameId": fid, "worldName": "saa-frame-observer"}).get("executionContextId")
                        if ctx is None:
                            continue
                params = {"expression": "({url:location.href,html:document.documentElement.outerHTML})", "returnByValue": True}
                if ctx is not None:
                    params["contextId"] = ctx
                kwargs = {"session_id": sid} if sid else {}
                result = self.cdp.call("Runtime.evaluate", params, timeout=5, **kwargs).get("result", {}).get("value")
                if not isinstance(result, dict) or urlsplit(result.get("url", "")).hostname != "book.flysaa.com":
                    continue
                html = result.get("html", "")
                old = existing or {}
                self.documents[(sid, fid)] = {**old, "url": result["url"], "text": html, "json": None,
                    "status": old.get("status", 0), "type": "Document", "frame_id": fid, "session_id": sid,
                    "context_id": ctx, "loader_id": frame.get("loaderId") or old.get("loader_id"), "seen_at": time.monotonic()}
                if "h-captcha" in html:
                    self.last_html = html
            except Exception:
                continue  # Detached/loading frame: wait, don't misclassify as denial.

    def _captcha_feedback(self, outcome, reason):
        if self.pending_captcha:
            result, self.pending_captcha = self.pending_captcha, None
            self.pending_challenge = None
            self.solver.feedback(result.id, outcome, reason)

    def _solve_hcaptcha(self, response, allow_paid=True):
        active = self.frame_tree.get(response.get("frame_id"), {})
        if (response.get("loader_id") and active.get("loaderId")
                and response["loader_id"] != active["loaderId"]):
            self._observe_children()
            return False  # Not the active document; never buy a token for stale markup.
        parent_url = self.top_url or self.cdp.eval("location.href")
        try:
            challenge = parse_challenge(response["text"], response.get("url") or parent_url, parent_url=parent_url)
            digest = hashlib.sha256(json.dumps([challenge.sitekey, challenge.verify_url, challenge.rqdata, challenge.fields], sort_keys=True).encode()).hexdigest()
            if not allow_paid:
                return False  # Let the real native sensor complete first; never pay merely to obtain a renewal receipt.
            if self.pending_captcha:
                if self.pending_challenge == digest:
                    return False  # Same widget still visible while its submission completes.
                self._captcha_feedback("rejected", "fresh_hcaptcha_after_submission")
            if digest in self.paid_challenges or self.captcha_attempts >= 2:
                raise ImpervaError("hcaptcha_rejected", response.get("status"))
            if self.widget_since is None:
                self.widget_since = time.monotonic()
            if time.monotonic() - self.widget_since < 1:
                return False  # Allow native/passive completion before buying a token.
            if not self.hcaptcha:
                raise ImpervaError("hcaptcha", response.get("status"))
            challenge.context_id = response.get("context_id") or self.contexts.get((response.get("session_id"), response.get("frame_id")))
            challenge.session_id = response.get("session_id")
            fid = response.get("frame_id")
            if fid and fid != (self.main_frame_id or "main") and not challenge.session_id and challenge.context_id is None:
                challenge.context_id = self.cdp.call("Page.createIsolatedWorld", {"frameId": fid, "worldName": "saa-captcha-submit"}).get("executionContextId")
                if challenge.context_id is None:
                    return False  # Frame still loading; don't buy a token without a submission context.
            self.challenge_frame = (challenge.session_id, fid)
            challenge.parent_request = self.top_request
            self.paid_challenges.add(digest); self.captcha_attempts += 1
            self.log("NoneCap: confirmed hCAPTCHA; solving in the existing browser/proxy session")
            self.pending_captcha = self.hcaptcha.submit(challenge)
            self.pending_challenge = digest
            return True
        except NoneCapError as error:
            if error.code == "hourly_solve_budget_wait":
                raise ImpervaError("solve_rate_wait", error.status, retry_after=error.retry_after) from None
            if error.code == "unsupported_challenge_markup":
                if self.widget_since is None:
                    self.widget_since = time.monotonic()
                    self.log("Imperva: waiting for complete hCAPTCHA configuration before a paid solve")
                self._observe_children()
                if time.monotonic() - self.widget_since < self.frame_wait:
                    return False
            self.solver_error = error.code
            self.log(f"NoneCap: {error.code}; HTTP={error.status}; session retained, no proxy rotation")
            raise ImpervaError("hcaptcha_solver_failed", error.status) from None

    def _replay_native(self, response):
        if self.native_replays >= 2 or not allowed(response.get("url", "")):
            return False
        request = {"url": response["url"], "method": response.get("method", "GET"), "body": response.get("body")}
        if request["method"] == "POST" and request["body"] is None:
            return False
        self.native_replays += 1
        self.actions.clear(); self.documents.clear(); self.document = None
        self.requests.clear(); self.finished.clear(); self.cdp._events.clear()
        self.log("Imperva: rendering original search response natively; retaining browser, proxy and cookies")
        replay(self.cdp, request)
        return True

    def _protection(self, response, allow_paid=True):
        kind = classify(response.get("status", 0), response.get("text", ""))
        if kind == "hcaptcha":
            if self._solve_hcaptcha(response, allow_paid=allow_paid):
                return "submitted"
            return "waiting"
        if kind in {"imperva_block", "reese84", "http_forbidden"}:
            if response.get("type") in ("XHR", "Fetch") and self._replay_native(response):
                return "waiting"
            if self.wrapper_since is None:
                self.wrapper_since = time.monotonic()
                self.log("Imperva: wrapper detected; waiting for and inspecting child frames (session retained)")
            self._observe_children()
            # A child CAPTCHA takes precedence over the outer incident wrapper.
            children = list(self.documents.values())
            for child in children:
                if child is not response and classify(child.get("status", 0), child.get("text", "")) == "hcaptcha":
                    if self._solve_hcaptcha(child, allow_paid=allow_paid):
                        return "submitted"
                    return "waiting"
            if self.pending_captcha and time.monotonic() - self.wrapper_since > 2 and self.top_request:
                if self._replay_native({**self.top_request, "type": "Document"}):
                    self.wrapper_since = None
                    return "waiting"
            if time.monotonic() - self.wrapper_since < self.frame_wait:
                return "waiting"
            if kind == "reese84" and self.cookie_verified and self._replay_native(response):
                self.wrapper_since = None
                return "waiting"
            raise ImpervaError("iframe_unresolved" if kind == "imperva_block" else kind, response.get("status"))
        if kind == "rate_limit":
            raise ImpervaError(kind, response.get("status"))
        return None

    def _verify_cookie(self):
        values = self.cookie_values()
        if values:
            # An actual protected Amadeus response is authoritative acceptance,
            # even when the site exchanged cookies during verification.
            if self.token not in values:
                self.token = next(iter(values)) if len(values) == 1 else None
            self.cookie_verified = True
            return
        raise ImpervaError("cookie_missing")

    def bootstrap(self, force=False):
        values = self.cookie_values()
        known = self.cookie_verified and values == {self.token}
        now = time.monotonic()
        if known and not force and (now < self.renew_at or now < self.renewal_retry_at):
            return
        if self.pending_captcha:
            raise ImpervaError("hcaptcha_unresolved")  # Never navigate away from an unresolved submission.
        renewal = bool(known or force)
        # Remember the site's actual script before leaving a completed search.
        if renewal and not self.sensor_script_url:
            try:
                dom = self.cdp.eval("({url:location.href,html:document.documentElement.outerHTML})")
                if isinstance(dom, dict) and urlsplit(dom.get("url", "")).hostname == "book.flysaa.com":
                    self._remember_scripts(dom.get("html", ""), dom["url"])
            except Exception:
                pass
        self.captcha_attempts = 0
        self.widget_since = None
        previous_sensor = self.sensor_sequence
        self._reset_network()
        self.log("Imperva: native clearance check/renewal in same session (cookies NOT cleared)")
        self.cdp.navigate(BOOTSTRAP_URL, wait_until="none")
        started = time.monotonic()
        deadline = started + (min(self.timeout, self.renewal_timeout) if renewal else self.timeout)
        injected, blocking = False, False
        backend_reached = False
        while time.monotonic() < deadline:
            self.poll()
            if self.sensor_status == 200 and self.sensor_token and self.cookie_values() == {self.sensor_token}:
                self.token, self.cookie_verified = self.sensor_token, True
            for response in self.actions.values():
                if response.get("status") == 200 and protected_json(response.get("json")):
                    self._verify_cookie(); self._captcha_feedback("accepted", "protected_bootstrap_json")
                    self.protected_accepted = True
                    self.last_accepted, self.accepted_token = time.time(), self.token
                    self.accepted_ua = self.get_user_agent() if self.get_user_agent else None
                    self.save_session()
                    return
            candidates = list(self.documents.values())
            candidates.sort(key=lambda r: classify(r.get("status", 0), r.get("text", "")) != "hcaptcha")
            for response in candidates:
                grace = min(8, self.renewal_timeout / 2, self.timeout / 2)
                result = self._protection(response, allow_paid=time.monotonic() - started >= grace)
                if result == "submitted":
                    deadline = time.monotonic() + self.timeout
                    break
            blocking = any(classify(r.get("status", 0), r.get("text", "")) in
                           {"hcaptcha", "imperva_block", "reese84", "http_forbidden"} for r in self.documents.values())
            if (not blocking and self.sensor_sequence != previous_sensor and self.cookie_verified
                    and self.cookie_values() == {self.token}):
                self.log(f"Imperva: sensor HTTP {self.sensor_status}; matching reese84 cookie installed; renewInSec={self.renew_seconds}")
                self.save_session()
                return
            backend_reached = not blocking and self.document and self.document.get("status") == 400 and bool(self.cookie_values())
            if renewal and not injected and not blocking and self.document is not None and sensor_url(self.sensor_script_url):
                if urlsplit(self.cdp.eval("location.href") or "").hostname == "book.flysaa.com":
                    # Execute ONLY the native script observed on this site, in
                    # the same real browser/UA/proxy. No fabricated sensor data.
                    self.cdp.eval("""(() => {const s=document.createElement('script');
                        s.src=%s; s.async=true; document.documentElement.appendChild(s); return true;})()""" % json.dumps(self.sensor_script_url))
                    injected = True
                    self.log("Imperva: executing observed native sensor for free renewal; all session cookies retained")
            if backend_reached and not renewal:
                self.log("Imperva: existing cookie retained; awaiting protected-response acceptance")
                return
            if self.sensor_failure:
                raise self.sensor_failure
            if backend_reached and renewal and not self.sensor_script_url and time.monotonic() - started >= 2:
                break  # No native script metadata yet; don't pretend a mint occurred.
            time.sleep(0.3)
        if (renewal and known and not blocking and self.pending_captcha is None
                and self.cookie_values() == {self.token}):
            # A genuine attempt, but no new receipt. Keep the real provider
            # deadline unchanged; use a separate retry timer, persisted across restarts.
            self.renewal_retry_at, self.renewal_retry_epoch = time.monotonic() + 60, time.time() + 60
            self.log("Imperva: free renewal NOT confirmed; existing cookie retained, retry in 60s; protected JSON still required")
            self.save_session()
            return
        self._captcha_feedback("unknown", "bootstrap_response_missing")
        raise ImpervaError("hcaptcha_unresolved" if self.captcha_attempts or self.widget_since is not None
                           else "iframe_unresolved" if blocking else
                           "transport" if self.failures and not self.sensor_statuses else "sensor_timeout")

    def navigate(self, url):
        self.widget_since = None
        self.captcha_attempts = 0
        self.paid_challenges.clear()
        self._reset_network()
        self.cdp.navigate(url, wait_until="none")

    def wait_action(self, action, timeout=65):
        self.expected_action = action
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.poll()
            response = self.actions.get(action)
            if response and response.get("status") == 200 and isinstance(response.get("json"), dict):
                obj = response["json"]
                if not protected_json(obj):
                    raise ImpervaError("unexpected_response", response["status"])
                self._verify_cookie(); self._captcha_feedback("accepted", "protected_amadeus_json")
                self.protected_accepted, self.last_accepted = True, time.time()
                self.accepted_token = self.token
                self.accepted_ua = self.get_user_agent() if self.get_user_agent else None
                self.save_session()
                self.log("Imperva: protected Amadeus HTTP 200/JSON accepted; same session retained")
                obj["_status"] = response["status"]
                return obj
            candidates = ([response] if response else []) + list(self.documents.values())
            candidates.sort(key=lambda r: classify(r.get("status", 0), r.get("text", "")) != "hcaptcha")
            for candidate in candidates:
                result = self._protection(candidate)
                if result == "submitted":
                    deadline = time.monotonic() + timeout
                    break
                if candidate is response and not result:
                    raise ImpervaError(classify(candidate.get("status", 0), candidate.get("text", "")), candidate.get("status"))
            time.sleep(0.3)
        self._captcha_feedback("error" if self.failures else "unknown", "protected_response_missing")
        raise ImpervaError("hcaptcha_unresolved" if self.captcha_attempts else "iframe_unresolved" if self.wrapper_since is not None
                           else "transport" if self.failures else "missing_action")

    def check_response(self, response):
        self.poll()
        try:
            obj = json.loads(response.get("body", ""))
        except (ValueError, TypeError):
            obj = None
        if response.get("status") == 200 and protected_json(obj):
            self._verify_cookie(); self._captcha_feedback("accepted", "protected_dispatcher_json")
            self.protected_accepted = True
            self.last_accepted = time.time()
            self.accepted_token = self.token
            self.accepted_ua = self.get_user_agent() if self.get_user_agent else None
            self.save_session()
            return obj
        candidate = {"url": response.get("finalUrl"), "status": response.get("status", 0),
                     "text": response.get("body", ""), "type": "Fetch", "method": "POST",
                     "body": response.get("requestBody")}
        result = self._protection(candidate)
        if result:
            return self.wait_action("FlexPricerAvailabilityDispatcherPui.action")
        raise ImpervaError(classify(candidate["status"], candidate["text"]), candidate["status"])

    def evidence(self, error):
        self.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.evidence_dir, 0o700)
        prefix = self.evidence_dir / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8])
        frames = [{"frame_id": r.get("frame_id"), "status": r.get("status"),
                   "path": urlsplit(r.get("url", "")).path,
                   "kind": classify(r.get("status", 0), r.get("text", ""))} for r in self.documents.values()]
        summary = {"kind": error.kind, "status": error.status, "sensor_status": self.sensor_status,
                   "cookie_present": bool(self.cookie_values()),
                   "cookie_acquisition_verified": self.sensor_status == 200 and bool(self.sensor_token) and self.cookie_values() == {self.sensor_token},
                   "protected_response_accepted": self.protected_accepted, "network_errors": self.failures,
                   "nonecap_error": self.solver_error, "frames": frames}
        payloads = {"json": json.dumps(summary, indent=2).encode(), "html": (self.last_html or "").encode(),
                    "frames.json": json.dumps(list(self.documents.values())).encode()}
        for suffix, content in payloads.items():
            fd = os.open(str(prefix) + "." + suffix, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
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
