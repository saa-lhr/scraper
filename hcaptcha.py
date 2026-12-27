"""Submit a NoneCap hCAPTCHA result through the same Chrome/proxy session."""
from dataclasses import dataclass, field
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit, urlencode, urlunsplit

from nonecap import NoneCapError
from book_requests import native_post, replay

ORIGIN = "https://book.flysaa.com"
ALLOWED_ACTIONS = {"Override.action", "FlexPricerAwardAvailability.action", "FlexPricerAvailabilityDispatcherPui.action"}


@dataclass
class Challenge:
    sitekey: str
    page_url: str
    verify_url: str = field(repr=False)
    form_url: str = field(repr=False)
    fields: dict = field(repr=False)
    rqdata: str | None = field(default=None, repr=False)
    token_field: str = "g-recaptcha-response"
    resubmit_method: str = "POST"
    context_id: int | None = field(default=None, repr=False)
    session_id: str | None = field(default=None, repr=False)
    parent_request: dict | None = field(default=None, repr=False)


class Markup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.sitekey = self.rqdata = self.action = None
        self.fields = {}
        self.in_form = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "h-captcha" in a.get("class", "").split():
            self.sitekey, self.rqdata = a.get("data-sitekey"), a.get("data-rqdata")
        if tag == "form" and a.get("id") == "reese84-resubmit-form":
            self.in_form = True
            self.action = a.get("action")
        if tag == "input" and self.in_form and a.get("name") == "reese84-resubmit-data":
            self.fields[a["name"]] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.in_form = False


def target_url(base, value):
    url = urljoin(base, value)
    u = urlsplit(url)
    if u.scheme != "https" or u.hostname != "book.flysaa.com" or u.port not in (None, 443) or u.username:
        raise NoneCapError("unsafe_challenge_target")
    return url


def parse_challenge(html, response_url, parent_url=None):
    response_url = target_url(ORIGIN, response_url)
    parser = Markup()
    parser.feed(html)
    verify = re.search(r'xhr\.open\(\s*[\"\']POST[\"\']\s*,\s*([\"\'])(.*?)\1', html, re.S)
    token_field = re.search(r'var\s+msg\s*=\s*[\"\']([a-z-]+)=[\"\']\s*\+\s*response', html)
    if not (parser.sitekey and verify):
        raise NoneCapError("unsupported_challenge_markup")
    method = "POST"
    if "reese84-resubmit-data" not in parser.fields:
        # Imperva's iframe/GET variant verifies the token then reloads its
        # parent, rather than providing an opaque POST resubmission form.
        if not re.search(r'window(?:\.parent)?\.location\.reload\(', html):
            raise NoneCapError("unsupported_challenge_markup")
        method = "RELOAD"
    field_name = token_field[1] if token_field else "g-recaptcha-response"
    if field_name not in ("g-recaptcha-response", "h-captcha-response"):
        raise NoneCapError("unsupported_token_field")
    verify_url = target_url(response_url, verify[2])
    if urlsplit(verify_url).path != "/_Incapsula_Resource":
        raise NoneCapError("unsafe_verification_endpoint")
    form_url = target_url(response_url, (parent_url or response_url) if method == "RELOAD" else (parser.action or response_url))
    path = urlsplit(form_url).path.split(";")[0]
    if path.rsplit("/", 1)[-1] not in ALLOWED_ACTIONS and not (method == "POST" and path == "/_Incapsula_Resource"):
        raise NoneCapError("unsafe_resubmit_action")
    # The solver needs the target hostname/path, not encrypted profile/ENC or
    # session query parameters. Session-bound verification remains in Chrome.
    u = urlsplit(form_url if method == "RELOAD" else response_url)
    page_url = urlunsplit((u.scheme, u.netloc, u.path.split(";")[0], "", ""))
    rqdata = parser.rqdata
    if not rqdata:
        match = re.search(r'\brqdata\s*[:=]\s*([\"\'])([^\"\']+)\1', html)
        rqdata = match[2] if match else None
    return Challenge(parser.sitekey, page_url, verify_url, form_url, parser.fields, rqdata, field_name, method)


class HcaptchaFlow:
    def __init__(self, cdp, solver, proxy, get_user_agent, set_user_agent, log, before_resubmit=lambda: None):
        self.cdp, self.solver, self.proxy = cdp, solver, proxy
        self.get_user_agent, self.set_user_agent, self.log = get_user_agent, set_user_agent, log
        self.before_resubmit = before_resubmit

    def submit(self, challenge):
        result = self.solver.solve(sitekey=challenge.sitekey, url=challenge.page_url, proxy=self.proxy,
                                   user_agent=self.get_user_agent(), rqdata=challenge.rqdata)
        reported = False
        try:
            if result.user_agent:
                self.set_user_agent(result.user_agent)
            frame_kwargs = {}
            if challenge.context_id is not None:
                frame_kwargs["context_id"] = challenge.context_id
            if challenge.session_id:
                frame_kwargs["session_id"] = challenge.session_id
                if result.user_agent:
                    self.cdp.call("Emulation.setUserAgentOverride", {"userAgent": result.user_agent}, session_id=challenge.session_id)
            response = self.cdp.js_fetch(challenge.verify_url, method="POST",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body=urlencode({challenge.token_field: result.token}), timeout=30, raw=True, **frame_kwargs)
            status = response.get("status", 0)
            if status != 200:
                outcome = "rejected" if 400 <= status < 500 and status != 429 else "error"
                self.solver.feedback(result.id, outcome, f"verification_http_{status}")
                reported = True
                raise NoneCapError("target_verification_failed", status)
            # Like the page's own callback: resubmit the ORIGINAL opaque form
            # through Chrome, not a new session and not an invented itinerary.
            self.before_resubmit()
            if challenge.resubmit_method == "RELOAD":
                if challenge.parent_request and challenge.parent_request.get("method") == "POST":
                    replay(self.cdp, challenge.parent_request)
                else:
                    self.cdp.call("Page.reload", {"ignoreCache": True}, timeout=30)
                self.log(f"NoneCap: solve {result.id} submitted through Chrome; parent reloaded, awaiting protected response")
                return result
            native_post(self.cdp, challenge.form_url, challenge.fields.items(),
                        resource=True, **frame_kwargs)
            self.log(f"NoneCap: solve {result.id} submitted through Chrome; awaiting protected response")
            return result
        except BaseException as error:
            if not reported:
                self.solver.feedback(result.id, "error", "captcha_submission_interrupted")
            if isinstance(error, Exception) and not isinstance(error, NoneCapError):
                raise NoneCapError("browser_submission_failed") from None
            raise
