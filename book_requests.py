"""Replay only safe, already-issued search requests through the existing browser."""
import json
from urllib.parse import parse_qsl, urlsplit

SEARCH_ACTIONS = {"Override.action", "FlexPricerAwardAvailability.action", "FlexPricerAvailabilityDispatcherPui.action"}


def allowed(url, *, resource=False):
    u = urlsplit(url)
    return (u.scheme == "https" and u.hostname == "book.flysaa.com" and u.port in (None, 443)
            and not u.username and (u.path.split(";")[0].rsplit("/", 1)[-1] in SEARCH_ACTIONS
                                  or resource and u.path == "/_Incapsula_Resource"))


def native_post(cdp, url, fields, *, context_id=None, session_id=None, resource=False):
    if not allowed(url, resource=resource):
        raise ValueError("Refusing non-search form submission")
    kwargs = {}
    if context_id is not None:
        kwargs["context_id"] = context_id
    if session_id:
        kwargs["session_id"] = session_id
    script = """(() => {
      const f = document.createElement('form'); f.method='POST'; f.action=%s;
      for (const [name,value] of %s) {
        const e=document.createElement('input'); e.type='hidden'; e.name=name; e.value=value; f.appendChild(e);
      }
      document.documentElement.appendChild(f); f.submit(); return true;
    })()""" % (json.dumps(url), json.dumps(list(fields)))
    try:
        return cdp.eval(script, **kwargs)
    except RuntimeError as error:
        if "Execution context was destroyed" not in str(error):
            raise
        # Navigation can destroy the submitting world before Runtime replies.
        # This is NOT acceptance: the caller must await real protected JSON.
        return None


def replay(cdp, request):
    url = request.get("url", "")
    if not allowed(url):
        raise ValueError("Refusing non-search replay")
    method = request.get("method", "GET").upper()
    if method == "GET":
        cdp.navigate(url, wait_until="none")
    elif method == "POST" and isinstance(request.get("body"), str):
        native_post(cdp, url, parse_qsl(request["body"], keep_blank_values=True))
    else:
        raise ValueError("Original search body unavailable; not inventing a replay")
