"""Private per-proxy browser-session checkpoint. Never stores API/P1 tokens.

The cookie jar is as sensitive as the existing Chrome profile. It is stored
under that profile with 0700/0600 permissions, and never appears in logs/Git.
"""
import hashlib
import json
import os
from pathlib import Path
import time

COOKIE_FIELDS = {"name", "value", "domain", "path", "secure", "httpOnly", "sameSite", "expires"}


def load(path):
    if not path:
        return {}
    try:
        result = json.loads(Path(path).read_text())
        if (not isinstance(result, dict) or result.get("version") != 1
                or not isinstance(result.get("saved_at"), (float, int))
                or not valid_ua(result.get("user_agent")) or not isinstance(result.get("cookies"), list)):
            return {}
        return result
    except (OSError, ValueError):
        return {}


def valid_ua(value):
    return isinstance(value, str) and 20 <= len(value) <= 500 and not any(ord(c) < 32 for c in value)


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()


def cookie_params(cookies):
    result = []
    for cookie in cookies:
        if not isinstance(cookie, dict):
            continue
        domain = cookie.get("domain", "")
        if not isinstance(domain, str) or not isinstance(cookie.get("value"), str):
            continue
        domain = domain.lstrip(".")
        if (domain not in ("book.flysaa.com", "flysaa.com") or not isinstance(cookie.get("name"), str)
                or not cookie["name"] or not isinstance(cookie.get("path", "/"), str)):
            continue
        if cookie.get("partitionKey"):
            continue  # Do not move a cookie across a partition context.
        expiry = cookie.get("expires", -1)
        if expiry is not None and not isinstance(expiry, (float, int)):
            continue
        if isinstance(expiry, (float, int)) and expiry > 0 and expiry <= time.time():
            continue
        params = {key: value for key, value in cookie.items() if key in COOKIE_FIELDS}
        if expiry is None or expiry <= 0:
            params.pop("expires", None)  # CDP represents session cookies as -1.
        result.append(params)
    return result


def save(path, *, cookies, user_agent, renew_after=None, last_accepted=None, sensor_script_url=None, renewal_retry_after=0):
    if not path or not valid_ua(user_agent):
        return
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    cookies = cookie_params(cookies)
    reese = [c["value"] for c in cookies if c.get("name") == "reese84" and c.get("value")]
    old = load(path)
    digest = fingerprint(reese[0]) if reese and len(set(reese)) == 1 else None
    same_binding = old.get("reese_sha256") == digest and old.get("user_agent") == user_agent
    accepted = last_accepted if last_accepted is not None else old.get("last_accepted") if same_binding else None
    record = {"version": 1, "saved_at": time.time(), "user_agent": user_agent,
              "cookies": cookies, "renew_after": renew_after,
              "last_accepted": accepted, "reese_sha256": digest,
              "sensor_script_url": sensor_script_url or old.get("sensor_script_url"),
              "renewal_retry_after": renewal_retry_after}
    tmp = str(path) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.chmod(tmp, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(record, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
