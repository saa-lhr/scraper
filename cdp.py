"""Minimal Chrome DevTools Protocol client (no Playwright/Selenium needed).

Launches a real, headful Google Chrome under Xvfb with a persistent profile and
talks to a page target over WebSocket. All network requests made through
`js_fetch()` run inside Chrome's own network stack (real TLS/JA3, real cookie
jar, real JS environment for Cloudflare Turnstile and Imperva reese84).
"""
import base64
import itertools
import json
import os
import select
import socket
import subprocess
import threading
import time
import urllib.request

import websocket


class LocalProxyAuth:
    """Tiny local HTTP/CONNECT forwarder that injects Proxy-Authorization so
    Chrome can use an authenticated upstream proxy without CDP auth prompts."""

    def __init__(self, upstream_host, upstream_port, username, password, listen_port=0):
        self.upstream = (upstream_host, int(upstream_port))
        self.auth = base64.b64encode(f"{username}:{password}".encode()).decode()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", listen_port))
        self.listen_port = self._sock.getsockname()[1]
        self._sock.listen(64)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    def _serve(self):
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        upstream = None
        try:
            client.settimeout(20)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = client.recv(65536)
                if not chunk:
                    return
                data += chunk
            head, rest = data.split(b"\r\n\r\n", 1)
            lines = head.decode("iso-8859-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            upstream = socket.create_connection(self.upstream, timeout=20)
            upstream.settimeout(20)
            if method.upper() == "CONNECT":
                req = (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                       f"Proxy-Authorization: Basic {self.auth}\r\n\r\n").encode()
                upstream.sendall(req)
                resp = b""
                while b"\r\n\r\n" not in resp:
                    chunk = upstream.recv(65536)
                    if not chunk:
                        return
                    resp += chunk
                if b" 200 " not in resp.split(b"\r\n", 1)[0]:
                    client.sendall(resp)
                    return
                client.sendall(resp)
                if rest:
                    upstream.sendall(rest)
            else:
                filtered = [ln for ln in lines[1:] if not ln.lower().startswith("proxy-authorization:")]
                req = (lines[0] + "\r\n" + "\r\n".join(filtered) +
                       f"\r\nProxy-Authorization: Basic {self.auth}\r\n\r\n").encode()
                upstream.sendall(req + rest)
            client.settimeout(None)
            upstream.settimeout(None)
            while not self._stop.is_set():
                ready, _, _ = select.select([client, upstream], [], [], 1)
                for src in ready:
                    data = src.recv(65536)
                    if not data:
                        return
                    (upstream if src is client else client).sendall(data)
        except (OSError, ValueError):
            pass
        finally:
            for sock in (client, upstream):
                if sock:
                    sock.close()


class CDP:
    def __init__(self, ws_url):
        self.ws = websocket.create_connection(ws_url, timeout=120, max_size=64 * 1024 * 1024)
        self._id = itertools.count(1)
        self._events = []

    def call(self, method, params=None, timeout=120, session_id=None):
        msg_id = next(self._id)
        message = {"id": msg_id, "method": method, "params": params or {}}
        if session_id:
            message["sessionId"] = session_id
        self.ws.send(json.dumps(message))
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"CDP {method} timed out")
            self.ws.settimeout(remaining)
            try:
                msg = json.loads(self.ws.recv())
            except websocket.WebSocketTimeoutException:
                raise TimeoutError(f"CDP {method} timed out")
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method}: {msg['error']}")
                return msg.get("result", {})
            self._events.append(msg)
            if len(self._events) > 2000:
                del self._events[:1000]

    def eval(self, expression, await_promise=True, return_by_value=True, timeout=120, context_id=None, session_id=None):
        params = {"expression": expression, "awaitPromise": await_promise,
                  "returnByValue": return_by_value, "userGesture": True}
        if context_id is not None:
            params["contextId"] = context_id
        res = self.call("Runtime.evaluate", params, timeout=timeout, session_id=session_id)
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS error: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def navigate(self, url, wait_until="domContentLoaded", timeout=90):
        self.call("Page.setLifecycleEventsEnabled", {"enabled": True})
        self._events.clear()
        result = self.call("Page.navigate", {"url": url}, timeout=30)
        if result.get("errorText"):
            raise RuntimeError(f"navigation failed: {result['errorText']}")
        if wait_until == "none":
            return
        loader = result.get("loaderId")
        if not loader:  # Same-document navigation.
            return
        deadline = time.monotonic() + timeout
        wanted = "DOMContentLoaded" if wait_until == "domContentLoaded" else "load"
        while time.monotonic() < deadline:
            if any(e.get("method") == "Page.lifecycleEvent"
                   and e.get("params", {}).get("loaderId") == loader
                   and e.get("params", {}).get("name") == wanted for e in self._events):
                return
            # Drive the receive loop. Unlike readyState, the loader ID cannot refer
            # to the old document immediately after Page.navigate.
            self.call("Page.getFrameTree", timeout=min(10, max(1, deadline - time.monotonic())))
            time.sleep(0.2)
        raise TimeoutError(f"navigation did not reach {wait_until}")

    @staticmethod
    def walk_dom(node):
        yield node
        for child in node.get("children", []) + node.get("shadowRoots", []):
            yield from CDP.walk_dom(child)
        if node.get("contentDocument"):
            yield from CDP.walk_dom(node["contentDocument"])

    def click_challenge_checkbox(self):
        """Use browser mouse input on an actual checkbox, including closed shadow DOM.

        Returns False while a widget is still loading or has no interactive checkbox.
        Does not fabricate tokens or bypass the site's verification endpoint.
        """
        self.call("DOM.enable")
        root = self.call("DOM.getDocument", {"depth": -1, "pierce": True})["root"]
        frames = []
        for node in self.walk_dom(root):
            attrs = dict(zip(node.get("attributes", [])[::2], node.get("attributes", [])[1::2]))
            if node.get("nodeName") == "IFRAME" and "challenges.cloudflare.com/" in attrs.get("src", ""):
                frames.append(node)
        if not frames:
            return False
        targets = self.call("Target.getTargets")["targetInfos"]
        for frame in frames:
            attrs = dict(zip(frame["attributes"][::2], frame["attributes"][1::2]))
            target = next((t for t in targets if t.get("type") == "iframe"
                           and t.get("url") == attrs.get("src")), None)
            if not target:
                continue
            sid = self.call("Target.attachToTarget", {"targetId": target["targetId"], "flatten": True})["sessionId"]
            try:
                self.call("DOM.enable", session_id=sid)
                inner = self.call("DOM.getDocument", {"depth": -1, "pierce": True}, session_id=sid)["root"]
                for node in self.walk_dom(inner):
                    a = dict(zip(node.get("attributes", [])[::2], node.get("attributes", [])[1::2]))
                    if (node.get("nodeName") != "INPUT" or a.get("type") != "checkbox"
                            or "checked" in a or "disabled" in a or a.get("aria-checked") == "true"):
                        continue
                    # Input quads are in the iframe viewport; the host page may
                    # scale the 300x65 widget (the SAA page currently does).
                    box = self.call("DOM.getBoxModel", {"nodeId": node["nodeId"]}, session_id=sid)["model"]["content"]
                    host = self.call("DOM.getBoxModel", {"nodeId": frame["nodeId"]})["model"]["content"]
                    size = self.call("Runtime.evaluate", {"expression": "[innerWidth, innerHeight]", "returnByValue": True}, session_id=sid)["result"]["value"]
                    x = host[0] + ((box[0] + box[2]) / 2) * (host[2] - host[0]) / size[0]
                    y = host[1] + ((box[1] + box[5]) / 2) * (host[5] - host[1]) / size[1]
                    self.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})
                    time.sleep(0.1)
                    self.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1})
                    time.sleep(0.1)
                    self.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1})
                    return True
            finally:
                self.call("Target.detachFromTarget", {"sessionId": sid})
        return False

    def js_fetch(self, url, method="GET", headers=None, body=None, timeout=120, raw=False, context_id=None, session_id=None, credentials="include"):
        """Perform a fetch() from the current page origin, returning
        {status, headers, body} (body parsed as JSON when possible unless raw=True)."""
        if credentials not in ("include", "omit", "same-origin"):
            raise ValueError("Invalid fetch credentials policy")
        js = r"""
        (async () => {
          const url = %s;
          const opts = {method: %s, credentials: %s, redirect: 'follow'};
          const hdrs = %s;
          if (hdrs) opts.headers = hdrs;
          if (%s !== null) opts.body = %s;
          try {
            const r = await fetch(url, opts);
            const text = await r.text();
            const h = {};
            r.headers.forEach((v, k) => { h[k] = v; });
            return {status: r.status, headers: h, body: text, finalUrl: r.url};
          } catch (e) {
            return {status: 0, headers: {}, body: String(e), finalUrl: ''};
          }
        })()
        """ % (json.dumps(url), json.dumps(method), json.dumps(credentials), json.dumps(headers or None),
               json.dumps(body), json.dumps(body))
        out = self.eval(js, timeout=timeout, context_id=context_id, session_id=session_id)
        if not isinstance(out, dict):
            raise RuntimeError(f"js_fetch bad result: {out!r}")
        if not raw:
            try:
                out["json"] = json.loads(out["body"])
            except (ValueError, TypeError):
                out["json"] = {}
        return out

    def cookies(self, url=None):
        params = {"urls": [url]} if url else {}
        return self.call("Network.getCookies", params).get("cookies", [])

    def install_capture(self):
        """Hook XHR/fetch in every new document so .action JSON responses can be
        read reliably even across Imperva challenge reloads."""
        source = r"""
(() => {
  window.__saaCapture = [];
  window.__saaRequests = [];
  const save = (url, text, status) => {
    try {
      window.__saaCapture.push({url: String(url), text: String(text || ''), status: status});
      if (window.__saaCapture.length > 30) window.__saaCapture.shift();
    } catch (e) {}
  };
  const origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url) {
    this.__saaUrl = url;
    this.__saaMethod = method;
    return origOpen.apply(this, arguments);
  };
  const origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function(body) {
    try {
      const u = String(this.__saaUrl || '');
      if (u.includes('.action')) {
        window.__saaRequests.push({url: u, body: String(body || ''), method: this.__saaMethod || 'POST'});
        if (window.__saaRequests.length > 30) window.__saaRequests.shift();
      }
    } catch (e) {}
    this.__saaBody = body;
    this.addEventListener('load', () => {
      try { save(this.responseURL || this.__saaUrl, this.responseText, this.status); } catch (e) {}
    });
    return origSend.apply(this, arguments);
  };
  const origFetch = window.fetch;
  window.fetch = async function() {
    const resp = await origFetch.apply(this, arguments);
    try {
      const arg = arguments[0];
      const url = typeof arg === 'string' ? arg : (arg && arg.url);
      const txt = await resp.clone().text();
      save(resp.url || url, txt, resp.status);
    } catch (e) {}
    return resp;
  };
})();
"""
        return self.call("Page.addScriptToEvaluateOnNewDocument", {"source": source})

    def captured(self, needle):
        """Return {url, text} of the most recently captured response whose URL contains needle."""
        return self.eval("""(() => {
          const list = window.__saaCapture || [];
          for (let i = list.length - 1; i >= 0; i--) {
            if (String(list[i].url).includes(%s)) return list[i];
          }
          return null;
        })()""" % json.dumps(needle))

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


class Chrome:
    def __init__(self, profile_dir, port=19222, proxy=None, extra_args=(), swiftshader=True):
        self.profile_dir = os.path.abspath(profile_dir)
        self.port = port
        self.proxy_helper = None
        os.makedirs(self.profile_dir, exist_ok=True)
        cmd = [
            "google-chrome",
            f"--remote-debugging-port={port}",
            f"--user-data-dir={self.profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-dev-shm-usage",
            "--window-size=1440,900",
            "--password-store=basic",
            "--disable-background-timer-throttling",
            "--disable-renderer-backgrounding",
            "--disable-backgrounding-occluded-windows",
            "--disable-features=Translate,BackForwardCache,CalculateNativeWinOcclusion",
            "--enable-features=NetworkService",
            "--hide-scrollbars",
            "--mute-audio",
        ]
        if swiftshader:
            # Software WebGL under Xvfb (Chrome 137+ requires explicit opt-in);
            # some challenges check WebGL support, while others flag SwiftShader.
            cmd.extend(["--enable-unsafe-swiftshader", "--use-gl=angle", "--use-angle=swiftshader"])
        if proxy:
            host, port_s, user, password = proxy
            self.proxy_helper = LocalProxyAuth(host, port_s, user, password).start()
            cmd.append(f"--proxy-server=http://127.0.0.1:{self.proxy_helper.listen_port}")
            cmd.append("--proxy-bypass-list=<-loopback>")
        cmd.extend(extra_args)
        cmd.append("about:blank")
        env = os.environ.copy()
        env.setdefault("DISPLAY", ":99")
        self._log = open(os.path.join(self.profile_dir, "chrome.log"), "a")
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=self._log, env=env)
        try:
            self.cdp = self._connect()
        except Exception:
            self.close()
            raise

    def _connect(self, timeout=45):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json/list", timeout=2) as r:
                    targets = json.loads(r.read())
                for t in targets:
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        cdp = CDP(t["webSocketDebuggerUrl"])
                        cdp.call("Page.enable")
                        cdp.call("Runtime.enable")
                        cdp.call("Network.enable")
                        return cdp
            except Exception:
                pass
            time.sleep(0.4)
        raise RuntimeError("Chrome CDP did not come up")

    def close(self):
        try:
            self.cdp.close()
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=10)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        if self.proxy_helper:
            self.proxy_helper.stop()
        self._log.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
