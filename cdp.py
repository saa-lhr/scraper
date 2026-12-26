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
                client.sendall(resp + rest)
            else:
                filtered = [ln for ln in lines[1:] if not ln.lower().startswith("proxy-authorization:")]
                req = (lines[0] + "\r\n" + "\r\n".join(filtered) +
                       f"\r\nProxy-Authorization: Basic {self.auth}\r\n\r\n").encode()
                upstream.sendall(req + rest)
            client.settimeout(None)
            upstream.settimeout(None)
            threading.Thread(target=self._pipe, args=(client, upstream), daemon=True).start()
            threading.Thread(target=self._pipe, args=(upstream, client), daemon=True).start()
        except Exception:
            try:
                client.close()
            except OSError:
                pass

    @staticmethod
    def _pipe(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass


class CDP:
    def __init__(self, ws_url):
        self.ws = websocket.create_connection(ws_url, timeout=120, max_size=64 * 1024 * 1024)
        self._id = itertools.count(1)
        self._events = []

    def call(self, method, params=None, timeout=120):
        msg_id = next(self._id)
        self.ws.send(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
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

    def eval(self, expression, await_promise=True, return_by_value=True, timeout=120):
        res = self.call("Runtime.evaluate", {
            "expression": expression,
            "awaitPromise": await_promise,
            "returnByValue": return_by_value,
            "userGesture": True,
        }, timeout=timeout)
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS error: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def navigate(self, url, wait_until="domContentLoaded", timeout=90):
        self.call("Page.navigate", {"url": url}, timeout=30)
        if wait_until == "none":
            return
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                state = self.eval("document.readyState", timeout=20)
                if wait_until == "domContentLoaded" and state in ("interactive", "complete"):
                    return
                if wait_until == "complete" and state == "complete":
                    return
            except Exception:
                pass
            time.sleep(0.5)
        raise TimeoutError(f"navigate did not reach {wait_until}: {url}")

    def js_fetch(self, url, method="GET", headers=None, body=None, timeout=120, raw=False):
        """Perform a fetch() from the current page origin, returning
        {status, headers, body} (body parsed as JSON when possible unless raw=True)."""
        js = r"""
        (async () => {
          const url = %s;
          const opts = {method: %s, credentials: 'include', redirect: 'follow'};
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
        """ % (json.dumps(url), json.dumps(method), json.dumps(headers or None),
               json.dumps(body), json.dumps(body))
        out = self.eval(js, timeout=timeout)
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
  const save = (url, text) => {
    try {
      window.__saaCapture.push({url: String(url), text: String(text || '')});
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
      try { save(this.__saaUrl || this.responseURL, this.responseText); } catch (e) {}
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
      save(url, txt);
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
    def __init__(self, profile_dir, port=19222, proxy=None, extra_args=()):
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
            # Software WebGL under Xvfb (Chrome 137+ requires explicit opt-in);
            # Cloudflare Turnstile and Imperva reese84 check WebGL support.
            "--enable-unsafe-swiftshader",
            "--use-gl=angle",
            "--use-angle=swiftshader",
            "--hide-scrollbars",
            "--mute-audio",
        ]
        if proxy:
            host, port_s, user, password = proxy
            self.proxy_helper = LocalProxyAuth(host, port_s, user, password).start()
            cmd.append(f"--proxy-server=http://127.0.0.1:{self.proxy_helper.listen_port}")
            cmd.append("--proxy-bypass-list=<-loopback>")
        cmd.extend(extra_args)
        cmd.append("about:blank")
        env = os.environ.copy()
        env.setdefault("DISPLAY", ":99")
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=open(
            os.path.join(self.profile_dir, "chrome.log"), "a"), env=env)
        self.cdp = self._connect()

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

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
