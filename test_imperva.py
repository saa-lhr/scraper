import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from imperva import BOOTSTRAP_URL, ImpervaBrowser, ImpervaError, classify
import saa_scrape as s
import sweep


def network_response(rid, url, method, kind, status):
    return [
        {"method": "Network.requestWillBeSent", "params": {"requestId": rid, "request": {"url": url, "method": method}}},
        {"method": "Network.responseReceived", "params": {"requestId": rid, "type": kind, "response": {"url": url, "status": status}}},
        {"method": "Network.loadingFinished", "params": {"requestId": rid}}]


class FakeCDP:
    def __init__(self):
        self._events = []
        self.queued = []
        self.bodies = {}
        self.jar = []
        self.calls = []
        self.finished = set()

    def call(self, method, params=None, **kwargs):
        self.calls.append((method, params))
        if method == "Page.getFrameTree":
            self._events.extend(self.queued)
            for e in self.queued:
                if e["method"] == "Network.loadingFinished":
                    self.finished.add(e["params"]["requestId"])
            self.queued = []
        if method == "Network.getResponseBody":
            rid = params["requestId"]
            assert rid in self.finished, "Attempted body read before loadingFinished"
            body = self.bodies[rid]
            obj = json.loads(body) if body.startswith("{") else {}
            if obj.get("token"):
                self.jar = [{"name": "reese84", "value": obj["token"], "domain": ".flysaa.com", "path": "/", "expires": -1}]
            return {"body": body}
        if method == "Network.deleteCookies":
            self.jar = []
        return {}

    def navigate(self, url, **kwargs):
        self.calls.append(("navigate", url))

    def eval(self, expression):
        if expression == "location.href":
            return BOOTSTRAP_URL
        raise AssertionError("Unexpected script in network fixture")

    def cookies(self, url):
        return self.jar

    def mint(self, token="test-token", status=200):
        url = "https://book.flysaa.com/random-sensor-path?d=book.flysaa.com"
        self.queued = network_response("sensor", url, "POST", "Fetch", status)
        self.bodies["sensor"] = json.dumps({"token": token, "renewInSec": 900, "cookieDomain": "book.flysaa.com"})


class Protection(unittest.TestCase):
    def controller(self):
        c = FakeCDP()
        return c, ImpervaBrowser(c, Mock(), "/unused", timeout=0.02)

    def test_fresh_mint_requires_response_and_matching_cookie(self):
        c, imp = self.controller()
        c.mint()
        imp.bootstrap()
        self.assertTrue(imp.cookie_verified)
        self.assertEqual(imp.cookie_values(), {"test-token"})
        self.assertEqual(imp.sensor_status, 200)
        self.assertEqual(imp.renew_seconds, 900)
        self.assertGreater(imp.renew_at, time.monotonic())
        self.assertNotIn("test-token", str(imp.log.call_args_list))
        self.assertEqual([x for x in c.calls if x[0] == "navigate"], [("navigate", BOOTSTRAP_URL)])

    def test_cookie_alone_is_not_a_solve(self):
        c, imp = self.controller()
        c.jar = [{"name": "reese84", "value": "old", "domain": ".flysaa.com", "path": "/"}]
        with patch("imperva.time.sleep"), self.assertRaises(ImpervaError):
            imp.bootstrap()
        self.assertFalse(imp.cookie_verified)

    def test_reuse_then_explicit_renewal(self):
        c, imp = self.controller()
        c.mint("first")
        imp.bootstrap()
        calls = len(c.calls)
        imp.bootstrap()
        self.assertEqual(len(c.calls), calls)
        c.mint("second")
        imp.bootstrap(force=True)
        self.assertEqual(imp.token, "second")
        self.assertEqual(len([x for x in c.calls if x[0] == "navigate"]), 2)

    def test_sensor_rejection_is_not_a_solve_even_with_json_token(self):
        c, imp = self.controller()
        c.mint(status=403)
        with self.assertRaises(ImpervaError) as error:
            imp.bootstrap()
        self.assertEqual(error.exception.kind, "sensor_rejected")
        self.assertFalse(imp.cookie_verified)

    def test_http_errors_are_distinct_from_captcha(self):
        self.assertEqual(classify(403, "Access denied"), "http_forbidden")
        self.assertEqual(classify(429, "Slow down"), "rate_limit")
        self.assertEqual(classify(0, "net::ERR_PROXY_CONNECTION_FAILED"), "transport")
        self.assertEqual(classify(200, '<iframe src="https://newassets.hcaptcha.com/captcha/v1/x"></iframe>'), "hcaptcha")
        self.assertEqual(classify(200, '<html>Pardon Our Interruption</html>'), "reese84")
        self.assertEqual(classify(200, '<html>generic captcha word in an ordinary page</html>'), "unexpected_response")
        self.assertEqual(classify(200, '<html><script src="/_Incapsula_Resource?x=normal"></script>Amadeus</html>'), "unexpected_response")
        self.assertEqual(classify(200, '<html><iframe src="/_Incapsula_Resource?x=challenge"></iframe></html>'), "imperva_block")

    def test_protected_response_requires_verified_cookie(self):
        c, imp = self.controller()
        c.mint()
        imp.bootstrap()
        url = "https://book.flysaa.com/plnext/flysaaAwardDX/FlexPricerAwardAvailability.action"
        body = {"data": {"pageDefinitionConfig": {"pageData": {"errorList": {"globalErrors": {"E": [{"code": "66002"}]}}}}}}
        c.queued = network_response("fpr", url, "POST", "XHR", 200)
        c.bodies["fpr"] = json.dumps(body)
        result = imp.wait_action("FlexPricerAwardAvailability.action")
        self.assertEqual(result["_status"], 200)
        self.assertEqual(s.fpr_error_codes(result), ["66002"])
        c.jar = []
        with self.assertRaises(ImpervaError) as error:
            imp.wait_action("FlexPricerAwardAvailability.action")
        self.assertEqual(error.exception.kind, "cookie_missing")

    def test_evidence_is_private_and_does_not_contain_cookie_token(self):
        c, imp = self.controller()
        c.mint()
        imp.bootstrap()
        imp.last_html = "<html>blocked</html>"
        with tempfile.TemporaryDirectory() as tmp:
            imp.evidence_dir = Path(tmp) / "evidence"
            path = Path(imp.evidence(ImpervaError("http_forbidden", 403)))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            self.assertNotIn("test-token", path.read_text())


class SearchRecovery(unittest.TestCase):
    def test_recovery_stays_on_same_browser_and_remints_trip(self):
        browser = Mock()
        browser.trip_flow.return_value = {"params": {"ENC": "test"}}
        fpr = {"data": {"pageDefinitionConfig": {"pageData": {"errorList": {"globalErrors": {"E": [{"code": "66002"}]}}}}}}
        browser.imperva.wait_action.side_effect = [ImpervaError("reese84", 200), fpr]
        with patch.object(s, "log"):
            flights, cells, _ = sweep.search_date(s, browser, "LHR", "JFK", __import__('datetime').date(2027, 1, 2))
        self.assertEqual((flights, cells), ([], []))
        self.assertEqual(browser.trip_flow.call_count, 2)
        self.assertEqual([x.kwargs for x in browser.imperva.bootstrap.call_args_list], [{"force": False}, {"force": True}])
        browser.close.assert_not_called()

    def test_hcaptcha_is_explicit_and_not_retried_as_sensor(self):
        browser = Mock()
        browser.imperva.bootstrap.side_effect = ImpervaError("hcaptcha", 200)
        browser.imperva.evidence.return_value = "/private/evidence.json"
        with patch.object(s, "log"), self.assertRaises(ImpervaError) as error:
            sweep.search_date(s, browser, "LHR", "JFK", __import__('datetime').date(2027, 1, 2))
        self.assertEqual(error.exception.kind, "hcaptcha")
        browser.imperva.bootstrap.assert_called_once()
        browser.trip_flow.assert_not_called()


if __name__ == "__main__":
    unittest.main()
