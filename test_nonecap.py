from datetime import date
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from hcaptcha import parse_challenge, HcaptchaFlow
from nonecap import NoneCapClient, NoneCapError, Solution
from route_validation import RouteMismatch, validate_flights, validate_response_context, save_evidence
import saa_scrape as s
import sweep

KEY = "test-secret-not-for-logs"
SITEKEY = "e94865c2-4231-4c25-9c6e-2b797b2b56cf"
MARKUP = '''<form id="reese84-resubmit-form" method="POST">
<input name="reese84-resubmit-data" value="opaque-private-data"></form>
<script>var onCaptchaFinished=function(response){var msg="g-recaptcha-response="+response;
xhr.open("POST","/_Incapsula_Resource?nonce=private",true);};</script>
<div class="h-captcha" data-sitekey="''' + SITEKEY + '''" data-rqdata="fresh-rq"></div>'''


def solved(**fields):
    return {"id": "solve_Test1", "status": "solved", "token": "P1_private-token", "user_agent": "browser-user-agent",
            "credits_charged": 1, **fields}


class Client(unittest.TestCase):
    def client(self, responses, **kwargs):
        transport = Mock(side_effect=responses)
        return NoneCapClient(KEY, transport=transport, log=Mock(), **kwargs), transport

    def solve(self, c):
        return c.solve(sitekey=SITEKEY, url="https://book.flysaa.com/search", proxy=("host", 8080, "user", "password"), user_agent="ua", rqdata="rq")

    def test_create_poll_and_proxy_binding(self):
        c, http = self.client([(202, {}, {"id": "solve_Test1", "status": "pending"}), (200, {}, solved())])
        with patch("nonecap.time.sleep"):
            result = self.solve(c)
        self.assertEqual(result.token, "P1_private-token")
        self.assertEqual([call.args[0] for call in http.call_args_list], ["POST", "GET"])
        body = http.call_args_list[0].args[2]
        self.assertEqual(body["proxy"], {"host": "host", "port": 8080, "scheme": "http", "username": "user", "password": "password"})
        self.assertEqual((body["rqdata"], body["type"]), ("rq", "hcaptcha_enterprise"))
        self.assertNotIn("P1_private", repr(result))
        self.assertNotIn(KEY, str(c.log.call_args_list))

    def test_paid_budget_is_shared_and_bounded(self):
        c, http = self.client([(200, {}, solved())], max_solves=1)
        self.solve(c)
        with self.assertRaisesRegex(NoneCapError, "budget_exhausted"):
            self.solve(c)
        self.assertEqual(http.call_count, 1)

    def test_auth_and_credit_errors_disable_without_leaking_message(self):
        for status, code in ((401, "unauthorized"), (402, "insufficient_credits"), (403, "account_locked")):
            c, http = self.client([(status, {}, {"error": {"code": code, "message": KEY + " password"}})])
            with self.assertRaises(NoneCapError) as error:
                self.solve(c)
            self.assertNotIn(KEY, str(error.exception))
            with self.assertRaises(NoneCapError):
                self.solve(c)
            self.assertEqual(http.call_count, 1)

    def test_rate_limit_honors_retry_after_without_duplicate_submits(self):
        c, http = self.client([(429, {"Retry-After": "60"}, {"error": {"code": "rate_capped"}})])
        with self.assertRaises(NoneCapError):
            self.solve(c)
        with self.assertRaisesRegex(NoneCapError, "provider_backoff"):
            self.solve(c)
        self.assertEqual(http.call_count, 1)

    def test_ambiguous_post_is_never_blindly_retried(self):
        c, http = self.client([NoneCapError("transport_ambiguous")])
        with self.assertRaisesRegex(NoneCapError, "transport_ambiguous"):
            self.solve(c)
        self.assertEqual(http.call_count, 1)

    def test_poll_failure_cancels_pending_task(self):
        c, http = self.client([(202, {}, {"id": "solve_Test1", "status": "pending"}), NoneCapError("transport"),
                               (200, {}, {"id": "solve_Test1", "status": "cancelled"})])
        with patch("nonecap.time.sleep"), self.assertRaises(NoneCapError):
            self.solve(c)
        self.assertEqual([x.args[0] for x in http.call_args_list], ["POST", "GET", "DELETE"])

    def test_terminal_failure_is_not_a_token_or_resubmitted(self):
        c, http = self.client([(200, {}, {"id": "solve_Test1", "status": "failed", "error": {"code": "proxy_error"}})])
        with self.assertRaisesRegex(NoneCapError, "proxy_error"):
            self.solve(c)
        self.assertEqual(http.call_count, 1)

    def test_old_token_is_reported_unused(self):
        c, http = self.client([(200, {}, solved(finished_at="2020-01-01T00:00:00Z")), (200, {}, {})])
        with self.assertRaisesRegex(NoneCapError, "expired_token"):
            self.solve(c)
        self.assertEqual(http.call_args_list[-1].args[2]["outcome"], "unused")

    def test_rejection_circuit_stops_spending(self):
        c, http = self.client([(200, {}, {})] * 3)
        for _ in range(3):
            c.feedback("solve_Test1", "rejected", "hcaptcha_reappeared")
        with self.assertRaisesRegex(NoneCapError, "circuit_open"):
            self.solve(c)
        self.assertEqual(http.call_count, 3)


class ChallengeSubmission(unittest.TestCase):
    def test_extracts_fresh_challenge_and_does_not_send_session_query_to_provider(self):
        challenge = parse_challenge(MARKUP, "https://book.flysaa.com/plnext/flysaaAwardDX/FlexPricerAwardAvailability.action;jsessionid=secret?ENC=secret")
        self.assertEqual(challenge.sitekey, SITEKEY)
        self.assertEqual(challenge.rqdata, "fresh-rq")
        self.assertEqual(challenge.page_url, "https://book.flysaa.com/plnext/flysaaAwardDX/FlexPricerAwardAvailability.action")
        self.assertNotIn("opaque-private-data", repr(challenge))

    def test_iframe_reload_variant_uses_whitelisted_parent(self):
        html = MARKUP[MARKUP.index('<script>'):].replace('};</script>', 'window.parent.location.reload(true);};</script>')
        challenge = parse_challenge(html, 'https://book.flysaa.com/_Incapsula_Resource?private=nonce',
                                    parent_url='https://book.flysaa.com/plnext/flysaaAwardDX/Override.action?ENC=private')
        self.assertEqual(challenge.resubmit_method, 'RELOAD')
        self.assertEqual(challenge.fields, {})
        self.assertNotIn('private', challenge.page_url)

    def test_reload_variant_reloads_parent_instead_of_fabricating_post_fields(self):
        html = MARKUP[MARKUP.index('<script>'):].replace('};</script>', 'window.parent.location.reload(true);};</script>')
        challenge = parse_challenge(html, 'https://book.flysaa.com/Override.action')
        cdp, provider = Mock(), Mock()
        provider.solve.return_value = Solution('solve_Test1', 'P1_private')
        cdp.js_fetch.return_value = {'status': 200}
        flow = HcaptchaFlow(cdp, provider, ('proxy', 1, 'u', 'p'), lambda: 'ua', Mock(), Mock())
        flow.submit(challenge)
        cdp.call.assert_called_once_with('Page.reload', {'ignoreCache': True}, timeout=30)
        cdp.eval.assert_not_called()
        provider.feedback.assert_not_called()

    def test_rejects_external_validation_or_booking_side_effect(self):
        with self.assertRaises(NoneCapError):
            parse_challenge(MARKUP.replace('/_Incapsula_Resource?nonce=private', 'https://evil.example/collect'), "https://book.flysaa.com/Override.action")
        with self.assertRaises(NoneCapError):
            parse_challenge(MARKUP, "https://book.flysaa.com/AddElements.action")

    def test_token_is_submitted_in_same_browser_and_uses_returned_ua(self):
        cdp, provider, setter, reset = Mock(), Mock(), Mock(), Mock()
        provider.solve.return_value = Solution("solve_Test1", "P1_private", "provider-ua")
        cdp.js_fetch.return_value = {"status": 200}
        challenge = parse_challenge(MARKUP, "https://book.flysaa.com/Override.action?ENC=secret")
        flow = HcaptchaFlow(cdp, provider, ("proxy", 123, "u", "p"), lambda: "ua", setter, Mock(), reset)
        result = flow.submit(challenge)
        setter.assert_called_once_with("provider-ua")
        self.assertIn("g-recaptcha-response=P1_private", cdp.js_fetch.call_args.kwargs["body"])
        reset.assert_called_once()
        self.assertIn("opaque-private-data", cdp.eval.call_args.args[0])
        self.assertEqual(result.id, "solve_Test1")
        provider.feedback.assert_not_called()  # HTTP200 alone is not downstream acceptance.

    def test_controller_reports_acceptance_only_after_protected_json(self):
        from imperva import ImpervaBrowser
        from test_imperva import FakeCDP, network_response
        c, provider = FakeCDP(), Mock()
        imp = ImpervaBrowser(c, Mock(), "/unused", solver=provider, proxy=("proxy", 1, "u", "p"),
                             get_user_agent=lambda: "ua", set_user_agent=Mock())
        c.mint(); imp.bootstrap()
        url = "https://book.flysaa.com/plnext/flysaaAwardDX/FlexPricerAwardAvailability.action"
        c.queued = network_response("challenge", url, "POST", "XHR", 200)
        c.bodies["challenge"] = MARKUP
        flow = Mock()
        def submit(challenge):
            imp._reset_network()
            c.queued = network_response("accepted", url, "POST", "Document", 200)
            c.bodies["accepted"] = json.dumps({"data": {"pageDefinitionConfig": {"pageData": {"errorList": {"globalErrors": {"E": [{"code": "66002"}]}}}}}})
            provider.feedback.assert_not_called()
            return Solution("solve_Test1", "P1_private")
        flow.submit.side_effect = submit; imp.hcaptcha = flow
        self.assertEqual(s.fpr_error_codes(imp.wait_action("FlexPricerAwardAvailability.action")), ["66002"])
        flow.submit.assert_called_once()
        provider.feedback.assert_called_once_with("solve_Test1", "accepted", "protected_amadeus_json")

    def test_unchanged_widget_does_not_mean_rejection_or_trigger_another_paid_solve(self):
        from imperva import ImpervaBrowser, ImpervaError
        from test_imperva import FakeCDP, network_response
        c, provider = FakeCDP(), Mock()
        imp = ImpervaBrowser(c, Mock(), "/unused", solver=provider, proxy=("proxy", 1, "u", "p"),
                             get_user_agent=lambda: "ua", set_user_agent=Mock())
        c.mint(); imp.bootstrap()
        url = "https://book.flysaa.com/plnext/flysaaAwardDX/FlexPricerAwardAvailability.action"
        c.queued = network_response("challenge", url, "POST", "XHR", 200);c.bodies["challenge"] = MARKUP
        flow = Mock()
        def submit(challenge):
            imp._reset_network()
            c.queued = network_response("again", url, "POST", "Document", 200);c.bodies["again"] = MARKUP
            return Solution("solve_Test1", "P1_private")
        flow.submit.side_effect = submit;imp.hcaptcha = flow
        import time
        imp.widget_since = time.monotonic() - 2
        with self.assertRaises(ImpervaError) as error:
            imp.wait_action("FlexPricerAwardAvailability.action", timeout=0.02)
        self.assertEqual(error.exception.kind, "hcaptcha_unresolved")
        self.assertTrue(error.exception.pause_scan)
        flow.submit.assert_called_once()
        provider.feedback.assert_called_once_with("solve_Test1", "unknown", "protected_response_missing")

    def test_rejected_token_is_reported_and_never_resubmits_form(self):
        cdp, provider = Mock(), Mock()
        provider.solve.return_value = Solution("solve_Test1", "P1_private")
        cdp.js_fetch.return_value = {"status": 403}
        flow = HcaptchaFlow(cdp, provider, ("proxy", 1, "u", "p"), lambda: "ua", Mock(), Mock())
        with self.assertRaises(NoneCapError):
            flow.submit(parse_challenge(MARKUP, "https://book.flysaa.com/Override.action"))
        provider.feedback.assert_called_once_with("solve_Test1", "rejected", "verification_http_403")
        cdp.eval.assert_not_called()


class Routes(unittest.TestCase):
    def flight(self, origin="BKK", destination="NRT", day="2027-01-11"):
        return {"departureTime": day + "T23:55", "segments": [{"originCode": origin, "destinationCode": destination, "departureTime": day + "T23:55"}]}

    def test_default_routes_replace_cairo_with_frankfurt_preserving_order(self):
        self.assertEqual(s.DEFAULT_ROUTES, ["LHR-BOS", "LHR-JFK", "LHR-IAD", "BOS-LHR",
                                           "JFK-LHR", "IAD-LHR", "JFK-FRA", "FRA-JFK"])
        self.assertNotIn("JFK-CAI", s.DEFAULT_ROUTES)
        self.assertNotIn("CAI-JFK", s.DEFAULT_ROUTES)

    def test_tg_bkk_nrt_is_not_lhr_bos(self):
        with self.assertRaises(RouteMismatch) as error:
            validate_flights("LHR", "BOS", date(2027, 1, 11), [self.flight()])
        self.assertEqual(error.exception.returned["origin"], "BKK")
        self.assertEqual(error.exception.returned["destination"], "NRT")

    def test_correct_connecting_itinerary_and_gap_detection(self):
        flight = self.flight("LHR", "FRA")
        flight["segments"].append({"originCode": "FRA", "destinationCode": "BOS", "departureTime": "2027-01-12T01:00"})
        validate_flights("LHR", "BOS", date(2027, 1, 11), [flight])
        flight["segments"][1]["originCode"] = "MUC"
        with self.assertRaises(RouteMismatch) as error:
            validate_flights("LHR", "BOS", date(2027, 1, 11), [flight])
        self.assertEqual(error.exception.reason, "disconnected_segments")

    def test_wrong_trip_flow_echo_is_logged_before_navigation(self):
        browser = Mock()
        browser.trip_flow.return_value = {"params": {"B_LOCATION_1": "BKK", "E_LOCATION_1": "NRT"}}
        with tempfile.TemporaryDirectory() as tmp, patch.object(s, "HOME", tmp), patch.object(s, "log") as logging:
            with self.assertRaises(RouteMismatch):
                sweep.search_date(s, browser, "LHR", "BOS", date(2027, 1, 11))
        browser.imperva.navigate.assert_not_called()
        self.assertIn("trip_flow_context", str(logging.call_args_list))

    def test_echoed_wrong_route_rejected_even_on_empty_result(self):
        response = {"data": {"search": {"B_LOCATION_1": "BKK", "E_LOCATION_1": "TYO"}}}
        with self.assertRaises(RouteMismatch):
            validate_response_context(response, "LHR", "BOS", date(2027, 1, 11), "calendar_fpr_context")
        self.assertFalse(validate_response_context({}, "LHR", "BOS", date(2027, 1, 11), "calendar_fpr_context"))

    def test_mismatch_evidence_is_private_and_requested_returned_are_logged(self):
        with tempfile.TemporaryDirectory() as tmp:
            browser = Mock()
            browser.trip_flow.return_value = {"params": {"ENC": "opaque"}}
            browser.imperva.wait_action.return_value = {"data": {"pageDefinitionConfig": {"pageData": {"business": {"Availability": {"present": True}}}}}}
            with patch.object(s, "HOME", tmp), patch.object(s, "log") as logging, \
                 patch.object(s, "parse_availability", return_value=([self.flight()], None)):
                with self.assertRaises(RouteMismatch):
                    sweep.search_date(s, browser, "LHR", "BOS", date(2027, 1, 11))
            message = str(logging.call_args_list)
            self.assertIn("LHR-BOS", message)
            self.assertIn("BKK", message)
            files = list((Path(tmp) / "route-evidence").glob("*.json"))
            self.assertEqual(len(files), 1)
            self.assertEqual(files[0].stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(files[0].read_text())["returned"]["destination"], "NRT")

    def test_invalid_row_batch_is_not_inserted(self):
        db = s.DB(":memory:")
        rid = db.start_run(["LHR-BOS"], 0)
        row = ("LHR", "BOS", "2027-01-11", "BUSINESS", "I", 35100, 199.7, "USD", 5, "TG642", "TG", 1,
               "2027-01-11T23:55", "2027-01-12T07:40", 345, json.dumps(self.flight()))
        with tempfile.TemporaryDirectory() as tmp, patch.object(s, "HOME", tmp), patch.object(s, "log"), self.assertRaises(RouteMismatch):
            db.add_flights(rid, [row])
        self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM award_flights").fetchone()[0], 0)
        db.close()


class GracefulStops(unittest.TestCase):
    def test_cli_restores_sigint_and_sigterm_handlers_for_background_runs(self):
        import ast
        import signal
        tree = ast.parse(Path(s.__file__).read_text())
        entry = tree.body[-1]
        signals, fake_sys, main = Mock(), Mock(), Mock(return_value=0)
        signals.SIGINT, signals.SIGTERM = signal.SIGINT, signal.SIGTERM
        namespace = {"__name__": "__main__", "signal": signals, "sys": fake_sys, "main": main}
        exec(compile(ast.Module(body=[entry], type_ignores=[]), s.__file__, "exec"), namespace)
        self.assertEqual([call.args[0] for call in signals.signal.call_args_list], [signal.SIGINT, signal.SIGTERM])
        with self.assertRaises(KeyboardInterrupt):
            signals.signal.call_args_list[0].args[1](signal.SIGINT, None)
        main.assert_called_once()


if __name__ == "__main__":
    unittest.main()
