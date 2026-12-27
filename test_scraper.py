from datetime import date, datetime, timezone
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import saa_scrape as s
from cdp import CDP
import sweep
from auth_state import AuthenticationError


def page(business=None, errors=()):
    return {"data": {"pageDefinitionConfig": {"pageData": {
        "business": business or {}, "errorList": {"globalErrors": {"E": list(errors)}}}}}}


def response(status=200, success=True, access="new-access", refresh="new-refresh"):
    return {"status": status, "json": {"success": success},
            "headers": {k: v for k, v in (("ps-token", access), ("ps-refreshtoken", refresh)) if v}, "body": ""}


class Sessions(unittest.TestCase):
    def setUp(self):
        self.logging = patch.object(s, "log")
        self.logging.start()
        self.addCleanup(self.logging.stop)

    def browser(self):
        b = s.SAABrowser.__new__(s.SAABrowser)
        b.state = {"ps_token": "old-access", "refresh_token": "old-refresh", "issued_at": 0}
        b.cdp = Mock()
        b.set_linux_ua = Mock()
        b.set_mac_ua = Mock()
        b._save_state = Mock()
        b._load_profile = Mock()
        b.full_login = Mock(return_value=True)
        b.light_login = Mock(return_value={})
        b.myvoyager_api = Mock(return_value=response())
        return b

    def test_pair_saved_before_profile_and_chain_is_not_capped(self):
        b = self.browser()
        sequence = []
        b._save_state.side_effect = lambda: sequence.append(("save", b.state["refresh_token"]))
        b._load_profile.side_effect = lambda tok: sequence.append(("profile", tok))
        for i in range(25):
            old = b.state["refresh_token"]
            b.myvoyager_api.return_value = response(access=f"access-{i}", refresh=f"refresh-{i}")
            b.ensure_login(force_refresh=True)
            self.assertEqual(b.myvoyager_api.call_args.kwargs["headers"]["refreshtoken"], old)
        self.assertEqual(b.state["refreshes"], 25)
        self.assertEqual(sequence[:2], [("save", "refresh-0"), ("profile", "access-0")])
        b.full_login.assert_not_called()

    def test_fresh_token_is_validated_without_refresh_or_otp(self):
        b = self.browser()
        b.state["issued_at"] = time.time()
        b.ensure_login()
        b.myvoyager_api.assert_not_called()
        b._load_profile.assert_called_once_with("old-access")
        b.full_login.assert_not_called()

    def test_partial_pair_is_invalidated(self):
        b = self.browser()
        b.myvoyager_api.return_value = response(refresh=None)
        with self.assertRaisesRegex(RuntimeError, "incomplete rotated pair"):
            b.ensure_login()
        self.assertNotIn("refresh_token", b.state)
        b.full_login.assert_not_called()

    def test_transport_block_does_not_claim_authentication_rejection(self):
        b = self.browser()
        b.myvoyager_api.return_value = {"status": 403, "json": {}, "headers": {}, "body": "challenge"}
        with self.assertRaisesRegex(RuntimeError, "unresolved"):
            b.ensure_login()
        self.assertEqual(b.state["refresh_token"], "old-refresh")
        b.full_login.assert_not_called()

    def test_keeper_refusal_does_not_send_otp(self):
        b = self.browser()
        b.myvoyager_api.return_value = response(status=401, success=False)
        with self.assertRaisesRegex(RuntimeError, "No renewable session"):
            b.ensure_login(allow_full_login=False)
        self.assertNotIn("ps_token", b.state)
        b.full_login.assert_not_called()

    def test_refresh_400_is_typed_keeps_pair_and_restores_booking_ua(self):
        b=self.browser();b.myvoyager_api.return_value={'status':400,'json':{},'headers':{},'body':'HTML gateway error'}
        with self.assertRaises(AuthenticationError):b.ensure_login()
        self.assertEqual(b.state['refresh_token'],'old-refresh')
        b.full_login.assert_not_called();b.set_mac_ua.assert_called_once()

    def test_profile_401_has_one_bounded_refresh_recovery(self):
        b=self.browser();b.state['issued_at']=time.time()
        b._load_profile.side_effect=[AuthenticationError('expired access',401),None]
        b.ensure_login()
        b.myvoyager_api.assert_called_once();self.assertEqual(b._load_profile.call_count,2)
        b.full_login.assert_not_called()

    def test_authenticated_member_fetch_omits_ambient_booking_cookies(self):
        b=self.browser();b.myvoyager_api=s.SAABrowser.myvoyager_api.__get__(b)
        b.cdp.js_fetch.return_value=response()
        b.myvoyager_api('authservice/auth/refresh',headers={'authorization':'Bearer dummy'})
        self.assertEqual(b.cdp.js_fetch.call_args.kwargs['credentials'],'omit')
        b.cdp.call.assert_not_called()  # No cookie deletion or mutation.

    def test_refresh_401_retires_pair_and_invokes_only_one_login(self):
        b=self.browser();b.myvoyager_api.return_value=response(status=401,success=False)
        b.ensure_login()
        b.full_login.assert_called_once();self.assertNotIn('refresh_token',b.state)
        b.set_mac_ua.assert_called_once()

    def test_trip_flow_second_401_is_terminal_not_recursion(self):
        b = self.browser()
        b.state["issued_at"] = time.time()
        b.ensure_login = Mock()
        b.myvoyager_api.return_value = response(status=401, success=False)
        with self.assertRaisesRegex(RuntimeError, "tripFlow failed"):
            b.trip_flow("LHR", "JFK", date(2027, 3, 17))
        self.assertEqual(b.myvoyager_api.call_count, 2)
        b.ensure_login.assert_called_once_with(force_refresh=True)


class Parsing(unittest.TestCase):
    def test_missing_business_is_not_no_availability(self):
        flights, error = s.parse_availability({})
        self.assertEqual(flights, [])
        self.assertIsNotNone(error)

    def test_only_unambiguous_no_seats_is_empty(self):
        negative = page(errors=[{"code": "66002", "message": "No seats available"}])
        self.assertEqual(s.parse_availability(negative), ([], None))
        negative["data"]["pageDefinitionConfig"]["pageData"]["errorList"]["globalErrors"]["E"].append(
            {"code": "10035", "message": "Date rejected"})
        self.assertIsNotNone(s.parse_availability(negative)[1])

    def test_error_with_null_message_is_not_empty_inventory(self):
        flights, error = s.parse_availability(page(errors=[{"code": "10035", "message": None}]))
        self.assertEqual(flights, [])
        self.assertTrue(error)

    def test_http_failures_and_wrong_json_types_are_blocked(self):
        for status in (0, 401, 403, 429, 500):
            self.assertTrue(s.is_blocked_page({"_status": status}))
        self.assertTrue(s.is_blocked_page([]))
        self.assertFalse(s.is_blocked_page({"_status": 200}))

    def test_dispatcher_gets_exact_requested_date(self):
        fpr = page({"CalendarMatrix": {"prevDMin": {"B_DATE_1": "202612300000", "GATEWAY_INTERNAL_ACTION": "x"}}})
        params = s.dispatcher_params(fpr, "2027-12-26")
        self.assertEqual(params["B_DATE_1"], "202712260000")
        self.assertNotIn("GATEWAY_INTERNAL_ACTION", params)

    def test_both_cabins_keep_independent_segment_metadata_and_prices(self):
        segment = {"airline": {"code": "UA"}, "beginLocation": {"locationCode": "LHR"},
                   "endLocation": {"locationCode": "JFK"}, "beginDate": "Jan 01 2027 10:00:00 AM",
                   "endDate": "Jan 01 2027 03:00:00 PM", "flightNumber": "1", "segmentTime": 18000000}
        availability = {"proposedBounds": [{"proposedFlightsGroup": [
            {"proposedBoundId": "f0", "segments": [segment]}]}],
            "recommendationList": [{"bounds": [{"boundAmount": {"milesCost": miles, "totalAmount": 100}}]}
                                   for miles in (60000, 80000)],
            "matrix": {"rows": {"0": {"listCells": [
                {"recommendationsIndex": [i], "flights": [{"flightId": "f0", "rbd": rbd, "numberOfSeatsLeft": 1}]}
                for i, rbd in enumerate(("X", "I"))]}}}}
        flights, error = s.parse_availability(page({"Availability": availability}))
        self.assertIsNone(error)
        self.assertEqual([(f["cabin"], f["miles"]) for f in flights], [("ECONOMY", 60000), ("BUSINESS", 80000)])
        self.assertEqual([f["segments"][0]["bookingCode"] for f in flights], ["X", "I"])

    def test_fpr_66002_applies_only_to_requested_date(self):
        browser = Mock()
        browser.trip_flow.return_value = {"params": {"ENC": "test"}}
        browser.imperva.wait_action.return_value = page(errors=[{"code": "66002"}])
        flights, cells, _ = sweep.search_date(s, browser, "LHR", "JFK", date(2027, 1, 2))
        self.assertEqual((flights, cells), ([], []))


class Coverage(unittest.TestCase):
    def test_full_inclusive_year_has_no_gaps_or_358_day_cap(self):
        dates = sweep.requested_dates(date(2026, 12, 26), 365)
        self.assertEqual(len(dates), 366)
        self.assertEqual(dates[0], date(2026, 12, 26))
        self.assertEqual(dates[-1], date(2027, 12, 26))
        self.assertTrue(all((b - a).days == 1 for a, b in zip(dates, dates[1:])))
        self.assertEqual(sweep.requested_dates(date(2026, 12, 26), 0), [date(2026, 12, 26)])
        with self.assertRaises(ValueError):
            sweep.requested_dates(date.today(), 366)

    def run_fake(self, days, limit, fail):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "history.db")
            args = SimpleNamespace(routes="LHR-JFK", days=days, limit_dates=limit, proxy=0,
                                   cooldown=0, uses_per_proxy=8, attempts=1, pace=0)
            original_db = s.DB
            with patch.object(s, "HOME", tmp), patch.object(s, "DB", side_effect=lambda: original_db(path)), \
                 patch.object(s, "SAABrowser"), patch.object(s, "PROXIES", [("x", 1, "u", "p")]), \
                 patch.object(s, "log"), patch.object(sweep, "search_date") as search:
                if fail:
                    search.side_effect = RuntimeError("Challenge unresolved")
                else:
                    search.return_value = ([], [], "SAA FPR code 66002 for this requested date only")
                result = sweep.run_sweep(s, args)
            db = original_db(path)
            run = db.conn.execute("SELECT status FROM scrape_runs").fetchone()[0]
            rows = db.conn.execute("SELECT departure_date, cabin, status FROM search_observations").fetchall()
            db.close()
            return result, run, rows

    def test_limit_is_partial_and_all_remaining_dates_are_pending(self):
        result, run, rows = self.run_fake(365, 1, False)
        self.assertEqual((result, run), (1, "partial"))
        self.assertEqual(sum(r[2] == "pending" for r in rows), 366 * 2)
        self.assertEqual(sum(r[2] == "no_seats" for r in rows), 2)
        self.assertEqual(max(r[0] for r in rows), sweep.requested_dates(datetime.now(timezone.utc).date(), 365)[-1].isoformat())

    def test_challenge_errors_are_not_empty_and_run_is_not_ok(self):
        result, run, rows = self.run_fake(1, 0, True)
        self.assertEqual((result, run), (1, "partial"))
        self.assertEqual(sum(r[2] == "error" for r in rows), 4)
        self.assertFalse(any(r[2] == "no_seats" for r in rows))

    def test_complete_run_can_have_verified_no_seats(self):
        result, run, rows = self.run_fake(1, 0, False)
        self.assertEqual((result, run), (0, "ok"))
        self.assertEqual(sum(r[2] == "no_seats" for r in rows), 4)

    def test_resume_retains_verified_dates_and_retries_errors_without_new_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "history.db")
            original_db = s.DB
            db = original_db(path)
            run_id = db.start_run(["LHR-JFK"], 1)
            days = sweep.requested_dates(datetime.now(timezone.utc).date(), 1)
            for day in days:
                db.observe(run_id, "LHR", "JFK", day.isoformat(), "pending")
            db.observe(run_id, "LHR", "JFK", days[0].isoformat(), "complete", "prior verified response")
            db.observe(run_id, "LHR", "JFK", days[1].isoformat(), "error", "prior failure")
            db.finish_run(run_id, "interrupted")
            before = db.conn.execute("SELECT COUNT(*) FROM search_observations WHERE departure_date=?", (days[0].isoformat(),)).fetchone()[0]
            db.close()
            args = SimpleNamespace(routes=None, days=365, limit_dates=0, proxy=0, cooldown=0,
                                   uses_per_proxy=0, attempts=1, pace=0, resume_run=run_id)
            with patch.object(s, "HOME", tmp), patch.object(s, "DB", side_effect=lambda: original_db(path)), patch.object(s, "SAABrowser"), \
                 patch.object(s, "PROXIES", [("x", 1, "u", "p")]), patch.object(s, "log"), \
                 patch.object(sweep, "search_date", return_value=([], [], "SAA FPR code 66002")) as search:
                self.assertEqual(sweep.run_sweep(s, args), 0)
            self.assertEqual(search.call_count, 1)
            self.assertEqual(search.call_args.args[-1], days[1])
            db = original_db(path)
            self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM scrape_runs").fetchone()[0], 1)
            self.assertEqual(db.conn.execute("SELECT status FROM scrape_runs").fetchone()[0], "ok")
            self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM search_observations WHERE departure_date=?", (days[0].isoformat(),)).fetchone()[0], before)
            db.close()

    def test_offer_snapshots_are_preserved_across_runs(self):
        db = s.DB(":memory:")
        run1 = db.start_run(["LHR-JFK"], 0)
        run2 = db.start_run(["LHR-JFK"], 0)
        row = ("LHR", "JFK", "2027-01-01", "BUSINESS", "I", 60000, 100.0, "USD", 1,
               "UA1", "UA", 1, "2027-01-01T10:00", "2027-01-01T15:00", 300, json.dumps({"departureTime": "2027-01-01T10:00", "segments": [
                   {"originCode": "LHR", "destinationCode": "JFK", "departureTime": "2027-01-01T10:00"}]}))
        self.assertEqual(db.add_flights(run1, [row]), 1)
        self.assertEqual(db.add_flights(run1, [row]), 0)
        self.assertEqual(db.add_flights(run2, [row]), 1)
        self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM award_flights").fetchone()[0], 2)
        db.close()


class ChallengeInput(unittest.TestCase):
    def test_closed_shadow_dom_checkbox_uses_scaled_browser_input(self):
        c = CDP.__new__(CDP)
        frame = {"nodeId": 2, "nodeName": "IFRAME", "attributes": ["src", "https://challenges.cloudflare.com/widget"]}
        checkbox = {"nodeId": 3, "nodeName": "INPUT", "attributes": ["type", "checkbox"]}
        def call(method, params=None, timeout=120, session_id=None):
            if method == "DOM.getDocument":
                child = checkbox if session_id else frame
                return {"root": {"nodeName": "DIV", "shadowRoots": [{"children": [child]}]}}
            if method == "Target.getTargets":
                return {"targetInfos": [{"type": "iframe", "targetId": "widget", "url": "https://challenges.cloudflare.com/widget"}]}
            if method == "Target.attachToTarget":
                return {"sessionId": "child"}
            if method == "DOM.getBoxModel":
                return {"model": {"content": [10, 20, 30, 20, 30, 40, 10, 40] if session_id else [100, 200, 250, 200, 250, 232.5, 100, 232.5]}}
            if method == "Runtime.evaluate":
                return {"result": {"value": [300, 65]}}
            return {}
        c.call = Mock(side_effect=call)
        with patch("cdp.time.sleep"):
            self.assertTrue(c.click_challenge_checkbox())
        clicks = [args for args in c.call.call_args_list if args.args[0] == "Input.dispatchMouseEvent"]
        self.assertEqual([a.args[1]["type"] for a in clicks], ["mouseMoved", "mousePressed", "mouseReleased"])
        self.assertEqual((clicks[-1].args[1]["x"], clicks[-1].args[1]["y"]), (110, 215))


if __name__ == "__main__":
    unittest.main()
