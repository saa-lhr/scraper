"""Session-preserving retries; a failed CAPTCHA pauses rather than skips/rotates."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from imperva import ImpervaError
import saa_scrape as s
import sweep

NO_SEATS = ([], [], "SAA FPR code 66002 for this requested date only")


def browser(login_error=None, alive=True):
    value = Mock()
    value.is_alive.return_value = alive
    value.imperva.pending_captcha = None
    if login_error is not None:
        value.ensure_login.side_effect = login_error
    return value


class SweepRecovery(unittest.TestCase):
    def simulate(self, browsers, searches, *, days=1, attempts=2, uses=0):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "history.db")
            db_type = s.DB
            args = SimpleNamespace(routes="LHR-JFK", days=days, limit_dates=0, proxy=0,
                                   cooldown=0, uses_per_proxy=uses, attempts=attempts, pace=0)
            with patch.object(s, "HOME", tmp), patch.object(s, "DB", side_effect=lambda: db_type(path)), \
                 patch.object(s, "PROXIES", [("p0", 1, "u", "p"), ("p1", 1, "u", "p")]), \
                 patch.object(s, "SAABrowser", side_effect=browsers) as start, \
                 patch.object(s.ProxyManager, "next_proxy", side_effect=AssertionError("Must not rotate")), \
                 patch.object(s.ProxyManager, "mark_blocked", side_effect=AssertionError("Must not rotate")), \
                 patch.object(s, "log") as logging, \
                 patch.object(sweep, "search_date", side_effect=searches) as search:
                code = sweep.run_sweep(s, args)
            db = db_type(path)
            run = db.conn.execute("SELECT status, anchors_ok, anchors_failed, finished_at FROM scrape_runs").fetchone()
            latest = db.conn.execute("""SELECT departure_date, cabin, status FROM search_observations
                WHERE id IN (SELECT MAX(id) FROM search_observations
                             GROUP BY origin,destination,departure_date,cabin)
                ORDER BY departure_date,cabin""").fetchall()
            db.close()
            return code, run, latest, start, search, logging

    def test_tripflow_400_keeps_paid_session_for_retry_and_later_date(self):
        warm = browser()
        code, run, latest, start, search, _ = self.simulate(
            [warm], [RuntimeError("tripFlow failed (HTTP 400); no usable deeplink"), NO_SEATS, NO_SEATS])
        self.assertEqual((code, run[:3]), (0, ("ok", 2, 0)))
        start.assert_called_once()
        self.assertTrue(all(call.args[1] is warm for call in search.call_args_list))
        warm.imperva.clear_cookie.assert_not_called()
        warm.close.assert_called_once()  # Normal process exit only.
        self.assertTrue(all(row[2] == "no_seats" for row in latest))

    def test_network_failure_with_healthy_cdp_retries_same_browser(self):
        warm = browser()
        code, run, _, start, search, _ = self.simulate(
            [warm], [ImpervaError("transport"), NO_SEATS], days=0)
        self.assertEqual((code, run[:3]), (0, ("ok", 1, 0)))
        self.assertEqual(search.call_count, 2)
        start.assert_called_once()
        warm.close.assert_called_once()

    def test_failed_date_is_error_not_no_seats_and_next_date_keeps_session(self):
        warm = browser()
        code, run, latest, start, _, _ = self.simulate(
            [warm], [RuntimeError("bad tripFlow"), RuntimeError("bad tripFlow"), NO_SEATS])
        self.assertEqual((code, run[:3]), (1, ("partial", 1, 1)))
        self.assertEqual([row[2] for row in latest], ["error", "error", "no_seats", "no_seats"])
        start.assert_called_once()

    def test_unresolved_hcaptcha_pauses_current_date_without_skipping_or_rotating(self):
        for kind in ("hcaptcha", "hcaptcha_solver_failed", "hcaptcha_unresolved", "hcaptcha_rejected", "iframe_unresolved"):
            with self.subTest(kind=kind):
                warm = browser()
                code, run, latest, start, search, logging = self.simulate([warm], [ImpervaError(kind, 200)])
                self.assertEqual((code, run[:3]), (1, ("blocked", 0, 1)))
                self.assertEqual([row[2] for row in latest], ["error", "error", "pending", "pending"])
                start.assert_called_once(); search.assert_called_once()
                self.assertIsNotNone(run[3])
                self.assertFalse(any("Run aborted" in str(call) for call in logging.call_args_list))

    def test_dead_chrome_reopens_same_proxy_within_guarded_attempt(self):
        dead, replacement = browser(alive=False), browser()
        code, run, _, start, search, _ = self.simulate(
            [dead, replacement], [ImpervaError("transport"), NO_SEATS], days=0)
        self.assertEqual((code, run[:3]), (0, ("ok", 1, 0)))
        self.assertEqual(start.call_count, 2)
        self.assertEqual(start.call_args_list[0].kwargs["proxy"], start.call_args_list[1].kwargs["proxy"])
        self.assertEqual(search.call_args_list[0].args[-1], search.call_args_list[1].args[-1])
        dead.close.assert_called_once(); replacement.close.assert_called_once()

    def test_reported_reopen_empty_response_is_bounded_not_run_abort(self):
        first = browser(alive=False)
        failed = browser(RuntimeError("navigation failed: net::ERR_EMPTY_RESPONSE"), alive=False)
        code, run, latest, start, search, logging = self.simulate(
            [first, failed, browser()], [ImpervaError("transport"), NO_SEATS])
        self.assertEqual((code, run[:3]), (1, ("partial", 1, 1)))
        self.assertEqual(start.call_count, 3); self.assertEqual(search.call_count, 2)
        self.assertEqual([row[2] for row in latest], ["error", "error", "no_seats", "no_seats"])
        failed.close.assert_called_once()
        self.assertFalse(any("Run aborted" in str(call) for call in logging.call_args_list))

    def test_constructor_failure_consumes_attempt_and_later_date_recovers(self):
        code, run, latest, start, search, _ = self.simulate(
            [browser(alive=False), RuntimeError("Chrome CDP did not come up"), browser()],
            [ImpervaError("transport"), NO_SEATS])
        self.assertEqual((code, run[:3]), (1, ("partial", 1, 1)))
        self.assertEqual(start.call_count, 3); self.assertEqual(search.call_count, 2)
        self.assertEqual([row[2] for row in latest], ["error", "error", "no_seats", "no_seats"])

    def test_repeated_reopening_failures_are_bounded_and_never_empty_inventory(self):
        code, run, latest, start, search, _ = self.simulate(
            [browser(alive=False), browser(RuntimeError("empty response"), alive=False),
             RuntimeError("Chrome unavailable"), RuntimeError("Chrome unavailable")], [ImpervaError("transport")])
        self.assertEqual((code, run[:3]), (1, ("partial", 0, 2)))
        self.assertEqual(start.call_count, 4); search.assert_called_once()
        self.assertTrue(all(row[2] == "error" for row in latest))

    def test_proactive_rotation_is_disabled_even_with_old_cli_option(self):
        code, run, _, start, search, _ = self.simulate([browser()], [NO_SEATS] * 3, days=2, uses=1)
        self.assertEqual((code, run[:3]), (0, ("ok", 3, 0)))
        start.assert_called_once(); self.assertEqual(search.call_count, 3)

    def test_low_yield_rotation_occurs_only_after_validated_date_commit(self):
        from types import SimpleNamespace
        a, b = browser(), browser()
        client = SimpleNamespace(before_submit=None)
        def work(module, warm, origin, dest, date):
            index = 0 if warm is a else 1
            client.before_submit((f'p{index}', 1, 'u', 'p'))
            return NO_SEATS
        with patch.object(s, 'NONECAP_CLIENT', client):
            code, run, latest, start, search, _ = self.simulate([a, b], work, days=3)
        self.assertEqual((code, run[:3]), (0, ('ok', 4, 0)))
        self.assertEqual(start.call_count, 2)
        self.assertEqual(start.call_args_list[0].kwargs['proxy'][0], 'p0')
        self.assertEqual(start.call_args_list[1].kwargs['proxy'][0], 'p1')
        self.assertEqual([call.args[1] for call in search.call_args_list], [a, a, a, b])
        self.assertTrue(all(row[2] == 'no_seats' for row in latest))
        self.assertIsNone(client.before_submit)

    def test_rest_request_never_switches_an_unresolved_captcha(self):
        from types import SimpleNamespace
        warm = browser(); client = SimpleNamespace(before_submit=None)
        calls = []
        def work(module, value, origin, dest, date):
            client.before_submit(('p0', 1, 'u', 'p')); calls.append(date)
            if len(calls) == 3: raise ImpervaError('hcaptcha_unresolved', 200)
            return NO_SEATS
        with patch.object(s, 'NONECAP_CLIENT', client):
            code, run, latest, start, _, _ = self.simulate([warm], work, days=3)
        self.assertEqual((code, run[:3]), (1, ('blocked', 2, 1)))
        start.assert_called_once()
        self.assertEqual([r[2] for r in latest], ['no_seats']*4 + ['error']*2 + ['pending']*2)
        self.assertIsNone(client.before_submit)

    def test_auth_failure_stops_at_one_date_instead_of_walking_manifest(self):
        from auth_state import AuthenticationError
        code,run,latest,start,search,_=self.simulate([browser()],[AuthenticationError('Refresh unresolved (HTTP 400)',400)],days=2)
        self.assertEqual((code,run[:3]),(1,('blocked',0,1)))
        start.assert_called_once();search.assert_called_once()
        self.assertEqual([r[2] for r in latest],['error']*2+['pending']*4)

    def test_hour_allowance_wait_resumes_same_date_without_retry_penalty(self):
        code,run,latest,start,search,_=self.simulate([browser()],[ImpervaError('solve_rate_wait',retry_after=0),NO_SEATS],days=0,attempts=1)
        self.assertEqual((code,run[:3]),(0,('ok',1,0)))
        start.assert_called_once();self.assertEqual(search.call_count,2)
        self.assertEqual(search.call_args_list[0].args[-1],search.call_args_list[1].args[-1])
        self.assertTrue(all(r[2]=='no_seats' for r in latest))

    def test_initial_login_still_fails_fast_without_otp_retry_storm(self):
        code, run, latest, start, search, _ = self.simulate([browser(RuntimeError("password login failed"))], [])
        self.assertEqual((code, run[:3]), (1, ("error", 0, 0)))
        start.assert_called_once(); search.assert_not_called()
        self.assertTrue(all(row[2] == "pending" for row in latest))

    def test_keyboard_interrupt_during_reopen_is_not_swallowed(self):
        code, run, latest, start, search, _ = self.simulate(
            [browser(alive=False), browser(KeyboardInterrupt())], [ImpervaError("transport")])
        self.assertEqual((code, run[0]), (1, "interrupted"))
        self.assertEqual(start.call_count, 2); search.assert_called_once()
        self.assertTrue(all(row[2] == "pending" for row in latest))


if __name__ == "__main__":
    unittest.main()
