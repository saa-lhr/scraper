"""Offline regressions for failures while replacing a browser between date attempts."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from imperva import ImpervaError
import saa_scrape as s
import sweep

NO_SEATS = ([], [], "SAA FPR code 66002 for this requested date only")


def browser(login_error=None):
    value = Mock()
    if login_error is not None:
        value.ensure_login.side_effect = login_error
    return value


class SweepRecovery(unittest.TestCase):
    def simulate(self, browsers, searches, *, days=1, attempts=2, uses=0, rotation_errors=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "history.db")
            db_type = s.DB
            args = SimpleNamespace(routes="LHR-JFK", days=days, limit_dates=0, proxy=0,
                                   cooldown=0, uses_per_proxy=uses, attempts=attempts, pace=0)
            with patch.object(s, "DB", side_effect=lambda: db_type(path)), \
                 patch.object(s, "PROXIES", [("p0", 1, "u", "p"), ("p1", 1, "u", "p"), ("p2", 1, "u", "p")]), \
                 patch.object(s, "SAABrowser", side_effect=browsers) as start, \
                 patch.object(s, "log") as logging, \
                 patch.object(sweep, "search_date", side_effect=searches) as search:
                if rotation_errors is None:
                    code = sweep.run_sweep(s, args)
                else:
                    pm = Mock(current=0, max_uses=0, uses=[0, 0, 0])
                    pm.next_proxy.side_effect = rotation_errors
                    with patch.object(s, "ProxyManager", return_value=pm):
                        code = sweep.run_sweep(s, args)
            db = db_type(path)
            run = db.conn.execute("SELECT status, anchors_ok, anchors_failed, finished_at FROM scrape_runs").fetchone()
            latest = db.conn.execute("""SELECT departure_date, cabin, status FROM search_observations
                WHERE id IN (SELECT MAX(id) FROM search_observations
                             GROUP BY origin,destination,departure_date,cabin)
                ORDER BY departure_date,cabin""").fetchall()
            db.close()
            return code, run, latest, start, search, logging

    def test_reported_hcaptcha_then_reopen_empty_response_does_not_abort_run(self):
        first, failed, recovered = browser(), browser(RuntimeError("navigation failed: net::ERR_EMPTY_RESPONSE")), browser()
        code, run, latest, start, search, logging = self.simulate(
            [first, failed, recovered], [ImpervaError("hcaptcha", 200), NO_SEATS])
        self.assertEqual((code, run[:3]), (1, ("partial", 1, 1)))
        self.assertIsNotNone(run[3])
        self.assertEqual([row[2] for row in latest], ["error", "error", "no_seats", "no_seats"])
        self.assertEqual(start.call_count, 3)
        self.assertEqual(search.call_count, 2)
        self.assertNotEqual(search.call_args_list[0].args[-1], search.call_args_list[1].args[-1])
        failed.close.assert_called_once()
        recovered.close.assert_called_once()
        self.assertFalse(any("Run aborted" in str(call) for call in logging.call_args_list))

    def test_constructor_failure_is_contained_and_later_date_is_processed(self):
        code, run, latest, start, search, _ = self.simulate(
            [browser(), RuntimeError("Chrome CDP did not come up"), browser()],
            [ImpervaError("hcaptcha", 200), NO_SEATS])
        self.assertEqual((code, run[:3]), (1, ("partial", 1, 1)))
        self.assertEqual(start.call_count, 3)
        self.assertEqual(search.call_count, 2)
        self.assertEqual([row[2] for row in latest], ["error", "error", "no_seats", "no_seats"])

    def test_reopen_failure_consumes_attempt_and_can_recover_same_date(self):
        code, run, latest, start, search, logging = self.simulate(
            [browser(), browser(TimeoutError("navigation timeout")), browser()],
            [ImpervaError("hcaptcha", 200), NO_SEATS], days=0, attempts=3)
        self.assertEqual((code, run[:3]), (0, ("ok", 1, 0)))
        self.assertEqual(start.call_count, 3)
        self.assertEqual(search.call_count, 2)
        self.assertEqual(search.call_args_list[0].args[-1], search.call_args_list[1].args[-1])
        self.assertEqual([row[2] for row in latest], ["no_seats", "no_seats"])
        self.assertTrue(any("(2/3)" in str(call) and "navigation timeout" in str(call) for call in logging.call_args_list))

    def test_repeated_reopen_failures_are_bounded_and_never_empty_inventory(self):
        code, run, latest, start, search, logging = self.simulate(
            [browser(), browser(RuntimeError("empty response")),
             browser(RuntimeError("empty response")), browser(RuntimeError("empty response"))],
            [ImpervaError("hcaptcha", 200)])
        self.assertEqual((code, run[:3]), (1, ("partial", 0, 2)))
        self.assertEqual(start.call_count, 4)
        self.assertEqual(search.call_count, 1)
        self.assertTrue(all(row[2] == "error" for row in latest))
        self.assertFalse(any("Run aborted" in str(call) for call in logging.call_args_list))

    def test_proxy_selection_or_wait_hook_failure_is_inside_attempt_guard(self):
        code, run, latest, start, search, _ = self.simulate(
            [browser(), browser()], [ImpervaError("hcaptcha", 200), NO_SEATS],
            rotation_errors=[RuntimeError("navigation failed during cooldown refresh"), 2])
        self.assertEqual((code, run[:3]), (1, ("partial", 1, 1)))
        self.assertEqual(start.call_count, 2)
        self.assertEqual(search.call_count, 2)
        self.assertEqual([row[2] for row in latest], ["error", "error", "no_seats", "no_seats"])

    def test_proactive_rotation_failures_do_not_abort_later_dates(self):
        code, run, latest, start, search, _ = self.simulate(
            [browser(), browser(RuntimeError("navigation failed")),
             browser(RuntimeError("navigation failed")), browser()],
            [NO_SEATS, NO_SEATS], days=2, uses=1)
        self.assertEqual((code, run[:3]), (1, ("partial", 2, 1)))
        self.assertEqual(start.call_count, 4)
        self.assertEqual(search.call_count, 2)
        self.assertEqual([row[2] for row in latest], ["no_seats", "no_seats", "error", "error", "no_seats", "no_seats"])

    def test_initial_login_still_fails_fast_without_otp_retry_storm(self):
        code, run, latest, start, search, _ = self.simulate(
            [browser(RuntimeError("password login failed"))], [])
        self.assertEqual((code, run[:3]), (1, ("error", 0, 0)))
        start.assert_called_once()
        search.assert_not_called()
        self.assertTrue(all(row[2] == "pending" for row in latest))

    def test_keyboard_interrupt_during_reopen_is_not_swallowed(self):
        code, run, latest, start, search, _ = self.simulate(
            [browser(), browser(KeyboardInterrupt())], [ImpervaError("hcaptcha", 200)])
        self.assertEqual((code, run[0]), (1, "interrupted"))
        self.assertEqual(start.call_count, 2)
        self.assertEqual(search.call_count, 1)
        self.assertTrue(all(row[2] == "pending" for row in latest))


if __name__ == "__main__":
    unittest.main()
