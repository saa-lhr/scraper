from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from solve_budget import SolveBudget
from nonecap import NoneCapError
from cdp import CDP


class Budgets(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'budget.json'
        self.now=datetime(2026,12,27,12,tzinfo=timezone.utc).timestamp()

    def budget(self,job=24,**kwargs):
        return SolveBudget(self.path,job,clock=lambda:self.now,**kwargs)

    def test_owner_defaults(self):
        b=self.budget();self.assertEqual((b.hourly,b.per_job,b.daily),(16,100,400))

    def test_sixteen_per_rolling_hour_then_wait_not_an_extra_reservation(self):
        b=self.budget()
        for _ in range(16):b.reserve()
        self.assertEqual(b.wait_seconds(),3600)
        with self.assertRaisesRegex(NoneCapError,'hourly_solve_budget_wait'):b.reserve()
        self.assertEqual(b.state['jobs']['24'],16)
        self.now+=3600;b.reserve();self.assertEqual(b.state['jobs']['24'],17)

    def test_hour_limit_is_shared_across_new_job_and_restart(self):
        b=self.budget()
        for _ in range(16):b.reserve()
        later=self.budget(job=25)
        self.assertEqual(later.wait_seconds(),3600)

    def test_one_hundred_is_per_logical_job_not_process_invocation(self):
        b=self.budget(hourly=200)
        for _ in range(100):b.reserve()
        with self.assertRaisesRegex(NoneCapError,'job_solve_budget_exhausted'):self.budget(hourly=200).reserve()
        self.budget(job=25,hourly=200).reserve()

    def test_daily_limit_shared_across_jobs(self):
        for job in range(4):
            b=self.budget(job=job,hourly=1000)
            for _ in range(100):b.reserve()
        with self.assertRaisesRegex(NoneCapError,'daily_solve_budget_exhausted'):self.budget(job=5,hourly=1000).reserve()

    def test_utc_day_reset_does_not_reset_job_allowance(self):
        b=self.budget(per_job=2);b.reserve();b.reserve();self.now+=86400
        with self.assertRaisesRegex(NoneCapError,'job_solve_budget_exhausted'):self.budget(per_job=2).reserve()
        self.budget(job=25).reserve()

    def test_migration_deduplicates_receipts_and_outcomes(self):
        audit=self.path.parent/'events.jsonl'
        records=[{'solve_id':'old1','at':'2026-12-27T11:59:00Z','status':'solved'},
                 {'solve_id':'old1','at':'2026-12-27T11:59:01Z','outcome':'accepted'},
                 {'solve_id':'old2','at':'2026-12-27T12:00:00Z','status':'solved'}]
        audit.write_text('\n'.join(json.dumps(x) for x in records))
        b=self.budget(audit_path=audit,runs=[(23,'2026-12-27T00:00:00Z'),(24,'2026-12-27T12:00:00Z')])
        self.assertEqual(b.state['jobs'],{'23':1,'24':1})
        self.assertEqual(b.state['days']['2026-12-27'],2)
        b.reserve()
        reloaded=self.budget(audit_path=audit)
        self.assertEqual(reloaded.state['jobs']['24'],2)

    def test_corrupt_state_fails_closed(self):
        self.path.write_text('{broken')
        with self.assertRaisesRegex(NoneCapError,'solve_budget_state_invalid'):self.budget()

    def test_reservation_persisted_even_if_provider_outcome_is_ambiguous(self):
        self.budget().reserve()
        self.assertEqual(self.budget().state['jobs']['24'],1)
        self.assertEqual(self.path.stat().st_mode&0o777,0o600)
        self.assertNotIn('token',self.path.read_text())

    def test_cookie_policy_changes_only_selected_fetch(self):
        c=CDP.__new__(CDP);c.eval=Mock(return_value={'status':200,'body':'{}','headers':{}})
        c.js_fetch('https://book.flysaa.com/search',raw=True)
        self.assertIn('credentials: "include"',c.eval.call_args.args[0])
        c.js_fetch('https://myvoyager.flysaa.com/api/authservice/auth/refresh',credentials='omit')
        self.assertIn('credentials: "omit"',c.eval.call_args.args[0])
        with self.assertRaises(ValueError):c.js_fetch('https://example.test',credentials='bad')


if __name__=='__main__':unittest.main()
