"""Offline spending/rotation/renewal contracts: never purchase test evidence."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from nonecap import NoneCapClient, NoneCapError
from proxy_health import HealthPolicy, Settings
from imperva import ImpervaBrowser, BOOTSTRAP_URL, sensor_url
from test_frames import FramesCDP, response, UA

PROXIES = [(f'p{i}', 80, 'user', 'password') for i in range(3)]


class Health(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'proxy-health.json'
        self.now = 10000
        self.log = Mock()
        self.p = HealthPolicy(PROXIES, self.path, log=self.log, clock=lambda: self.now)
        self.p.start()

    def paid(self):
        self.p.before_submit(PROXIES[self.p.current])
        self.now += 1

    def dates(self, count):
        for _ in range(count):
            self.p.complete(); self.now += 5

    def poor_twice(self):
        self.paid(); self.dates(5)
        self.paid(); self.dates(5)
        self.paid()

    def test_defaults_separate_five_date_grants_from_healthy_intervals(self):
        self.assertEqual((self.p.settings.min_dates, self.p.settings.short_grants,
                          self.p.settings.cooldown_seconds, self.p.settings.global_short_grants), (20, 2, 1800, 0))

    def test_never_switches_on_paid_submission_or_unresolved_challenge(self):
        self.poor_twice()
        self.assertTrue(self.p.rest_pending)
        self.assertEqual(self.p.current, 0)
        self.assertEqual(self.p.state['proxies'][self.p.keys[0]]['cool_until'], 0)

    def test_switches_only_after_completed_search_and_cools_previous(self):
        self.poor_twice()
        selected = self.p.complete()
        self.assertEqual(selected, 1)
        self.assertEqual(self.p.current, 1)
        old = self.p.state['proxies'][self.p.keys[0]]
        self.assertEqual(old['completed'], 11)
        self.assertEqual(old['cool_until'], self.now + 1800)
        self.assertTrue(old['episode'])  # Retains latest paid-clearance accounting.

    def test_healthy_paid_clearance_stays_on_current_proxy(self):
        self.paid(); self.dates(174); self.paid(); self.dates(1)
        self.assertEqual(self.p.current, 0)
        self.assertFalse(self.p.rest_pending)
        self.assertEqual(self.p.state['short_events'], [])

    def test_healthy_interval_resets_short_streak(self):
        self.paid(); self.dates(5); self.paid(); self.dates(30); self.paid()
        r = self.p.state['proxies'][self.p.keys[0]]
        self.assertEqual(r['short_streak'], 0)
        self.assertFalse(self.p.rest_pending)

    def test_idle_expiry_is_not_evidence_of_bad_reputation(self):
        self.paid(); self.dates(2); self.now += 3600; self.paid()
        self.assertEqual(self.p.state['short_events'], [])
        self.assertFalse(self.p.rest_pending)

    def test_global_guard_stops_before_next_paid_reservation(self):
        self.p.settings.global_short_grants = 2
        self.paid(); self.dates(5); self.paid(); self.dates(5)
        attempts = self.p.state['proxies'][self.p.keys[0]]['attempts']
        with self.assertRaisesRegex(NoneCapError, 'clearance_yield_guard'):
            self.paid()
        self.assertEqual(self.p.state['proxies'][self.p.keys[0]]['attempts'], attempts)
        self.assertEqual(self.p.current, 0)

    def test_guard_survives_restart_and_cron_new_budget(self):
        self.p.settings.global_short_grants = 1
        self.paid(); self.dates(5)
        with self.assertRaises(NoneCapError):self.paid()
        restarted = HealthPolicy(PROXIES, self.path, settings=Settings(global_short_grants=1), clock=lambda: self.now)
        with self.assertRaisesRegex(NoneCapError, 'clearance_yield_guard'):restarted.start()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_guard_expires_without_recounting_closed_sample(self):
        self.p.settings.global_short_grants = 1
        self.paid(); self.dates(5)
        with self.assertRaises(NoneCapError):self.paid()
        self.now = self.p.state['guard_until']
        self.p.start(); self.paid()
        self.assertEqual(self.p.state['short_events'], [])

    def test_all_cooling_pauses_instead_of_rotation_loop(self):
        self.p = HealthPolicy(PROXIES[:1], self.path.parent/'single.json', clock=lambda:self.now)
        self.p.start(); self.poor_twice()
        with self.assertRaisesRegex(NoneCapError, 'all_proxies_cooling'):self.p.complete()
        self.assertEqual(self.p.current, 0)
        with self.assertRaisesRegex(NoneCapError, 'all_proxies_cooling'):self.p.start()

    def test_restart_restores_preferred_proxy_and_avoids_cooled_identity(self):
        self.poor_twice(); self.p.complete()
        reloaded = HealthPolicy(PROXIES, self.path, clock=lambda:self.now)
        self.assertEqual(reloaded.start(), 1)
        reordered = HealthPolicy(list(reversed(PROXIES)), self.path, clock=lambda:self.now)
        self.assertEqual(reordered.keys[reordered.start()], self.p.keys[1])

    def test_missing_or_corrupt_guard_state_cannot_silently_reset(self):
        self.path.write_text('{broken')
        with self.assertRaisesRegex(NoneCapError, 'health_state_invalid'):HealthPolicy(PROXIES,self.path)

    def test_state_and_logs_never_include_proxy_passwords(self):
        self.paid(); self.dates(1)
        self.assertNotIn('password',self.path.read_text())
        self.assertNotIn('password',str(self.log.call_args_list))

    def test_unrecognized_proxy_is_rejected_before_counting(self):
        with self.assertRaisesRegex(NoneCapError,'health_proxy_mismatch'):
            self.p.before_submit(('other',80,'user','password'))
        self.assertEqual(self.p.state['proxies'][self.p.keys[0]]['attempts'],0)

    def test_no_provider_http_when_guard_denies_submission(self):
        transport = Mock()
        client = NoneCapClient('dummy', transport=transport, before_submit=Mock(side_effect=NoneCapError('clearance_yield_guard')))
        with self.assertRaisesRegex(NoneCapError,'clearance_yield_guard'):
            client.solve(sitekey='11111111-1111-1111-1111-111111111111',url=BOOTSTRAP_URL,proxy=PROXIES[0],user_agent=UA)
        self.assertEqual(client.submitted,0);transport.assert_not_called()

    def test_process_cap_is_not_raised_or_charged_when_guard_is_installed(self):
        transport, hook = Mock(), Mock()
        client = NoneCapClient('dummy',max_solves=0,transport=transport,before_submit=hook)
        with self.assertRaisesRegex(NoneCapError,'local_solve_budget_exhausted'):
            client.solve(sitekey='11111111-1111-1111-1111-111111111111',url=BOOTSTRAP_URL,proxy=PROXIES[0],user_agent=UA)
        hook.assert_not_called();transport.assert_not_called()

    def test_owner_allowance_disables_legacy_short_grant_stop(self):
        self.p.state['guard_until']=self.now+1800;self.p._save()
        reloaded=HealthPolicy(PROXIES,self.path,clock=lambda:self.now)
        reloaded.start();reloaded.before_submit(PROXIES[reloaded.current])
        self.assertEqual(reloaded.state['guard_until'],0)

    def test_invalid_policy_configuration_rejected(self):
        for cfg in ({'min_dates':0},{'global_short_grants':False},{'unknown':1}):
            with self.assertRaises(ValueError):Settings.from_config(cfg)


class Renewal(unittest.TestCase):
    def controller(self):
        c = FramesCDP()
        imp = ImpervaBrowser(c,Mock(),'/unused',timeout=.05,renewal_timeout=.02)
        c.mint();imp.bootstrap();imp.renew_at=0
        return c,imp

    def test_observed_script_is_executed_and_new_sensor_receipt_verified(self):
        c, imp = self.controller()
        imp.sensor_script_url = 'https://book.flysaa.com/native-sensor?d=book.flysaa.com'
        c.queued = response('backend',BOOTSTRAP_URL,'root',status=400)
        c.bodies['backend']='Bad Request'
        scripts=[]
        def native(js,**kwargs):
            if js=='location.href':return BOOTSTRAP_URL
            scripts.append(js);c.mint('new-token');return True
        c.eval=native
        with patch('imperva.time.sleep'):imp.bootstrap()
        self.assertEqual(imp.token,'new-token')
        self.assertEqual(len(scripts),1)
        self.assertGreater(imp.renew_epoch,time.time())
        self.assertFalse(any(x[0]=='Network.deleteCookies' for x in c.calls))

    def test_unconfirmed_attempt_does_not_advance_provider_deadline(self):
        c, imp = self.controller()
        old_deadline=imp.renew_epoch
        c.queued=response('backend',BOOTSTRAP_URL,'root',status=400);c.bodies['backend']='Bad Request'
        with patch('imperva.time.sleep'):imp.bootstrap()
        self.assertEqual(imp.renew_epoch,old_deadline)
        self.assertGreater(imp.renewal_retry_at,time.monotonic())
        navs=len([x for x in c.calls if x[0]=='navigate'])
        imp.bootstrap()
        self.assertEqual(len([x for x in c.calls if x[0]=='navigate']),navs)
        self.assertTrue(any('NOT confirmed' in str(x) for x in imp.log.call_args_list))

    def test_cold_bootstrap_also_gives_native_sensor_grace_before_paid_widget(self):
        from test_nonecap import MARKUP
        c=FramesCDP();imp=ImpervaBrowser(c,Mock(),'/unused',timeout=.02)
        c.queued=response('cap',BOOTSTRAP_URL,'root');c.bodies['cap']=MARKUP
        imp._protection=Mock(return_value='waiting')
        from imperva import ImpervaError
        with patch('imperva.time.sleep'),self.assertRaises(ImpervaError):imp.bootstrap()
        self.assertFalse(imp._protection.call_args_list[0].kwargs['allow_paid'])

    def test_native_grace_does_not_buy_for_visible_widget(self):
        from test_nonecap import MARKUP
        c, imp = self.controller()
        imp.hcaptcha = Mock()
        imp.widget_since = time.monotonic() - 10
        result = imp._protection({'text': MARKUP, 'url': BOOTSTRAP_URL, 'status': 200}, allow_paid=False)
        self.assertEqual(result,'waiting')
        imp.hcaptcha.submit.assert_not_called()

    def test_native_script_metadata_learned_from_actual_site_markup(self):
        _, imp = self.controller()
        imp._remember_scripts('<script src="/actual-sensor?d=book.flysaa.com"></script>',BOOTSTRAP_URL)
        self.assertEqual(imp.sensor_script_url,'https://book.flysaa.com/actual-sensor?d=book.flysaa.com')

    def test_sensor_script_url_is_strictly_same_origin_not_a_search_action(self):
        for bad in ['http://book.flysaa.com/s','https://evil.test/s','https://book.flysaa.com/Override.action',
                    'https://book.flysaa.com/_Incapsula_Resource','https://u@book.flysaa.com/s']:
            self.assertFalse(sensor_url(bad))

    def test_new_receipt_with_same_token_still_counts_as_real_renewal(self):
        c,imp=self.controller();old=imp.sensor_sequence;c.mint('test-token')
        imp.bootstrap()
        self.assertGreater(imp.sensor_sequence,old)
        self.assertEqual(imp.renewal_retry_at,0)


if __name__=='__main__':unittest.main()
