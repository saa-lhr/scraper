"""Offline iframe ordering/context and paid-session persistence regressions."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from imperva import BOOTSTRAP_URL, ImpervaBrowser, ImpervaError, classify
from hcaptcha import HcaptchaFlow, parse_challenge
from nonecap import Solution
import session_state
from test_imperva import FakeCDP, network_response
from test_nonecap import MARKUP

FPR = "FlexPricerAwardAvailability.action"
FPR_URL = "https://book.flysaa.com/plnext/flysaaAwardDX/" + FPR
CHILD_URL = "https://book.flysaa.com/_Incapsula_Resource?nonce=synthetic"
WRAPPER = '<html>Request unsuccessful. Incapsula incident ID: fixture<iframe src="/_Incapsula_Resource?nonce=synthetic"></iframe></html>'
EMPTY = {"data": {"pageDefinitionConfig": {"pageData": {"errorList": {"globalErrors": {"E": [{"code": "66002"}]}}}}}}
UA = "Mozilla/5.0 (X11; Linux x86_64) Chrome/154.0.0.0 Safari/537.36"


def response(rid, url, frame, *, status=200, method="GET", kind="Document", body=None):
    events = network_response(rid, url, method, kind, status)
    events[0]["params"].update(frameId=frame, loaderId=frame + "-loader")
    if body is not None:
        events[0]["params"]["request"].update(postData=body, hasPostData=True)
    return events


class FramesCDP(FakeCDP):
    def __init__(self):
        super().__init__()
        self.urls, self.dom = {"root": BOOTSTRAP_URL}, {"root": "<html></html>"}
        self.worlds = {"root": 101, "child": 102, "nested": 103}

    def call(self, method, params=None, **kwargs):
        result = super().call(method, params, **kwargs)
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "root", "url": self.urls["root"]},
                    "childFrames": [{"frame": {"id": fid, "url": url}} for fid, url in self.urls.items() if fid != "root"]}}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": self.worlds[params["frameId"]]}
        if method == "Runtime.evaluate":
            fid = next((fid for fid, ctx in self.worlds.items() if ctx == params.get("contextId")), "child" if kwargs.get("session_id") else "root")
            return {"result": {"value": {"url": self.urls[fid], "html": self.dom[fid]}}}
        if method == "Network.setCookies":
            self.jar.extend(params["cookies"])
        return result


class Frames(unittest.TestCase):
    def controller(self, **kwargs):
        c, provider = FramesCDP(), Mock()
        imp = ImpervaBrowser(c, Mock(), "/unused", solver=provider, proxy=("p", 1, "u", "p"),
                             get_user_agent=lambda: UA, set_user_agent=Mock(), **kwargs)
        c.mint(); imp.bootstrap()
        imp.widget_since = time.monotonic() - 5
        flow = Mock()
        def solved(challenge):
            imp._reset_network()
            c.queued = response("accepted", FPR_URL, "root", method="POST")
            c.bodies["accepted"] = json.dumps(EMPTY)
            return Solution("solve_Fixture", "P1_synthetic")
        flow.submit.side_effect = solved
        imp.hcaptcha = flow
        return c, imp, flow, provider

    def wrapper(self, c, *, status=200):
        c.dom["root"] = WRAPPER
        c.queued += response("outer", BOOTSTRAP_URL, "root", status=status)
        c.bodies["outer"] = WRAPPER

    def child(self, c, fid="child", *, network=True, markup=MARKUP):
        c.urls[fid], c.dom[fid] = CHILD_URL, markup
        if network:
            c.queued += response(fid, CHILD_URL, fid)
            c.bodies[fid] = markup

    def test_parent_and_child_documents_never_overwrite_each_other_in_either_order(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                c, imp, _, _ = self.controller()
                self.wrapper(c); self.child(c)
                if reverse:
                    c.queued = c.queued[3:] + c.queued[:3]
                imp.poll()
                self.assertEqual(len(imp.documents), 2)
                self.assertEqual(imp.document["text"], WRAPPER)
                self.assertEqual(imp.documents[(None, "child")]["text"], MARKUP)

    def test_wrapper_before_child_arrival_waits_then_solves_in_child_context(self):
        c, imp, flow, provider = self.controller(frame_wait=5)
        self.wrapper(c)
        def later(_):
            if "child" not in c.urls:
                self.child(c)
        with patch("imperva.time.sleep", side_effect=later):
            self.assertEqual(imp.wait_action(FPR)["_status"], 200)
        challenge = flow.submit.call_args.args[0]
        self.assertEqual(challenge.context_id, 102)
        self.assertEqual(challenge.page_url, CHILD_URL.split("?")[0])
        self.assertEqual(challenge.form_url, CHILD_URL)
        self.assertEqual(challenge.parent_request["url"], BOOTSTRAP_URL)
        flow.submit.assert_called_once()
        provider.feedback.assert_called_once_with("solve_Fixture", "accepted", "protected_amadeus_json")

    def test_dom_fallback_inspects_child_when_network_document_was_missed(self):
        c, imp, flow, _ = self.controller()
        self.wrapper(c); self.child(c, network=False)
        self.assertEqual(imp.wait_action(FPR)["_status"], 200)
        self.assertEqual(flow.submit.call_args.args[0].context_id, 102)

    def test_nested_book_frame_is_inspected(self):
        c, imp, flow, _ = self.controller()
        self.wrapper(c)
        self.child(c, markup="<html><iframe src='/_Incapsula_Resource?next=1'></iframe></html>")
        self.child(c, "nested", network=False)
        self.assertEqual(imp.wait_action(FPR)["_status"], 200)
        self.assertEqual(flow.submit.call_args.args[0].context_id, 103)

    def test_403_and_429_wrappers_do_not_hide_hcaptcha_in_child(self):
        for status in (403, 429):
            with self.subTest(status=status):
                c, imp, flow, _ = self.controller()
                self.wrapper(c, status=status); self.child(c)
                self.assertEqual(classify(status, WRAPPER), "imperva_block")
                self.assertEqual(imp.wait_action(FPR)["_status"], 200)
                flow.submit.assert_called_once()

    def test_genuine_non_captcha_incident_stops_without_any_paid_solve(self):
        c, imp, flow, provider = self.controller(frame_wait=0)
        self.wrapper(c); self.child(c, markup="<html>Access denied. Incapsula incident ID: no-widget</html>")
        with self.assertRaises(ImpervaError) as caught:
            imp.wait_action(FPR)
        self.assertEqual(caught.exception.kind, "iframe_unresolved")
        self.assertTrue(caught.exception.pause_scan)
        flow.submit.assert_not_called(); provider.solve.assert_not_called()
        self.assertFalse(any(method == "Network.deleteCookies" for method, _ in c.calls))

    def test_oopif_dom_fallback_uses_attached_session(self):
        c, imp, flow, _ = self.controller()
        self.wrapper(c); self.child(c, network=False)
        c.queued.append({"method": "Target.attachedToTarget", "params": {
            "sessionId": "iframe-session", "targetInfo": {"type": "iframe", "targetId": "child", "url": CHILD_URL}}})
        self.assertEqual(imp.wait_action(FPR)["_status"], 200)
        self.assertEqual(flow.submit.call_args.args[0].session_id, "iframe-session")

    def test_forced_bootstrap_does_not_short_circuit_wrapper_on_old_verified_cookie(self):
        c, imp, flow, _ = self.controller(frame_wait=0)
        self.wrapper(c)
        with self.assertRaises(ImpervaError) as caught:
            imp.bootstrap(force=True)
        self.assertEqual(caught.exception.kind, "iframe_unresolved")
        flow.submit.assert_not_called()

    def test_forwarded_opaque_iframe_json_is_correlated_with_original_action(self):
        c, imp, flow, _ = self.controller()
        self.wrapper(c); self.child(c)
        def forwarded(challenge):
            imp._reset_network()
            c.queued = response("forwarded", CHILD_URL, "child", method="POST", body="reese84-resubmit-data=opaque")
            c.bodies["forwarded"] = json.dumps(EMPTY)
            return Solution("solve_Fixture", "P1_synthetic")
        flow.submit.side_effect = forwarded
        self.assertEqual(imp.wait_action(FPR)["_status"], 200)
        flow.submit.assert_called_once()

    def test_dispatcher_json_without_amadeus_schema_does_not_prove_acceptance(self):
        c, imp, _, _ = self.controller()
        with self.assertRaises(ImpervaError):
            imp.check_response({"status": 200, "body": '{"success":true}', "finalUrl": FPR_URL})

    def test_xhr_wrapper_is_rendered_by_reposting_exact_original_search_body(self):
        c, imp, flow, _ = self.controller()
        c.queued = response("xhr", FPR_URL, "root", method="POST", kind="XHR", body="ORIGIN=LHR&DESTINATION=JFK")
        c.bodies["xhr"] = WRAPPER
        def native(script, **kwargs):
            self.assertIn("ORIGIN", script); self.assertIn("JFK", script)
            c.urls["root"], c.dom["root"] = FPR_URL, WRAPPER
            c.queued = response("outer", FPR_URL, "root", method="POST", body="ORIGIN=LHR&DESTINATION=JFK")
            c.bodies["outer"] = WRAPPER
            self.child(c)
            return True
        c.eval = native
        self.assertEqual(imp.wait_action(FPR)["_status"], 200)
        self.assertEqual(flow.submit.call_args.args[0].parent_request["body"], "ORIGIN=LHR&DESTINATION=JFK")
        self.assertEqual(imp.native_replays, 0)  # Submission reset, not another browser.

    def test_outer_wrapper_alone_never_buys_a_speculative_solve(self):
        c, imp, flow, _ = self.controller(frame_wait=0)
        self.wrapper(c)
        with self.assertRaises(ImpervaError):
            imp.wait_action(FPR)
        flow.submit.assert_not_called()

    def test_late_response_without_current_request_is_ignored(self):
        c, imp, _, _ = self.controller()
        c.queued = response("old", FPR_URL, "root", method="POST")[1:]
        c.bodies["old"] = json.dumps(EMPTY)
        imp.poll()
        self.assertNotIn(FPR, imp.actions)

    def test_detached_child_document_cannot_trigger_a_paid_solve(self):
        c, imp, flow, _ = self.controller()
        self.child(c)
        c.queued.append({"method": "Page.frameDetached", "params": {"frameId": "child"}})
        imp.poll()
        self.assertNotIn((None, "child"), imp.documents)
        flow.submit.assert_not_called()

    def test_older_request_finishing_late_does_not_overwrite_newer_action(self):
        c, imp, _, _ = self.controller()
        old = response("old", FPR_URL, "root", method="POST")
        new = response("new", FPR_URL, "root", method="POST")
        c.queued = old[:2] + new + old[2:]
        c.bodies["old"], c.bodies["new"] = "old-wrapper", "new-response"
        imp.poll()
        self.assertEqual(imp.actions[FPR]["text"], "new-response")
        self.assertEqual(imp.document["text"], "new-response")

    def test_loading_finished_bodies_are_processed_in_arrival_order(self):
        c, imp, _, _ = self.controller()
        c.queued = response("one", FPR_URL, "root", method="POST") + response("two", FPR_URL, "root", method="POST")
        c.bodies["one"], c.bodies["two"] = "first", "second"
        imp.poll()
        self.assertEqual(imp.actions[FPR]["text"], "second")

    def test_cookie_installed_after_sensor_response_is_rechecked_without_another_mint(self):
        c = FramesCDP()
        original = c.cookies
        hidden = []
        def delayed(url):
            if c.jar and not hidden:
                hidden.append(True)
                return []
            return original(url)
        c.cookies = delayed
        imp = ImpervaBrowser(c, Mock(), "/unused", timeout=1)
        c.mint()
        imp.bootstrap()
        self.assertTrue(imp.cookie_verified)
        self.assertEqual(len([call for call in c.calls if call[0] == "Network.getResponseBody"]), 1)

    def test_due_hint_performs_real_renewal_without_cookie_deletion(self):
        c, imp, _, _ = self.controller()
        imp.renew_at = 0
        before = len([call for call in c.calls if call[0] == "navigate"])
        c.mint("renewed")
        imp.bootstrap()
        self.assertEqual(len([call for call in c.calls if call[0] == "navigate"]), before + 1)
        self.assertEqual(imp.token, "renewed")
        self.assertTrue(imp.cookie_verified)
        self.assertFalse(any(method == "Network.deleteCookies" for method, _ in c.calls))

    def test_child_verification_and_post_are_executed_in_that_context(self):
        c, provider = Mock(), Mock()
        provider.solve.return_value = Solution("solve_Fixture", "P1_synthetic", user_agent=UA)
        c.js_fetch.return_value = {"status": 200}
        challenge = parse_challenge(MARKUP, CHILD_URL, parent_url=BOOTSTRAP_URL)
        challenge.context_id, challenge.session_id = 77, "iframe-session"
        HcaptchaFlow(c, provider, ("p", 1, "u", "p"), lambda: UA, Mock(), Mock()).submit(challenge)
        self.assertEqual(c.js_fetch.call_args.kwargs["context_id"], 77)
        self.assertEqual(c.js_fetch.call_args.kwargs["session_id"], "iframe-session")
        self.assertEqual(c.eval.call_args.kwargs, {"context_id": 77, "session_id": "iframe-session"})

    def test_iframe_reload_reposts_original_parent_body_without_reusing_p1(self):
        c, provider = Mock(), Mock()
        provider.solve.return_value = Solution("solve_Fixture", "P1_synthetic")
        c.js_fetch.return_value = {"status": 200}
        html = MARKUP[MARKUP.index('<script>'):].replace('};</script>', 'window.parent.location.reload(true);};</script>')
        challenge = parse_challenge(html, CHILD_URL, parent_url=FPR_URL)
        challenge.parent_request = {"url": FPR_URL, "method": "POST", "body": "ORIGIN=LHR&DESTINATION=JFK"}
        HcaptchaFlow(c, provider, ("p", 1, "u", "p"), lambda: UA, Mock(), Mock()).submit(challenge)
        script = c.eval.call_args.args[0]
        self.assertIn("DESTINATION", script)
        self.assertNotIn("P1_synthetic", script)
        self.assertFalse(any(call.args[0] == "Page.reload" for call in c.call.call_args_list))


class Checkpoints(unittest.TestCase):
    def test_private_checkpoint_restores_session_only_cookies_and_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile" / "imperva-session.json"
            cookies = [{"name": "reese84", "value": "cookie_synthetic", "domain": "book.flysaa.com", "path": "/", "expires": -1},
                       {"name": "incap_ses_fixture", "value": "session_synthetic", "domain": ".flysaa.com", "path": "/", "expires": -1}]
            session_state.save(path, cookies=cookies, user_agent=UA, last_accepted=time.time())
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(path.parent).st_mode & 0o777, 0o700)
            c = FramesCDP()
            imp = ImpervaBrowser(c, Mock(), "/unused", state_path=path, get_user_agent=lambda: UA)
            self.assertTrue(imp.cookie_verified)
            self.assertEqual(imp.cookie_values(), {"cookie_synthetic"})
            self.assertTrue(any(cookie["name"] == "incap_ses_fixture" for cookie in c.jar))
            self.assertNotIn("session_synthetic", str(imp.log.call_args_list))

    def test_checkpoint_does_not_overwrite_newer_live_cookie(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.json"
            session_state.save(path, cookies=[{"name": "reese84", "value": "old", "domain": "book.flysaa.com", "path": "/"}], user_agent=UA, last_accepted=time.time())
            c = FramesCDP(); c.jar = [{"name": "reese84", "value": "new", "domain": "book.flysaa.com", "path": "/"}]
            imp = ImpervaBrowser(c, Mock(), "/unused", state_path=path, get_user_agent=lambda: UA)
            self.assertEqual(imp.cookie_values(), {"new"})
            self.assertFalse(imp.cookie_verified)

    def test_expired_and_foreign_domain_cookies_are_not_restored(self):
        rows = [{"name": "x", "value": "v", "domain": "evil.example", "path": "/"},
                {"name": "x", "value": "v", "domain": "book.flysaa.com", "path": "/", "expires": 1}]
        self.assertEqual(session_state.cookie_params(rows), [])

    def test_ua_change_does_not_inherit_old_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.json"
            cookie = {"name": "reese84", "value": "one", "domain": "book.flysaa.com", "path": "/"}
            session_state.save(path, cookies=[cookie], user_agent=UA, last_accepted=100)
            session_state.save(path, cookies=[cookie], user_agent=UA.replace("154", "155"))
            self.assertIsNone(session_state.load(path)["last_accepted"])

    def test_new_token_does_not_inherit_old_tokens_backend_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.json"
            cookie = {"name": "reese84", "value": "one", "domain": "book.flysaa.com", "path": "/"}
            session_state.save(path, cookies=[cookie], user_agent=UA, last_accepted=100)
            session_state.save(path, cookies=[{**cookie, "value": "two"}], user_agent=UA)
            self.assertIsNone(session_state.load(path)["last_accepted"])


if __name__ == "__main__":
    unittest.main()
