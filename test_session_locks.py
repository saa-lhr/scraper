"""Real-process regressions for the keeper/noon-cron race. NO account traffic."""
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import saa_scrape as s
import smoke
import sweep
from session_locks import LockUnavailable, sweep_locks, session_wait_seconds

HERE = str(Path(__file__).resolve().parent)
HOLDER = r'''
import fcntl,sys
from pathlib import Path
with (Path(sys.argv[1])/sys.argv[2]).open('a') as f:
    try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        print('BUSY',flush=True);sys.exit(75)
    print('HELD',flush=True)
    sys.stdin.readline()
'''
SWEEP = r'''
import sys
sys.path.insert(0,sys.argv[1])
from session_locks import sweep_locks,LockUnavailable
try:
    with sweep_locks(sys.argv[2],wait_seconds=float(sys.argv[3]),log=lambda x:print('LOG '+x,flush=True)):
        print('ENTERED',flush=True)
        if sys.stdin.readline().strip()=='raise':raise RuntimeError('synthetic failure')
except LockUnavailable as e:
    print('BUSY '+str(e),flush=True);sys.exit(75)
'''


class Child:
    def __init__(self, code, args):
        self.p = subprocess.Popen([sys.executable, '-u', '-c', code, *map(str,args)],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        self.lines=queue.Queue()
        self.reader=threading.Thread(target=self._read,daemon=True);self.reader.start()

    def _read(self):
        for line in self.p.stdout:self.lines.put(line.rstrip())

    def line(self,timeout=5):
        return self.lines.get(timeout=timeout)

    def release(self,text=''):
        if self.p.poll() is None:
            self.p.stdin.write(text+'\n');self.p.stdin.flush()

    def close(self):
        if self.p.poll() is None:self.p.kill()
        self.p.wait(timeout=5)
        self.reader.join(timeout=2)
        self.p.stdin.close();self.p.stdout.close()


class SessionLocks(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.home=Path(self.tmp.name)

    def child(self,code,args):
        c=Child(code,args);self.addCleanup(c.close);return c

    def holder(self,name='.run.lock'):
        c=self.child(HOLDER,[self.home,name]);self.assertEqual(c.line(),'HELD');return c

    def sweep(self,seconds=2):
        return self.child(SWEEP,[HERE,self.home,seconds])

    def assert_busy(self,name):
        c=self.child(HOLDER,[self.home,name]);self.assertEqual(c.line(),'BUSY');self.assertEqual(c.p.wait(timeout=5),75)

    def main(self,args=(),run=None):
        with patch.object(s,'HOME',str(self.home)),patch.object(s,'CONFIG',{'configured':True}), \
             patch.object(s,'PROXIES',[('dummy',1,'u','p')]),patch.object(s,'log'), \
             patch.object(sys,'argv',['saa_scrape.py',*args]),patch.object(sweep,'run_sweep',run or Mock(return_value=0)) as work, \
             patch.object(s,'DB') as db,patch.object(s,'SAABrowser') as browser:
            result=s.main()
            db.assert_not_called();browser.assert_not_called()
        return result,work

    def test_free_sweep_owns_both_locks(self):
        c=self.sweep();self.assertEqual(c.line(),'ENTERED')
        self.assert_busy('.sweep.lock');self.assert_busy('.run.lock')
        c.release();self.assertEqual(c.p.wait(timeout=5),0)

    def test_exact_noon_race_waits_for_keeper_then_starts(self):
        keeper=self.holder()
        c=self.sweep();self.assertIn('waiting up to',c.line())
        with self.assertRaises(queue.Empty):c.line(timeout=.08)
        keeper.release();self.assertEqual(keeper.p.wait(timeout=5),0)
        self.assertIn('lock acquired',c.line());self.assertEqual(c.line(),'ENTERED')
        self.assert_busy('.run.lock')
        c.release();self.assertEqual(c.p.wait(timeout=5),0)

    def test_second_sweep_does_not_queue_behind_waiting_sweep(self):
        keeper=self.holder();first=self.sweep();self.assertIn('waiting up to',first.line())
        second=self.sweep(seconds=180);start=time.monotonic()
        self.assertIn('Another sweep/test',second.line());self.assertEqual(second.p.wait(timeout=5),75)
        self.assertLess(time.monotonic()-start,2)
        keeper.release();keeper.p.wait(timeout=5)
        self.assertIn('lock acquired',first.line());self.assertEqual(first.line(),'ENTERED')

    def test_active_sweep_overlap_still_rejected_immediately(self):
        first=self.sweep();self.assertEqual(first.line(),'ENTERED')
        second=self.sweep(seconds=180)
        self.assertIn('Another sweep/test',second.line());self.assertEqual(second.p.wait(timeout=5),75)

    def test_timeout_releases_singleton_but_not_keepers_account_lock(self):
        keeper=self.holder();c=self.sweep(seconds=.15)
        self.assertIn('waiting up to',c.line());self.assertIn('Timed out',c.line());self.assertEqual(c.p.wait(timeout=5),75)
        self.assert_busy('.run.lock')
        single=self.holder('.sweep.lock');single.release();single.p.wait(timeout=5)
        keeper.release();keeper.p.wait(timeout=5)
        later=self.sweep();self.assertEqual(later.line(),'ENTERED')

    def test_zero_wait_is_nonblocking_when_account_busy(self):
        self.holder();c=self.sweep(seconds=0)
        self.assertIn('Timed out',c.line());self.assertEqual(c.p.wait(timeout=5),75)

    def test_body_exception_releases_both_locks(self):
        c=self.sweep();self.assertEqual(c.line(),'ENTERED');c.release('raise')
        self.assertNotEqual(c.p.wait(timeout=5),0)
        later=self.sweep();self.assertEqual(later.line(),'ENTERED')

    def test_interrupt_while_waiting_releases_singleton(self):
        keeper=self.holder()
        with patch('session_locks.time.sleep',side_effect=KeyboardInterrupt),self.assertRaises(KeyboardInterrupt):
            with sweep_locks(self.home,wait_seconds=1):self.fail('Must not enter')
        single=self.holder('.sweep.lock');single.release();single.p.wait(timeout=5)
        self.assert_busy('.run.lock');keeper.release()

    def test_lock_files_are_private_and_never_replaced(self):
        with sweep_locks(self.home):
            stats={name:(self.home/name).stat() for name in ['.sweep.lock','.run.lock']}
        with sweep_locks(self.home):
            for name,old in stats.items():
                new=(self.home/name).stat()
                self.assertEqual(new.st_ino,old.st_ino);self.assertEqual(new.st_mode&0o777,0o600)

    def test_invalid_wait_never_creates_locks(self):
        for value in [float('nan'),float('inf'),-1]:
            with self.assertRaises(ValueError):
                with sweep_locks(self.home,wait_seconds=value):self.fail('Must reject')
        self.assertEqual(list(self.home.iterdir()),[])
        self.assertEqual(session_wait_seconds('180'),180)

    def test_main_does_not_run_database_or_browser_work_until_keeper_releases(self):
        keeper=self.holder();timer=threading.Timer(.15,keeper.release);timer.start()
        self.addCleanup(timer.join)
        def work(module,args):
            self.assert_busy('.sweep.lock');self.assert_busy('.run.lock')
            return 0
        result,run=self.main(run=Mock(side_effect=work))
        self.assertEqual(result,0);run.assert_called_once()

    def test_main_overlap_exits75_without_starting_sweep(self):
        self.holder('.sweep.lock');result,run=self.main()
        self.assertEqual(result,75);run.assert_not_called()

    def test_main_account_timeout_exits75_without_creating_run(self):
        self.holder();result,run=self.main(['--session-lock-wait','.05'])
        self.assertEqual(result,75);run.assert_not_called()

    def test_cli_rejects_nonfinite_and_negative_waits(self):
        for value in ['nan','inf','-1']:
            run=Mock()
            with self.subTest(value=value),patch('sys.stderr'),self.assertRaises(SystemExit) as error:
                self.main(['--session-lock-wait',value],run=run)
            self.assertEqual(error.exception.code,2);run.assert_not_called()

    def test_resume_entrypoint_uses_same_lock_protocol(self):
        result,run=self.main(['--resume-run','27'])
        self.assertEqual(result,0);self.assertEqual(run.call_args.args[1].resume_run,27)

    def test_smoke_entrypoint_also_respects_sweep_singleton_before_db(self):
        self.holder('.sweep.lock')
        with patch.object(s,'HOME',str(self.home)),patch.object(s,'DB') as db, \
             patch.object(sys,'argv',['smoke.py','LHR-JFK:2027-01-01']),self.assertRaises(LockUnavailable):
            smoke.main()
        db.assert_not_called()

    def test_smoke_account_timeout_never_creates_database_or_browser(self):
        self.holder()
        with patch.object(s,'HOME',str(self.home)),patch.object(s,'DB') as db, \
             patch.object(s,'SAABrowser') as browser, \
             patch.object(sys,'argv',['smoke.py','--session-lock-wait','0','LHR-JFK:2027-01-01']), \
             self.assertRaises(LockUnavailable):
            smoke.main()
        db.assert_not_called();browser.assert_not_called()


if __name__=='__main__':unittest.main()
