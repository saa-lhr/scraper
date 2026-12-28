"""Two-tier process locks: reject another sweep, briefly wait for maintenance.

The keeper continues using .run.lock only. A sweep holds .sweep.lock while
waiting AND while running, so there is never a queue of full sweeps. The shared
.run.lock still serializes all real account/browser/token work.
"""
from contextlib import contextmanager
import fcntl
import math
import os
from pathlib import Path
import time

DEFAULT_SESSION_WAIT = 180.0


class LockUnavailable(RuntimeError):
    pass


def session_wait_seconds(value):
    seconds = float(value)
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError('Session lock wait must be finite and nonnegative')
    return seconds


@contextmanager
def _lock_file(path):
    # Never unlink/replace lock files: other processes must see the same inode.
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, 'a') as handle:
        os.fchmod(handle.fileno(), 0o600)
        yield handle


@contextmanager
def sweep_locks(home, *, wait_seconds=DEFAULT_SESSION_WAIT, log=lambda _: None):
    wait_seconds = session_wait_seconds(wait_seconds)
    home = Path(home)
    with _lock_file(home / '.sweep.lock') as sweep:
        try:
            fcntl.flock(sweep, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockUnavailable('Another sweep/test is already running or waiting; skipping overlapping invocation (no queue)') from None
        with _lock_file(home / '.run.lock') as session:
            start = time.monotonic()
            deadline = start + wait_seconds
            announced = False
            timeout_message = f'Timed out after {wait_seconds:g}s waiting for the account session lock; no sweep started'
            while True:
                if announced and time.monotonic() >= deadline:
                    raise LockUnavailable(timeout_message)
                try:
                    fcntl.flock(session, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise LockUnavailable(timeout_message) from None
                    if not announced:
                        log(f'Account session is busy with refresh/maintenance; waiting up to {wait_seconds:g}s before starting sweep')
                        announced = True
                    time.sleep(min(.25, remaining))
            if announced:
                log(f'Account session lock acquired after {time.monotonic() - start:.1f}s; starting sweep')
            yield
