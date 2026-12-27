"""Persistent clearance-yield policy. No credentials, cookies, or P1 tokens.

A new challenge closes the previous paid-clearance sample. Low yield requests
rest ONLY after the new challenge has been solved and a date is validated.
The global guard stops before purchasing another token; it never switches an
unresolved CAPTCHA to another exit. State is shared across cron/resume processes
under the scraper's existing account lock.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import time

from nonecap import NoneCapError


def identity(proxy):
    return hashlib.sha256((str(proxy[0]) + ':' + str(proxy[1]) + '|' + str(proxy[2])).encode()).hexdigest()[:12]


@dataclass
class Settings:
    min_dates: int = 20
    short_grants: int = 2
    cooldown_seconds: int = 1800
    global_short_grants: int = 0  # Owner allowance is enforced by solve_budget, not low-yield stopping.
    window_seconds: int = 1800
    guard_seconds: int = 1800

    @classmethod
    def from_config(cls, cfg=None):
        cfg = cfg or {}
        if not isinstance(cfg, dict) or set(cfg) - set(cls.__dataclass_fields__):
            raise ValueError('Invalid proxy_health configuration')
        value = cls(**cfg)
        for name, number in vars(value).items():
            if not isinstance(number, int) or isinstance(number, bool) or number < (0 if name in ('cooldown_seconds', 'global_short_grants') else 1):
                raise ValueError('Invalid proxy_health ' + name)
        return value


class HealthPolicy:
    def __init__(self, proxies, path, *, initial=None, fallback=0, settings=None, log=lambda _: None, clock=time.time):
        self.proxies, self.path = proxies, Path(path)
        self.keys = [identity(p) for p in proxies]
        if not self.keys or len(set(self.keys)) != len(self.keys):
            raise ValueError('Proxy identities must be nonempty and unique')
        self.settings, self.log, self.clock = settings or Settings(), log, clock
        self.state = {'version': 1, 'proxies': {}, 'short_events': [], 'guard_until': 0}
        if self.path.exists():
            try:
                self.state = json.loads(self.path.read_text())
                assert self.state['version'] == 1 and isinstance(self.state['proxies'], dict)
                assert isinstance(self.state['short_events'], list)
                assert all(isinstance(t, (int, float)) for t in self.state['short_events'])
                assert isinstance(self.state['guard_until'], (int, float))
                for r in self.state['proxies'].values():
                    assert all(isinstance(r[k], (int, float)) for k in ('completed', 'short_streak', 'cool_until', 'attempts'))
                    assert isinstance(r['rotate_pending'], bool)
                    e = r.get('episode')
                    if e is not None:
                        assert isinstance(e['at'], (int, float)) and isinstance(e['completed'], int) and isinstance(e['closed'], bool)
            except (OSError, ValueError, KeyError, TypeError, AssertionError):
                raise NoneCapError('health_state_invalid') from None  # Fail closed, not a fresh spending allowance.
        for key in self.keys:
            self.state['proxies'].setdefault(key, {'completed': 0, 'short_streak': 0, 'cool_until': 0,
                'attempts': 0, 'rotate_pending': False, 'last_yield': None, 'episode': None})
        preferred = self.state.get('preferred')
        self.current = initial if initial is not None else self.keys.index(preferred) if preferred in self.keys else fallback
        self.current %= len(self.keys)

    def _save(self):
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            tmp = str(self.path) + '.tmp'
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.chmod(tmp, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump(self.state, f)
                f.flush(); os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except OSError:
            raise NoneCapError('health_state_unavailable') from None

    @property
    def rest_pending(self):
        return self.state['proxies'][self.keys[self.current]]['rotate_pending']

    def _check_guard(self):
        if not self.settings.global_short_grants:
            self.state['guard_until'] = 0
            return
        if self.state['guard_until'] > self.clock():
            raise NoneCapError('clearance_yield_guard', retry_after=self.state['guard_until'] - self.clock())
        if self.state['guard_until']:
            self.state['guard_until'] = 0
            self.state['short_events'] = []
            for r in self.state['proxies'].values():
                r['short_streak'], r['rotate_pending'] = 0, False
                if r.get('episode'):
                    r['episode']['closed'] = True

    def _ready(self, exclude=None):
        ready = [i for i, key in enumerate(self.keys) if i != exclude and self.state['proxies'][key]['cool_until'] <= self.clock()]
        def score(i):
            r = self.state['proxies'][self.keys[i]]
            y = r['last_yield']
            return (0 if y is not None and y >= self.settings.min_dates else 1 if y is None else 2,
                    r['completed'], (i - self.current) % len(self.keys))
        return sorted(ready, key=score)

    def start(self):
        self._check_guard()
        if self.state['proxies'][self.keys[self.current]]['cool_until'] > self.clock():
            ready = self._ready()
            if not ready:
                wait = max(0, min(self.state['proxies'][k]['cool_until'] for k in self.keys) - self.clock())
                raise NoneCapError('all_proxies_cooling', retry_after=wait)
            self.current = ready[0]
        self.state['preferred'] = self.keys[self.current]
        self._save()
        self.log(f'Proxy health: min_dates={self.settings.min_dates}, short_grants={self.settings.short_grants}, '
                 f'cooldown={self.settings.cooldown_seconds}s, global_short_guard={self.settings.global_short_grants}')
        return self.current

    def before_submit(self, proxy):
        """Called after NoneCap local validation/budget checks, before its POST."""
        self._check_guard()
        key = identity(proxy)
        if key not in self.keys or key != self.keys[self.current]:
            raise NoneCapError('health_proxy_mismatch')
        r = self.state['proxies'][key]
        now = self.clock()
        e = r['episode']
        self.state['short_events'] = [t for t in self.state['short_events'] if now - t <= self.settings.window_seconds]
        if e and not e['closed']:
            work = r['completed'] - e['completed']
            age = now - e['at']
            e['closed'] = True  # A retry/restart must not count this sample twice.
            r['last_yield'] = work if 0 <= age <= self.settings.window_seconds else None
            if 0 <= age <= self.settings.window_seconds and work < self.settings.min_dates:
                r['short_streak'] += 1
                self.state['short_events'].append(now)
                self.log(f'Proxy health: index {self.current} clearance yielded {work} completed dates; short streak={r["short_streak"]}')
            else:
                r['short_streak'] = 0
                r['rotate_pending'] = False
                self.state['short_events'] = []
                self.log(f'Proxy health: index {self.current} clearance yielded {work} dates; age={age:.0f}s')
            if r['short_streak'] >= self.settings.short_grants:
                r['rotate_pending'] = True
        if self.settings.global_short_grants and len(self.state['short_events']) >= self.settings.global_short_grants:
            self.state['guard_until'] = now + self.settings.guard_seconds
            self._save()
            self.log('Proxy health: repeated short clearances; spending guard opened BEFORE another paid submission')
            raise NoneCapError('clearance_yield_guard', retry_after=self.settings.guard_seconds)
        r['attempts'] += 1
        r['episode'] = {'at': now, 'completed': r['completed'], 'closed': False}
        self._save()  # Reserve before HTTP; an ambiguous submission is not free to retry.

    def complete(self):
        """Call only AFTER route/date validation and terminal observation commit."""
        key = self.keys[self.current]
        r = self.state['proxies'][key]
        r['completed'] += 1
        if not r['rotate_pending']:
            self._save()
            return None
        r['cool_until'] = self.clock() + self.settings.cooldown_seconds
        r['rotate_pending'], r['short_streak'] = False, 0
        ready = self._ready(exclude=self.current)
        self._save()
        self.log(f'Proxy health: index {self.current} resting {self.settings.cooldown_seconds}s AFTER completed search; session checkpoint retained')
        if not ready:
            wait = max(0, min(self.state['proxies'][k]['cool_until'] for k in self.keys) - self.clock())
            raise NoneCapError('all_proxies_cooling', retry_after=wait)
        self.current = ready[0]
        self.state['preferred'] = self.keys[self.current]
        self._save()
        return self.current
