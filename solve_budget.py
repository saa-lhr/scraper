"""Owner-approved NoneCap allowance, persistent across resume/cron.

Counts submissions (including ambiguous ones), not credits. Reserve BEFORE
HTTP. A rolling hour is paced; UTC-day/logical-job limits pause without inventing
availability. Initial migration conservatively counts unique existing audit IDs.
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time

from nonecap import NoneCapError


class SolveBudget:
    def __init__(self, path, job, *, hourly=16, per_job=100, daily=400, audit_path=None,
                 runs=(), clock=time.time):
        self.path, self.job, self.clock = Path(path), str(job), clock
        self.hourly, self.per_job, self.daily = hourly, per_job, daily
        if any(not isinstance(x, int) or isinstance(x, bool) or x < 1 for x in (hourly, per_job, daily)):
            raise ValueError('Solve allowances must be positive integers')
        self.state = {'version': 1, 'hours': [], 'days': {}, 'jobs': {}}
        try:
            if self.path.exists():
                self.state = json.loads(self.path.read_text())
                if not (self.state.get('version') == 1 and isinstance(self.state.get('hours'), list)
                        and isinstance(self.state.get('days'), dict) and isinstance(self.state.get('jobs'), dict)
                        and all(isinstance(t, (int, float)) for t in self.state['hours'])
                        and all(isinstance(v, int) and v >= 0 for v in [*self.state['days'].values(), *self.state['jobs'].values()])):
                    raise ValueError('Invalid budget state')
            elif audit_path and Path(audit_path).exists():
                known = set()
                starts = sorted((self._epoch(at), str(ident)) for ident, at in runs)
                for line in Path(audit_path).read_text().splitlines():
                    if not line.strip(): continue
                    event = json.loads(line); ident = event.get('solve_id')
                    if not ident or ident in known: continue
                    at = self._epoch(event['at']); known.add(ident)
                    job_id = next((key for start, key in reversed(starts) if start <= at), 'unassigned')
                    day = datetime.fromtimestamp(at, timezone.utc).date().isoformat()
                    self.state['jobs'][job_id] = self.state['jobs'].get(job_id, 0) + 1
                    self.state['days'][day] = self.state['days'].get(day, 0) + 1
                    self.state['hours'].append(at)
            self._prune()
            self._save()
        except (OSError, ValueError, KeyError, TypeError):
            raise NoneCapError('solve_budget_state_invalid') from None

    @staticmethod
    def _epoch(value):
        return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()

    def _prune(self):
        now = self.clock()
        self.state['hours'] = sorted(t for t in self.state['hours'] if t > now - 3600)

    def _save(self):
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            tmp = str(self.path) + '.tmp'
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.chmod(tmp, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump(self.state, f); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except OSError:
            raise NoneCapError('solve_budget_state_unavailable') from None

    def wait_seconds(self):
        self._prune()
        day = datetime.fromtimestamp(self.clock(), timezone.utc).date().isoformat()
        if self.state['jobs'].get(self.job, 0) >= self.per_job:
            raise NoneCapError('job_solve_budget_exhausted')
        if self.state['days'].get(day, 0) >= self.daily:
            raise NoneCapError('daily_solve_budget_exhausted')
        if len(self.state['hours']) >= self.hourly:
            return max(0, self.state['hours'][-self.hourly] + 3600 - self.clock())
        return 0

    def reserve(self):
        wait = self.wait_seconds()
        if wait > 0:
            raise NoneCapError('hourly_solve_budget_wait', retry_after=wait)
        now = self.clock(); day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
        self.state['hours'].append(now)
        self.state['jobs'][self.job] = self.state['jobs'].get(self.job, 0) + 1
        self.state['days'][day] = self.state['days'].get(day, 0) + 1
        self._save()
