"""Typed shared-session failures: never spend per-date retries on broken auth."""

class AuthenticationError(RuntimeError):
    def __init__(self, message, status=None):
        self.status = status
        super().__init__(message)
