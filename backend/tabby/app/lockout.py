"""Consecutive-failure lockout for local (username/password) logins."""

# The production image runs Python 3.7, where `tuple[...]` is not usable at runtime
from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .models import LocalLoginAttempt


def _key(username: str) -> str:
    return (username or "").strip().lower()


def _threshold() -> int:
    return max(1, getattr(settings, "LOCAL_AUTH_LOCKOUT_THRESHOLD", 3))


def _lockout_delta() -> timedelta:
    return timedelta(minutes=max(1, getattr(settings, "LOCAL_AUTH_LOCKOUT_MINUTES", 60)))


def get_lockout_remaining(username: str) -> int:
    """Seconds left on the lockout for `username`, or 0 when not locked."""
    attempt = LocalLoginAttempt.objects.filter(username=_key(username)).first()
    if not attempt or not attempt.locked_until:
        return 0

    remaining = attempt.locked_until - timezone.now()
    if remaining.total_seconds() <= 0:
        return 0
    return int(remaining.total_seconds())


def register_failure(username: str) -> tuple[bool, int]:
    """Count a failed attempt.

    Returns `(is_now_locked, seconds_of_lockout)`. Reaching the threshold locks
    the account for the configured duration and resets the counter, so that once
    the lockout expires the user gets a fresh set of attempts.
    """
    key = _key(username)
    if not key:
        return False, 0

    with transaction.atomic():
        attempt, _ = LocalLoginAttempt.objects.select_for_update().get_or_create(
            username=key
        )
        attempt.failure_count += 1

        if attempt.failure_count >= _threshold():
            attempt.failure_count = 0
            attempt.locked_until = timezone.now() + _lockout_delta()
            attempt.save()
            return True, int(_lockout_delta().total_seconds())

        attempt.save()
    return False, 0


def reset(username: str) -> None:
    """Clear the failure counter after a successful login."""
    LocalLoginAttempt.objects.filter(username=_key(username)).delete()
