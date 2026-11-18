"""Authentication backends."""

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend

from . import lockout


class LockoutModelBackend(ModelBackend):
    """ModelBackend that locks an account after repeated wrong passwords.

    The lockout lives here rather than in the API view so that every entry point
    that calls authenticate() is covered - the API, Django's /admin/login/ (which
    otherwise offers an unprotected way to brute-force an admin password) and any
    future caller.

    Also accepts the e-mail address in place of the username, and defers the
    is_active check to the caller so a disabled account reports "disabled"
    rather than "wrong password".
    """

    def authenticate(self, request, username=None, password=None, **kwargs):
        User = get_user_model()
        if username is None:
            username = kwargs.get(User.USERNAME_FIELD)
        if username is None or password is None:
            return None

        username = username.strip()

        # Check the lock first: a locked account must be rejected even with the
        # correct password, otherwise a valid password would clear the lockout.
        if lockout.get_lockout_remaining(username):
            return None

        user = self._find_user(User, username)
        if user is None:
            # Count failures for unknown usernames too, so account existence
            # cannot be inferred from lockout behaviour.
            lockout.register_failure(username)
            return None

        if not user.check_password(password):
            lockout.register_failure(user.get_username())
            return None

        # Correct password: clear the counter regardless of account state, so a
        # disabled account cannot leave a lockout behind on an admin.
        lockout.reset(user.get_username())
        return user

    def _find_user(self, User, username):
        try:
            return User._default_manager.get_by_natural_key(username)
        except User.DoesNotExist:
            pass

        if '@' in username:
            return (
                User._default_manager.filter(email__iexact=username)
                .order_by('id')
                .first()
            )
        return None

    def user_can_authenticate(self, user):
        # Django calls this from authenticate() to reject inactive users. We
        # return True unconditionally because we want the *password* verdict to
        # drive the lockout counter first; callers decide what to do with an
        # inactive account.
        return True
