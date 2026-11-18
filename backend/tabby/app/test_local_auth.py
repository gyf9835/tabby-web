"""Local (username/password) auth and its consecutive-failure lockout.

Every test runs against sqlite in memory — no network, no external providers.
"""

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.test import Client, override_settings
from django.utils import timezone

from tabby.app import lockout

User = get_user_model()

LOGIN_URL = "/api/1/auth/local/login"
REGISTER_URL = "/api/1/auth/local/register"
PROVIDERS_URL = "/api/1/auth/providers"

LOCAL_ON = dict(
    LOCAL_AUTH_ENABLED=True,
    LOCAL_AUTH_REGISTRATION_ENABLED=True,
    LOCAL_AUTH_LOCKOUT_THRESHOLD=3,
    LOCAL_AUTH_LOCKOUT_MINUTES=60,
)


@pytest.fixture
def client():
    return Client()


@pytest.fixture
def user(db):
    return User.objects.create_user(
        username="dev", email="dev@example.com", password="s3cret-pass"
    )


def login(client, username="dev", password="s3cret-pass"):
    return client.post(
        LOGIN_URL,
        {"username": username, "password": password},
        content_type="application/json",
    )


# ------------------------------------------------------------- feature gate


@override_settings(LOCAL_AUTH_ENABLED=False)
def test_login_rejected_when_disabled(client, user):
    response = login(client)
    assert response.status_code == 403
    assert response.json()["error"] == "Local authentication is not enabled."


@override_settings(LOCAL_AUTH_ENABLED=False)
def test_register_rejected_when_disabled(client):
    response = client.post(
        REGISTER_URL,
        {"username": "new", "email": "new@example.com", "password": "a-strong-pass"},
        content_type="application/json",
    )
    assert response.status_code == 403


@override_settings(**{**LOCAL_ON, "LOCAL_AUTH_REGISTRATION_ENABLED": False})
def test_register_rejected_when_registration_disabled(client):
    response = client.post(
        REGISTER_URL,
        {"username": "new", "email": "new@example.com", "password": "a-strong-pass"},
        content_type="application/json",
    )
    assert response.status_code == 403
    assert "Self-registration is not enabled" in response.json()["error"]


# ------------------------------------------------------------------ success


@override_settings(**LOCAL_ON)
def test_login_succeeds_and_creates_session(client, user):
    response = login(client)
    assert response.status_code == 200
    assert response.json()["username"] == "dev"

    me = client.get("/api/1/user")
    assert me.status_code == 200
    assert me.json()["username"] == "dev"


@override_settings(**LOCAL_ON)
def test_login_accepts_email(client, user):
    response = login(client, username="dev@example.com")
    assert response.status_code == 200


@override_settings(**LOCAL_ON)
def test_login_rejects_wrong_password(client, user):
    response = login(client, password="nope")
    assert response.status_code == 401
    assert response.json()["error"] == "Invalid username or password."


@override_settings(**LOCAL_ON)
def test_login_rejects_unknown_user_same_way(client, db):
    response = login(client, username="ghost", password="whatever")
    assert response.status_code == 401
    assert response.json()["error"] == "Invalid username or password."


@override_settings(**LOCAL_ON)
def test_login_requires_both_fields(client, user):
    response = client.post(LOGIN_URL, {"username": "dev"}, content_type="application/json")
    assert response.status_code == 400


# ------------------------------------------------------------------ lockout


@override_settings(**LOCAL_ON)
def test_three_failures_lock_the_account(client, user):
    for _ in range(2):
        assert login(client, password="bad").status_code == 401

    response = login(client, password="bad")
    assert response.status_code == 429
    body = response.json()
    assert body["locked"] is True
    assert body["retry_after"] > 0


@override_settings(**LOCAL_ON)
def test_locked_account_rejects_correct_password(client, user):
    for _ in range(3):
        login(client, password="bad")

    response = login(client)  # correct password
    assert response.status_code == 429
    assert response.json()["locked"] is True


@override_settings(**LOCAL_ON)
def test_lockout_expires(client, user):
    for _ in range(3):
        login(client, password="bad")

    attempt = lockout.LocalLoginAttempt.objects.get(username="dev")
    attempt.locked_until = timezone.now() - timedelta(seconds=1)
    attempt.save()

    response = login(client)
    assert response.status_code == 200


@override_settings(**LOCAL_ON)
def test_successful_login_clears_failures(client, user):
    login(client, password="bad")
    login(client, password="bad")
    assert login(client).status_code == 200

    assert not lockout.LocalLoginAttempt.objects.filter(username="dev").exists()

    # The counter really restarted: two more failures must not lock yet.
    login(client, password="bad")
    assert login(client, password="bad").status_code == 401


@override_settings(**LOCAL_ON)
def test_lockout_is_case_insensitive_on_username(client, user):
    login(client, username="DEV", password="bad")
    login(client, username="Dev", password="bad")
    assert login(client, username="dev", password="bad").status_code == 429


@override_settings(**{**LOCAL_ON, "LOCAL_AUTH_LOCKOUT_THRESHOLD": 1})
def test_threshold_is_configurable(client, user):
    assert login(client, password="bad").status_code == 429


@override_settings(**{**LOCAL_ON, "LOCAL_AUTH_LOCKOUT_THRESHOLD": 5})
def test_higher_threshold_allows_more_attempts(client, user):
    for _ in range(4):
        assert login(client, password="bad").status_code == 401
    assert login(client, password="bad").status_code == 429


@override_settings(**{**LOCAL_ON, "LOCAL_AUTH_LOCKOUT_MINUTES": 5})
def test_lock_duration_is_configurable(client, user):
    for _ in range(3):
        login(client, password="bad")

    remaining = lockout.get_lockout_remaining("dev")
    assert 240 < remaining <= 300


# --------------------------------------------------------------- register


@override_settings(**LOCAL_ON)
def test_register_creates_user_and_logs_in(client, db):
    response = client.post(
        REGISTER_URL,
        {"username": "newbie", "email": "newbie@example.com", "password": "a-strong-pass-1"},
        content_type="application/json",
    )
    assert response.status_code == 201
    assert response.json()["username"] == "newbie"
    assert User.objects.filter(username="newbie").exists()

    assert client.get("/api/1/user").status_code == 200


@override_settings(**LOCAL_ON)
def test_register_rejects_duplicate_username(client, user):
    response = client.post(
        REGISTER_URL,
        {"username": "dev", "email": "other@example.com", "password": "a-strong-pass-1"},
        content_type="application/json",
    )
    assert response.status_code == 400
    assert "already taken" in response.json()["errors"]["username"]


@override_settings(**LOCAL_ON)
def test_register_validates_password(client, db):
    response = client.post(
        REGISTER_URL,
        {"username": "weak", "email": "weak@example.com", "password": "123"},
        content_type="application/json",
    )
    assert response.status_code == 400
    assert "password" in response.json()["errors"]


# --------------------------------------------------------------- providers


@override_settings(**LOCAL_ON)
def test_providers_reports_local_auth(client, db):
    body = client.get(PROVIDERS_URL).json()
    assert body["local_auth"] == {"enabled": True, "registration_enabled": True}
    assert [p["id"] for p in body["providers"]] == ["local"]


@override_settings(LOCAL_AUTH_ENABLED=False)
def test_providers_omits_local_auth_when_disabled(client, db):
    body = client.get(PROVIDERS_URL).json()
    assert body["local_auth"]["enabled"] is False
    assert body["providers"] == []


# ------------------------------------------------------------------ defaults


def test_shipped_defaults_are_three_attempts_and_sixty_minutes():
    """Guards the documented defaults without re-running the whole settings.py."""
    import pathlib

    settings_source = (
        pathlib.Path(__file__).resolve().parents[1] / "settings.py"
    ).read_text(encoding="utf-8")

    assert 'os.getenv("LOCAL_AUTH_LOCKOUT_THRESHOLD", "3")' in settings_source
    assert 'os.getenv("LOCAL_AUTH_LOCKOUT_MINUTES", "60")' in settings_source
    assert '_env_bool("LOCAL_AUTH_ENABLED", False)' in settings_source
    assert '_env_bool("LOCAL_AUTH_REGISTRATION_ENABLED", False)' in settings_source


@override_settings(**{**LOCAL_ON, "LOCAL_AUTH_LOCKOUT_THRESHOLD": 3})
def test_lockout_message_reports_remaining_minutes(client, user):
    for _ in range(3):
        response = login(client, password="bad")

    assert response.status_code == 429
    assert "60 minutes" in response.json()["error"]


# -------------------------------------------------- admin shares the lockout


ADMIN_LOGIN_URL = "/admin/login/"


@pytest.fixture
def staff_user(db):
    return User.objects.create_superuser(
        username="boss", email="boss@example.com", password="s3cret-pass"
    )


def admin_login(client, password):
    return client.post(
        ADMIN_LOGIN_URL,
        {"username": "boss", "password": password, "next": "/admin/"},
    )


def test_admin_login_page_is_reachable(client, staff_user):
    assert client.get(ADMIN_LOGIN_URL).status_code == 200


@override_settings(**LOCAL_ON)
def test_admin_login_success(client, staff_user):
    admin_login(client, "s3cret-pass")
    assert client.get("/admin/").status_code == 200


@override_settings(**LOCAL_ON)
def test_admin_login_is_locked_out_too(client, staff_user):
    """The real point of moving the lockout into the backend.

    /admin/login/ accepts form posts and has no rate limit of its own, so it is
    an easy way to brute-force an admin password unless authenticate() applies
    the same lockout as the API.
    """
    for _ in range(2):
        response = admin_login(client, "wrong")
        assert response.status_code == 200  # re-rendered form, not an error

    admin_login(client, "wrong")  # third failure locks the account

    # Even the correct password is now refused.
    admin_login(client, "s3cret-pass")
    assert not client.session.get("_auth_user_id")

    # And the API endpoint reports the lockout state.
    response = login(client, username="boss", password="s3cret-pass")
    assert response.status_code == 429


@override_settings(**LOCAL_ON)
def test_admin_lockout_blocks_api_login_correct_password(client, staff_user):
    for _ in range(3):
        admin_login(client, "wrong")

    response = login(client, username="boss", password="s3cret-pass")
    assert response.status_code == 429
    assert response.json()["locked"] is True


@override_settings(**LOCAL_ON)
def test_admin_successful_login_resets_api_failures(client, staff_user):
    login(client, username="boss", password="wrong")
    login(client, username="boss", password="wrong")

    admin_login(client, "s3cret-pass")

    assert not lockout.LocalLoginAttempt.objects.filter(username="boss").exists()


@override_settings(**LOCAL_ON)
def test_admin_login_explains_an_active_lockout(client, staff_user):
    for _ in range(3):
        login(client, username="boss", password="wrong")

    response = admin_login(client, "s3cret-pass")
    assert response.status_code == 200
    assert b"locked" in response.content.lower()
