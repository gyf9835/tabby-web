"""Minimal Django settings for LOCAL tests of the tabby MCP server app.

Deliberately NOT the full tabby settings: only the apps the mcp_server needs,
so tests run fast and isolated (sqlite in-memory).
"""

import os

SECRET_KEY = "dev-test-key"
DEBUG = True

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.messages",
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "django.contrib.sessions",
    "social_django",
    "tabby.app",
    "tabby.app.mcp_server",
]

DATABASES = {
    "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
}

MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

AUTH_USER_MODEL = "app.User"
ROOT_URLCONF = "test_urls"
USE_TZ = True
DEFAULT_AUTO_FIELD = "django.db.models.AutoField"

# MCP settings (read dynamically by the app; tests override via settings)
MCP_VAULT_PASSWORD = os.getenv("MCP_VAULT_PASSWORD")
MCP_GATEWAY_URL = os.getenv("MCP_GATEWAY_URL", "")
MCP_GATEWAY_TOKEN = os.getenv("MCP_GATEWAY_TOKEN", "")
MCP_CONNECT_MODE = os.getenv("MCP_CONNECT_MODE", "gateway")
MCP_CACHE_TTL = 0  # disable module cache in tests

# Sponsorship checks are not part of these tests; UserSerializer reads this.
GITHUB_ELIGIBLE_SPONSORSHIPS = []
GITHUB_SPONSORS_MIN_PAYMENT = None
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
]
# Mirrors the production list: several backends means login() must be told
# which one to use, which is easy to get wrong and worth catching in tests.
AUTHENTICATION_BACKENDS = (
    "social_core.backends.github.GithubOAuth2",
    "social_core.backends.google.GoogleOAuth2",
    "tabby.app.auth_backends.LockoutModelBackend",
)

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]
