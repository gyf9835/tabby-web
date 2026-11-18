from django.conf import settings
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .. import lockout
from ..models import User
from .user import UserSerializer

# `settings.AUTHENTICATION_BACKENDS` has several entries, so Django's login()
# requires the backend to be named explicitly.
LOCAL_BACKEND = 'django.contrib.auth.backends.ModelBackend'


# Provider configuration: maps backend names to their display info
# and the environment variable prefix used to detect if they're configured
PROVIDER_CONFIG = {
    'github': {
        'name': 'GitHub',
        'icon': 'github',
        'cls': 'btn-primary',
        'env_prefix': 'SOCIAL_AUTH_GITHUB',
    },
    'gitlab': {
        'name': 'GitLab',
        'icon': 'gitlab',
        'cls': 'btn-warning',
        'env_prefix': 'SOCIAL_AUTH_GITLAB',
    },
    'google-oauth2': {
        'name': 'Google',
        'icon': 'google',
        'cls': 'btn-secondary',
        'env_prefix': 'SOCIAL_AUTH_GOOGLE_OAUTH2',
    },
    'microsoft-graph': {
        'name': 'Microsoft',
        'icon': 'microsoft',
        'cls': 'btn-light',
        'env_prefix': 'SOCIAL_AUTH_MICROSOFT_GRAPH',
    },
    'azuread-tenant-oauth2': {
        'name': 'Azure AD',
        'icon': 'microsoft',
        'cls': 'btn-light',
        'env_prefix': 'SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2',
    },
    'auth0': {
        'name': 'Auth0',
        'icon': 'key',  # Using key icon as Auth0 doesn't have a FA brand icon
        'cls': 'btn-dark',
        'env_prefix': 'SOCIAL_AUTH_AUTH0',
    },
    'oidc': {
        'name': 'SSO',  # Generic name, can be overridden via SOCIAL_AUTH_OIDC_NAME
        'icon': 'openid',  # OpenID icon
        'cls': 'btn-info',
        'env_prefix': 'SOCIAL_AUTH_OIDC',
    },
}


def is_provider_configured(env_prefix: str) -> bool:
    """Check if a provider has both KEY and SECRET configured."""
    key = getattr(settings, f'{env_prefix}_KEY', None)
    secret = getattr(settings, f'{env_prefix}_SECRET', None)
    # For Auth0, also need DOMAIN
    if env_prefix == 'SOCIAL_AUTH_AUTH0':
        domain = getattr(settings, f'{env_prefix}_DOMAIN', None)
        return bool(key and secret and domain)
    # For generic OIDC, also need OIDC_ENDPOINT
    if env_prefix == 'SOCIAL_AUTH_OIDC':
        endpoint = getattr(settings, f'{env_prefix}_OIDC_ENDPOINT', None)
        return bool(key and secret and endpoint)
    # For Azure AD Tenant (single-tenant), also need TENANT_ID
    if env_prefix == 'SOCIAL_AUTH_AZUREAD_TENANT_OAUTH2':
        tenant_id = getattr(settings, f'{env_prefix}_TENANT_ID', None)
        return bool(key and secret and tenant_id)
    return bool(key and secret)


def get_provider_display_name(env_prefix: str, default_name: str) -> str:
    """Get custom display name for a provider, if configured."""
    custom_name = getattr(settings, f'{env_prefix}_NAME', None)
    return custom_name if custom_name else default_name


class LocalAuthEnabledMixin:
    """Guard for endpoints that only make sense with local auth turned on."""

    permission_classes = [AllowAny]

    def local_auth_disabled_response(self):
        return Response(
            {'error': 'Local authentication is not enabled.'},
            status=status.HTTP_403_FORBIDDEN,
        )


def locked_response(seconds: int) -> Response:
    minutes = max(1, -(-seconds // 60))
    return Response(
        {
            'error': f'Too many failed attempts. Try again in {minutes} minutes.',
            'locked': True,
            'retry_after': seconds,
        },
        status=status.HTTP_429_TOO_MANY_REQUESTS,
    )


class LocalLoginView(LocalAuthEnabledMixin, APIView):
    """Username/password login with a consecutive-failure lockout."""

    def post(self, request, format=None):
        if not getattr(settings, 'LOCAL_AUTH_ENABLED', False):
            return self.local_auth_disabled_response()

        username = (request.data.get('username') or '').strip()
        password = request.data.get('password') or ''

        if not username or not password:
            return Response(
                {'error': 'Username and password are required.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        remaining = lockout.get_lockout_remaining(username)
        if remaining:
            return locked_response(remaining)

        user = authenticate(request, username=username, password=password)

        # Allow logging in with the e-mail address as well.
        if user is None and '@' in username:
            match = User.objects.filter(email__iexact=username).first()
            if match:
                user = authenticate(
                    request, username=match.username, password=password
                )

        if user is None:
            is_locked, lockout_seconds = lockout.register_failure(username)
            if is_locked:
                return locked_response(lockout_seconds)
            return Response(
                {'error': 'Invalid username or password.'},
                status=status.HTTP_401_UNAUTHORIZED,
            )
            return Response(
                {'error': 'Invalid username or password.'},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        if not user.is_active:
            return Response(
                {'error': 'This account has been disabled.'},
                status=status.HTTP_403_FORBIDDEN,
            )

        lockout.reset(username)
        login(request, user, backend=LOCAL_BACKEND)
        return Response(UserSerializer(user).data)


class LocalRegisterView(LocalAuthEnabledMixin, APIView):
    """Self-registration, only available when explicitly enabled."""

    def post(self, request, format=None):
        if not getattr(settings, 'LOCAL_AUTH_ENABLED', False):
            return self.local_auth_disabled_response()

        if not getattr(settings, 'LOCAL_AUTH_REGISTRATION_ENABLED', False):
            return Response(
                {
                    'error': 'Self-registration is not enabled. '
                             'Please contact an administrator.'
                },
                status=status.HTTP_403_FORBIDDEN,
            )

        username = (request.data.get('username') or '').strip()
        email = (request.data.get('email') or '').strip().lower()
        password = request.data.get('password') or ''

        errors = {}

        if len(username) < 3:
            errors['username'] = 'Username must be at least 3 characters.'
        elif len(username) > 150:
            errors['username'] = 'Username must be at most 150 characters.'
        elif User.objects.filter(username__iexact=username).exists():
            errors['username'] = 'This username is already taken.'

        if not email:
            errors['email'] = 'Email is required.'
        elif '@' not in email:
            errors['email'] = 'Please enter a valid email address.'
        elif User.objects.filter(email__iexact=email).exists():
            errors['email'] = 'This email is already registered.'

        if not password:
            errors['password'] = 'Password is required.'
        else:
            try:
                validate_password(password)
            except ValidationError as e:
                errors['password'] = ' '.join(e.messages)

        if errors:
            return Response({'errors': errors}, status=status.HTTP_400_BAD_REQUEST)

        user = User.objects.create_user(username=username, email=email, password=password)
        login(request, user, backend=LOCAL_BACKEND)
        return Response(UserSerializer(user).data, status=status.HTTP_201_CREATED)


class LogoutView(APIView):
    def post(self, request, format=None):
        logout(request)
        return Response(None)


class ProvidersView(APIView):
    """Returns the configured authentication methods."""

    def get(self, request, format=None):
        local_auth_enabled = bool(getattr(settings, 'LOCAL_AUTH_ENABLED', False))
        if local_auth_enabled:
            providers = [
                {
                    'id': 'local',
                    'name': 'Password',
                    'icon': 'key',
                    'cls': 'btn-primary',
                },
            ]
        else:
            providers = []

        for provider_id, config in PROVIDER_CONFIG.items():
            if is_provider_configured(config['env_prefix']):
                providers.append({
                    'id': provider_id,
                    'name': get_provider_display_name(
                        config['env_prefix'], config['name']
                    ),
                    'icon': config['icon'],
                    'cls': config['cls'],
                })

        return Response({
            'providers': providers,
            'local_auth': {
                'enabled': local_auth_enabled,
                'registration_enabled': bool(
                    getattr(settings, 'LOCAL_AUTH_REGISTRATION_ENABLED', False)
                ),
            },
        })
