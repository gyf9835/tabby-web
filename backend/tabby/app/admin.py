from django.contrib import admin
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth.admin import UserAdmin
from django.core.exceptions import ValidationError

from . import lockout
from .models import Gateway, User, Config


class CustomUserAdmin(UserAdmin):
    fieldsets = UserAdmin.fieldsets + (
        (
            None,
            {
                "fields": (
                    "custom_connection_gateway",
                    "custom_connection_gateway_token",
                )
            },
        ),
    )


admin.site.register(User, CustomUserAdmin)
admin.site.register(Config)
admin.site.register(Gateway)


class LockoutAwareAdminAuthenticationForm(AdminAuthenticationForm):
    """Explains an active lockout instead of the generic "wrong credentials".

    The enforcement lives in LockoutModelBackend; this only makes the reason
    visible to an administrator who was locked out through the API.
    """

    def clean(self):
        username = self.cleaned_data.get("username")
        if username:
            remaining = lockout.get_lockout_remaining(username)
            if remaining:
                minutes = max(1, -(-remaining // 60))
                raise ValidationError(
                    f"Too many failed login attempts. This account is locked "
                    f"for another {minutes} minutes.",
                    code="locked_out",
                )
        return super().clean()


# Always installed: it only ever *adds* an explanation when a lockout is active,
# and the lockout is a no-op when local auth is off.
admin.site.login_form = LockoutAwareAdminAuthenticationForm
