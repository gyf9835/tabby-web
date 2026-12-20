from django.contrib import admin

from .models import McpClient


@admin.register(McpClient)
class McpClientAdmin(admin.ModelAdmin):
    # The token is not stored, and neither its hash nor the sealed vault
    # password is anything to read or edit here.
    list_display = ("name", "note", "user", "enabled", "allowed_groups", "created_at")
    list_filter = ("enabled", "user")
    list_editable = ("enabled",)
    readonly_fields = ("created_at", "modified_at")
    search_fields = ("name", "note", "user__username")
