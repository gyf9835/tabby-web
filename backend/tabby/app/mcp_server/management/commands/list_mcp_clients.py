from django.core.management.base import BaseCommand
from django.utils import timezone

from tabby.app.mcp_server.models import McpClient


class Command(BaseCommand):
    help = "List the MCP clients. Tokens are not stored, so they cannot be listed."

    def handle(self, *args, **opts):
        clients = list(McpClient.objects.select_related("user").order_by("name"))
        if not clients:
            self.stdout.write("no MCP clients")
            return
        width = max(len(c.name) for c in clients)
        user_width = max(len(c.user.username) for c in clients)
        for c in clients:
            groups = ", ".join(c.allowed_groups) if c.allowed_groups is not None else "(all)"
            created = timezone.localtime(c.created_at).strftime("%Y-%m-%d %H:%M")
            state = "enabled " if c.enabled else "DISABLED"
            self.stdout.write(
                f"{c.name.ljust(width)}  user {c.user.username.ljust(user_width)}  {state}  "
                f"groups: {groups}  created: {created}  note: {c.note or '-'}"
            )
