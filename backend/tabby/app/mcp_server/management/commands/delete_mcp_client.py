import sys

from django.core.management.base import BaseCommand, CommandError

from tabby.app.mcp_server.models import McpClient


class Command(BaseCommand):
    help = "Delete an MCP client. Its token stops working at once."

    def add_arguments(self, parser):
        parser.add_argument("name")
        parser.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    def handle(self, *args, **opts):
        client = McpClient.objects.filter(name=opts["name"]).first()
        if client is None:
            raise CommandError(f"there is no MCP client named '{opts['name']}'")
        if not opts["yes"]:
            if not sys.stdin.isatty():
                raise CommandError(f"refusing to delete '{client.name}' without --yes (stdin is not a terminal)")
            answer = input(f"Delete MCP client '{client.name}'? Its token stops working at once. [y/N] ")
            if answer.strip().lower() not in ("y", "yes"):
                self.stdout.write("aborted")
                return
        client.delete()
        self.stdout.write(self.style.SUCCESS(f"MCP client '{client.name}' deleted"))
