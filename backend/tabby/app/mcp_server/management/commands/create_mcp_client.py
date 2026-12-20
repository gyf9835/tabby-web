import getpass
import sys

from django.core.management.base import BaseCommand, CommandError

from tabby.app.mcp_server import profiles, secrets_store
from tabby.app.mcp_server.models import McpClient
from tabby.app.models import User

GROUPS_HELP = (
    "comma-separated Tabby group names or ids this client may use "
    "(a parent group includes its subgroups; 'ungrouped' for servers "
    "without a group). Empty = unrestricted. Left out = keep as it is."
)
ONE_NAME_ONE_TOKEN = "One name is one token: agents sharing a name share it."


def _groups(value):
    return [g.strip() for g in value.split(",") if g.strip()] or None


def _stdin_secret(what: str) -> str:
    """With no terminal, secrets come from stdin, one per line."""
    line = sys.stdin.readline()
    if not line:
        raise CommandError(f"stdin ended before the {what} line")
    return line.rstrip("\r\n")


class Command(BaseCommand):
    help = (
        "Create an MCP client token for a user, optionally restricted to Tabby "
        "profile groups. A new client needs the user's Tabby vault password, "
        "which is sealed for the token; an existing name is updated without it."
    )

    def add_arguments(self, parser):
        parser.add_argument("name")
        parser.add_argument(
            "--user",
            default=None,
            help="the user whose synced Tabby config the client uses (may be left out when there is only one)",
        )
        parser.add_argument("--groups", default=None, help=GROUPS_HELP)
        parser.add_argument("--note", default=None, help="a remark for list_mcp_clients, e.g. who uses this token")
        parser.add_argument("--disable", action="store_true", help="leave the client disabled (the default enables it)")
        secret = parser.add_mutually_exclusive_group()
        secret.add_argument(
            "--reencrypt",
            action="store_true",
            help=(
                "the Tabby vault password changed: seal the new one for the unchanged "
                "token (asks for the current token and the new password)"
            ),
        )
        secret.add_argument(
            "--rotate",
            action="store_true",
            help="issue a new token (asks for the vault password); the current one stops working at once",
        )

    def handle(self, *args, **opts):
        name = opts["name"].strip()
        if not name or len(name) > 64:
            raise CommandError("a client name has 1 to 64 characters")
        client = McpClient.objects.select_related("user").filter(name=name).first()
        if client is None:
            if opts["reencrypt"] or opts["rotate"]:
                raise CommandError(f"there is no MCP client named '{name}' to re-encrypt or rotate")
            self._create(name, opts)
        else:
            self._check_owner(client, opts["user"])
            if opts["reencrypt"]:
                self._reencrypt(client, opts)
            elif opts["rotate"]:
                self._rotate(client, opts)
            else:
                self._update(client, opts)

    # -------------------------------------------------------------- actions

    def _create(self, name, opts):
        client = McpClient(
            name=name,
            user=self._user(opts["user"]),
            allowed_groups=_groups(opts["groups"] or ""),
            note=opts["note"] or "",
            enabled=not opts["disable"],
        )
        try:
            token = secrets_store.issue(client, self._password())
        except profiles.WorkspaceError as e:
            raise CommandError(f"no MCP client was created: {e}")
        self.stdout.write(self.style.SUCCESS(f"MCP client '{name}' created for user '{client.user.username}'"))
        self._describe(client)
        self._print_token(token)

    def _update(self, client, opts):
        self._apply(client, opts)
        client.save()
        self.stdout.write(self.style.WARNING(f"MCP client '{client.name}' updated: this is the existing token, it is unchanged"))
        self.stdout.write(ONE_NAME_ONE_TOKEN)
        self._describe(client)

    def _reencrypt(self, client, opts):
        if sys.stdin.isatty():
            token = self._prompt("Current MCP token")
            password = self._prompt("Tabby vault password")
        else:
            password = _stdin_secret("vault password")
            token = _stdin_secret("current token")
        token = token.strip()
        if not secrets_store.token_matches(client, token):
            raise CommandError(f"that is not the token of MCP client '{client.name}'; nothing was changed")
        try:
            secrets_store.issue(client, self._checked(password), token)
        except profiles.WorkspaceError as e:
            raise CommandError(f"MCP client '{client.name}' is left as it was: {e}")
        self._apply(client, opts)
        client.save()
        self.stdout.write(self.style.SUCCESS(f"MCP client '{client.name}' re-encrypted: same token, new vault password"))
        self._describe(client)

    def _rotate(self, client, opts):
        try:
            token = secrets_store.issue(client, self._password())
        except profiles.WorkspaceError as e:
            raise CommandError(f"MCP client '{client.name}' is left as it was, token NOT rotated: {e}")
        self._apply(client, opts)
        client.save()
        self.stdout.write(self.style.SUCCESS(f"MCP client '{client.name}' rotated: the old token stopped working at once"))
        self._describe(client)
        self._print_token(token)

    # -------------------------------------------------------------- helpers

    def _apply(self, client, opts):
        """A left-out option keeps its value; enabled follows --disable."""
        if opts["groups"] is not None:
            client.allowed_groups = _groups(opts["groups"])
        if opts["note"] is not None:
            client.note = opts["note"]
        client.enabled = not opts["disable"]

    def _user(self, username):
        """The one active user, unless --user names one of several."""
        if username:
            user = User.objects.filter(username__iexact=username).first()
            if user is None:
                raise CommandError(f"there is no user named '{username}'")
            if not user.is_active:
                raise CommandError(f"user '{user.username}' is disabled")
            return user
        active = list(User.objects.filter(is_active=True).order_by("username"))
        if not active:
            raise CommandError("there is no active user: create one and sync a Tabby config first")
        if len(active) > 1:
            names = ", ".join(u.username for u in active[:20])
            raise CommandError(f"several users exist, pass --user <username> (one of: {names})")
        return active[0]

    def _check_owner(self, client, username):
        if username and not client.user.username.lower() == username.strip().lower():
            raise CommandError(
                f"MCP client '{client.name}' belongs to user '{client.user.username}'; "
                "delete and recreate it to change the owner"
            )

    def _password(self) -> str:
        if sys.stdin.isatty():
            return self._checked(self._prompt("Tabby vault password"))
        return self._checked(_stdin_secret("vault password"))

    @staticmethod
    def _prompt(what: str) -> str:
        """Reads a secret from the terminal without echoing it."""
        try:
            return getpass.getpass(f"{what}: ")
        except EOFError:
            raise CommandError(f"no {what.lower()} was given")

    @staticmethod
    def _checked(password: str) -> str:
        if not password:
            raise CommandError("the vault password is empty")
        return password

    def _describe(self, client):
        groups = ", ".join(client.allowed_groups) if client.allowed_groups is not None else "(all)"
        self.stdout.write(
            f"user: {client.user.username}  enabled: {'yes' if client.enabled else 'no'}  "
            f"allowed_groups: {groups}  note: {client.note or '-'}"
        )

    def _print_token(self, token: str):
        self.stdout.write("The token is shown only now and cannot be retrieved later.")
        self.stdout.write(f"token: {token}")
