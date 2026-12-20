from django.db import models


class McpClient(models.Model):
    """An MCP client identity allowed to call the /mcp endpoint, acting on the
    synced Tabby config of one user.

    The token is not stored, only its SHA-256. The user's Tabby vault password
    is stored sealed for exactly that token (see secrets_store.py), so a token
    is also the only thing that opens its own record.

    allowed_groups == null  -> unrestricted (all servers, including ungrouped)
    allowed_groups == [..]  -> only servers whose Tabby profile group is listed
    """

    name = models.CharField(max_length=64, unique=True)
    user = models.ForeignKey("app.User", on_delete=models.CASCADE, related_name="mcp_clients")
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    vault_nonce = models.BinaryField(editable=False)
    vault_blob = models.BinaryField(editable=False)
    note = models.CharField(max_length=255, blank=True, default="")
    allowed_groups = models.JSONField(null=True, blank=True)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    modified_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class McpPepper(models.Model):
    """The single row (id 1) holding the server-wide secret every vault
    password is sealed with. Created the first time a client is issued and
    never changed afterwards: a different pepper makes every McpClient
    unreadable.
    """

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    value = models.BinaryField(editable=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return "MCP pepper"
