from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


def discard_plaintext_clients(apps, schema_editor):
    """Clients from before per-token vault passwords kept their token in the
    clear and had no vault password: nothing of them can carry over."""
    apps.get_model("mcp_server", "McpClient").objects.all().delete()


class Migration(migrations.Migration):
    dependencies = [
        ("mcp_server", "0001_initial"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    # The existing rows go first: the user and token_hash columns can only be
    # added to an empty table.
    operations = [
        migrations.RunPython(discard_plaintext_clients, migrations.RunPython.noop),
        migrations.RemoveField(model_name="mcpclient", name="token"),
        migrations.AddField(
            model_name="mcpclient",
            name="user",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="mcp_clients",
                to=settings.AUTH_USER_MODEL,
            ),
        ),
        migrations.AddField(
            model_name="mcpclient",
            name="token_hash",
            field=models.CharField(editable=False, max_length=64, unique=True),
        ),
        migrations.AddField(model_name="mcpclient", name="vault_nonce", field=models.BinaryField(editable=False)),
        migrations.AddField(model_name="mcpclient", name="vault_blob", field=models.BinaryField(editable=False)),
        migrations.AddField(
            model_name="mcpclient",
            name="note",
            field=models.CharField(blank=True, default="", max_length=255),
        ),
        migrations.CreateModel(
            name="McpPepper",
            fields=[
                ("id", models.PositiveSmallIntegerField(default=1, primary_key=True, serialize=False)),
                ("value", models.BinaryField(editable=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
        ),
    ]
