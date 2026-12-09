from typing import ClassVar

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies: ClassVar[list] = [("kik_oidc", "0002_ssoprofile_issuer")]

    operations: ClassVar[list] = [
        migrations.AddField(
            model_name="oidccredential",
            name="access_token",
            field=models.TextField(blank=True, default=""),
        ),
    ]
