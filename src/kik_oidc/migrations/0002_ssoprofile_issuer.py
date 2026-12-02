from typing import ClassVar

from django.db import migrations, models


def reject_legacy_profiles(apps, schema_editor):
    profiles = apps.get_model("kik_oidc", "SsoProfile").objects.using(
        schema_editor.connection.alias
    )
    if profiles.exists():
        raise RuntimeError(
            "Cannot migrate existing SSO profiles: their OIDC issuers are unknown."
        )


class Migration(migrations.Migration):
    dependencies: ClassVar[list] = [("kik_oidc", "0001_initial")]

    operations: ClassVar[list] = [
        migrations.RunPython(reject_legacy_profiles, migrations.RunPython.noop),
        migrations.AddField(
            model_name="ssoprofile", name="iss", field=models.CharField()
        ),
        migrations.AlterField(
            model_name="ssoprofile", name="sub", field=models.CharField()
        ),
        migrations.AddConstraint(
            model_name="ssoprofile",
            constraint=models.UniqueConstraint(
                fields=["iss", "sub"], name="kik_oidc_unique_iss_sub"
            ),
        ),
    ]
