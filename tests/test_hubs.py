import pytest
from django.contrib.auth import get_user_model
from kik_os.people.models import Hub, Membership

from .conftest import login

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize("organization", [["leiden"], "oidc"])
def test_invalid_organization_is_rejected(client, hub, organization):
    response = login(client, claims={"organization": organization})
    assert response.status_code == 403
    assert not Membership.objects.exists()


def test_single_hub_mode_rejects_unknown_organization_without_creating_hub(
    client, hub, settings
):
    settings.KIK_TENANCY = "single"
    response = login(client, claims={"organization": "utrecht"})
    assert response.status_code == 403
    assert not Hub.objects.filter(slug="utrecht").exists()
    assert not Membership.objects.exists()


def test_schema_mode_creates_and_provisions_hub(client, hub, settings, mocker):
    settings.KIK_TENANCY = "schemas"
    mocker.patch(
        "kik_oidc.hubs.tenancy.db_name", side_effect=lambda slug: f"org_{slug}"
    )
    mocker.patch("kik_oidc.hubs.tenancy.db_for", return_value=None)
    provision = mocker.patch("kik_oidc.hubs.project_hubs.provision")

    response = login(client, claims={"organization": "utrecht"})

    assert response.status_code == 302
    new_hub = Hub.objects.get(slug="utrecht")
    assert new_hub.name == "Utrecht"
    provision.assert_called_once_with(new_hub)


def test_schema_collision_rejected(client, hub, settings):
    Hub.objects.create(name="Existing", slug="a-b")
    settings.KIK_TENANCY = "schemas"
    response = login(client, claims={"organization": "a_b"})
    assert response.status_code == 403
