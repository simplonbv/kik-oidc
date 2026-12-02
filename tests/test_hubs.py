import pytest
from django.contrib.auth import get_user_model
from kik_os.people.models import Hub, Membership

from kik_oidc.hubs import organization_slug

from .conftest import login

User = get_user_model()

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize(
    "claim, slug",
    [
        ("leiden", "leiden"),
        (["leiden"], "leiden"),
        (["leiden", "leiden"], "leiden"),
        ({"leiden": {"id": "0b8c"}}, "leiden"),
        ({"leiden": {}}, "leiden"),
        (None, None),
        ("", ""),
        ([], None),
        (["leiden", "utrecht"], None),
        (["leiden", 1], None),
        ([["leiden"]], None),
        ({}, None),
        ({"leiden": {}, "utrecht": {}}, None),
        (42, None),
    ],
)
def test_organization_slug(claim, slug):
    assert organization_slug(claim) == slug


@pytest.mark.parametrize(
    "organization",
    ["leiden", ["leiden"], {"leiden": {"id": "0b8c-4f"}}],
)
def test_organization_claim_shapes_are_accepted(client, hub, organization):
    response = login(client, claims={"organization": organization})
    assert response.status_code == 302
    assert Membership.objects.filter(hub=hub).count() == 1


@pytest.mark.parametrize(
    "organization",
    [
        "oidc",
        "Leiden",
        ["leiden", "utrecht"],
        [],
        {"leiden": {}, "utrecht": {}},
        {},
        None,
        42,
    ],
)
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
    assert response.templates[0].name == "kik_oidc/organization_unavailable.html"
    assert not Hub.objects.filter(slug="utrecht").exists()
    assert not Membership.objects.exists()
    assert not User.objects.exists()


def test_inactive_hub_is_refused(client, hub):
    hub.is_active = False
    hub.save()
    response = login(client)
    assert response.status_code == 403
    assert response.context["organization"] == "leiden"
    assert not Membership.objects.exists()
    assert "_auth_user_id" not in client.session


@pytest.fixture
def schemas_without_creating(settings, mocker):
    settings.KIK_TENANCY = "schemas"
    settings.OIDC_CREATE_HUBS = False
    mocker.patch(
        "kik_oidc.hubs.tenancy.db_name", side_effect=lambda slug: f"org_{slug}"
    )
    return mocker.patch("kik_oidc.hubs.project_hubs.provision")


def test_no_hub_creation_refuses_unknown_organization(
    client, hub, schemas_without_creating
):
    response = login(client, claims={"organization": "utrecht"})
    assert response.status_code == 403
    assert response.context["organization"] == "utrecht"
    assert not Hub.objects.filter(slug="utrecht").exists()
    assert not User.objects.exists()
    schemas_without_creating.assert_not_called()


def test_no_hub_creation_refuses_hub_without_schema(
    client, hub, schemas_without_creating, mocker
):
    db_for = mocker.patch("kik_oidc.hubs.tenancy.db_for", return_value=None)
    response = login(client)
    assert response.status_code == 403
    assert response.context["organization"] == "leiden"
    db_for.assert_called_with("leiden", load=True)
    assert not Membership.objects.exists()
    schemas_without_creating.assert_not_called()


def test_no_hub_creation_signs_in_to_provisioned_hub(
    client, hub, schemas_without_creating, mocker
):
    mocker.patch("kik_oidc.hubs.tenancy.db_for", return_value="org_leiden")
    response = login(client, claims={"organization": ["leiden"]})
    assert response.status_code == 302
    assert Membership.objects.filter(hub=hub).exists()
    schemas_without_creating.assert_not_called()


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
