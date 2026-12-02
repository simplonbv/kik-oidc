import re
import threading

from django.conf import settings
from django.db import transaction
from django.utils.text import slugify
from kik_os import people, tenancy
from kik_os.project import hubs as project_hubs

_locks = {}
_locks_guard = threading.Lock()
_valid_slug = re.compile(r"[a-z0-9][a-z0-9-]*\Z")


class OrganizationUnavailable(Exception):
    """The sign-in names a valid organization that has no usable hub here:
    unknown, inactive, or (with schema tenancy) without its schema, and this
    installation does not create hubs on sign-in."""

    def __init__(self, organization):
        super().__init__(organization)
        self.organization = organization


def create_hubs():
    """Whether a sign-in may create and provision a missing hub
    (``OIDC_CREATE_HUBS``, default ``True``; only with schema tenancy)."""
    return bool(getattr(settings, "OIDC_CREATE_HUBS", True))


def organization_slug(claim):
    """The one organization *claim* names, or ``None``.

    Accepted shapes: a string; a list of strings; an object whose keys are the
    organization aliases (Keycloak Organizations). It must name exactly one
    organization; repeating the same one is allowed."""
    if isinstance(claim, str):
        names = {claim}
    elif isinstance(claim, list):
        if not all(isinstance(name, str) for name in claim):
            return None
        names = set(claim)
    elif isinstance(claim, dict):
        names = set(claim)
    else:
        return None
    if len(names) != 1:
        return None
    (name,) = names
    return name if isinstance(name, str) else None


def _valid(organization):
    if not isinstance(organization, str) or not organization or len(organization) > 100:
        return False
    if organization != slugify(organization) or not _valid_slug.fullmatch(organization):
        return False
    if organization in project_hubs.RESERVED or organization == "oidc":
        return False
    if not project_hubs.enabled():
        return True
    schema = tenancy.db_name(organization)
    if len(schema.encode()) > 63:
        return False
    # org_ uses '-' and '_' interchangeably: reject an ambiguous assignment
    # rather than putting two organizations' data in one schema.
    hub_model = people.hub_model()
    for slug in hub_model.objects.exclude(slug=organization).values_list(
        "slug", flat=True
    ):
        if tenancy.db_name(slug) == schema:
            return False
    return True


def _hub_lock(hub):
    with _locks_guard:
        return _locks.setdefault(hub.pk, threading.Lock())


def ensure_hub(user, organization):
    """Make *user* a member of the hub their ``organization`` claim names.

    Returns ``False`` for an inactive user or an unusable claim. Raises
    :class:`OrganizationUnavailable` when the claim is valid but the hub is
    unknown or inactive, or its schema is missing while hubs are not created
    on sign-in (``OIDC_CREATE_HUBS = False``)."""
    organization = organization_slug(organization)
    if not user.is_active or organization is None or not _valid(organization):
        return False
    hub_model = people.hub_model()
    membership_model = people.membership_model()
    create = project_hubs.enabled() and create_hubs()
    with transaction.atomic():
        if create:
            hub, _ = hub_model.objects.get_or_create(
                slug=organization,
                defaults={"name": organization.capitalize()},
            )
        else:
            hub = hub_model.objects.filter(slug=organization).first()
        if hub is None or not hub.is_active:
            raise OrganizationUnavailable(organization)
        if (
            project_hubs.enabled()
            and not create
            and tenancy.db_for(hub.slug, load=True) is None
        ):
            # Hubs are provisioned elsewhere (a deployment's hub list) and
            # this one's schema is not there yet.
            raise OrganizationUnavailable(organization)
        membership_model.objects.get_or_create(
            user=user,
            defaults={
                "role": membership_model.ROLE_MEMBER,
                "state": membership_model.STATE_ACCEPTED,
            },
            **{membership_model.HUB_FIELD: hub},
        )
        if not people.is_member(user, hub):
            return False
    if create and tenancy.db_for(hub.slug, load=False) is None:
        # Schema setup must not hold the central transaction open. Lock per hub
        # in this process; concurrent first logins may use their DB advisory
        # locks too if the installation runs multiple workers.
        with _hub_lock(hub):
            if tenancy.db_for(hub.slug, load=False) is None:
                project_hubs.provision(hub)
    return True
