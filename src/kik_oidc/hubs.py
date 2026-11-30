import re
import threading

from django.db import transaction
from django.utils.text import slugify
from kik_os import people, tenancy
from kik_os.project import hubs as project_hubs

_locks = {}
_locks_guard = threading.Lock()
_valid_slug = re.compile(r"[a-z0-9][a-z0-9-]*\Z")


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
    for slug in hub_model.objects.exclude(slug=organization).values_list("slug", flat=True):
        if tenancy.db_name(slug) == schema:
            return False
    return True


def _hub_lock(hub):
    with _locks_guard:
        return _locks.setdefault(hub.pk, threading.Lock())


def ensure_hub(user, organization):
    if not user.is_active or not _valid(organization):
        return False
    hub_model = people.hub_model()
    membership_model = people.membership_model()
    with transaction.atomic():
        if project_hubs.enabled():
            hub, _ = hub_model.objects.get_or_create(
                slug=organization,
                defaults={"name": organization.capitalize()},
            )
        else:
            hub = hub_model.objects.filter(slug=organization).first()
        if hub is None or not hub.is_active:
            return False
        _, created_membership = membership_model.objects.get_or_create(
            user=user,
            defaults={
                "role": membership_model.ROLE_MEMBER,
                "state": membership_model.STATE_ACCEPTED,
            },
            **{membership_model.HUB_FIELD: hub},
        )
        if not people.is_member(user, hub):
            return False
    if project_hubs.enabled() and tenancy.db_for(hub.slug, load=False) is None:
        # Schema setup must not hold the central transaction open. Lock per hub
        # in this process; concurrent first logins may use their DB advisory
        # locks too if the installation runs multiple workers.
        with _hub_lock(hub):
            if tenancy.db_for(hub.slug, load=False) is None:
                project_hubs.provision(hub)
    return True
