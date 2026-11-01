"""TAXII 2.1 polling (OASIS taxii2-client, synchronous: run it in a thread)."""

from __future__ import annotations

from typing import Any

import requests
from taxii2client.v21 import ApiRoot, as_pages

PAGE_SIZE = 1_000


class TaxiiError(RuntimeError):
    pass


class BearerAuth(requests.auth.AuthBase):
    def __init__(self, token: str) -> None:
        self._token = token

    def __call__(self, request: requests.PreparedRequest) -> requests.PreparedRequest:
        request.headers["Authorization"] = f"Bearer {self._token}"
        return request


def fetch_objects(
    api_root_url: str,
    collection: str,
    *,
    user: str | None = None,
    password: str | None = None,
    token: str | None = None,
    added_after: str | None = None,
    verify: bool = True,
    max_objects: int,
) -> list[dict[str, Any]]:
    """All objects of a collection (matched by ID or title), optionally only newer ones."""
    auth = BearerAuth(token) if token else None
    root = ApiRoot(api_root_url, user=user, password=password, auth=auth, verify=verify)
    target = next((c for c in root.collections if collection in (c.id, c.title)), None)
    if target is None:
        titles = ", ".join(sorted(str(c.title) for c in root.collections))
        raise TaxiiError(f"collection {collection!r} not found; available: {titles}")
    filters: dict[str, Any] = {"added_after": added_after} if added_after else {}
    objects: list[dict[str, Any]] = []
    for envelope in as_pages(target.get_objects, per_request=PAGE_SIZE, **filters):
        objects.extend(envelope.get("objects") or [])
        if len(objects) > max_objects:
            raise TaxiiError(f"collection returned more than {max_objects} objects")
    return objects
