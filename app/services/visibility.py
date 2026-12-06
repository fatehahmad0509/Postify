"""Single place that decides who may see what."""
from __future__ import annotations

from ..security.accounts import Account

RANK = {"public": 0, "members": 1, "private": 2}


def is_member(viewer: Account | None) -> bool:
    """'members' means accounts that proved ownership of their email address, not anyone who filled in the form."""
    return viewer is not None and viewer.verified


def audience(viewer: Account | None) -> list[str]:
    return ["public", "members"] if is_member(viewer) else ["public"]


def can_view(viewer: Account | None, *, owner_id: int, owner_status: str, item_visibility: str,
             profile_visibility: str) -> bool:
    if viewer and viewer.is_admin:
        return True
    if viewer and viewer.id == owner_id:
        return True
    if owner_status != "active":
        return False
    level = max(RANK[item_visibility], RANK[profile_visibility])
    if level == 0:
        return True
    if level == 1:
        return is_member(viewer)
    return False
