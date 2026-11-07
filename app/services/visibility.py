"""Single place that decides who may see what."""
from __future__ import annotations

from ..security.accounts import Account

RANK = {"public": 0, "members": 1, "private": 2}


def audience(viewer: Account | None) -> list[str]:
    return ["public", "members"] if viewer else ["public"]


def can_view(viewer: Account | None, *, owner_id: int, owner_status: str, item_visibility: str,
             profile_visibility: str, item_status: str = "active") -> bool:
    if viewer and viewer.is_admin:
        return True
    if item_status != "active":
        return False
    if viewer and viewer.id == owner_id:
        return True
    if owner_status != "active":
        return False
    level = max(RANK[item_visibility], RANK[profile_visibility])
    if level == 0:
        return True
    if level == 1:
        return viewer is not None
    return False
