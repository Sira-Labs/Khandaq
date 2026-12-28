"""Engagement members (spec 062): an owner adds, re-roles and removes members, audited.

Doc 04 gives the engagement owner "manage members" and lists member changes among the audited
actions. Every change here and its audit entry are written in the caller's transaction, under
the engagement's advisory lock, so concurrent changes are ordered and an engagement cannot lose
its last owner to two requests that each saw the other's owner still in place. The caller's
owner role is checked again under that lock: a request that waited behind its caller's own
demotion writes nothing.
"""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit
from .ledger import lock_engagement
from .models import EngagementMember, User

ROLES = ("owner", "operator", "analyst", "viewer")
EMAIL_MAX = 320

ADDED = "member.added"
ROLE_CHANGED = "member.role_changed"
REMOVED = "member.removed"

NO_OWNER_LEFT = "an engagement keeps at least one owner: make another member owner first"


class MemberError(Exception):
    """A refused membership change, with the HTTP status the route answers."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status


def _role(role: object) -> str:
    if not isinstance(role, str) or role not in ROLES:
        raise MemberError(422, f"role must be one of: {', '.join(ROLES)}")
    return role


def _storable(value: str) -> bool:
    """Whether Postgres can take the text as a parameter: no NUL and no unpaired surrogate.
    Either would fail in the driver, as a 500, instead of matching nothing."""
    return "\x00" not in value and not any("\ud800" <= ch <= "\udfff" for ch in value)


def _email(email: object) -> str:
    cleaned = email.strip() if isinstance(email, str) else ""
    if not cleaned or len(cleaned) > EMAIL_MAX:
        raise MemberError(422, f"email must be 1 to {EMAIL_MAX} characters")
    if not _storable(cleaned):
        raise MemberError(422, "email holds a character that cannot be stored")
    return cleaned


def _lock_as_owner(session: Session, engagement_id: str, actor: User) -> None:
    """Take the engagement's lock, then check again that the actor is its owner.

    The route's role check ran before the lock. A request that waited for the lock behind the
    change that demoted or removed its caller must not write: the caller's rights are read
    again here, from the database and not from rows loaded earlier, and judged as
    ``deps.effective_role`` judges them.
    """
    lock_engagement(session, engagement_id)
    org_role = session.execute(select(User.org_role).where(User.id == actor.id)).scalar_one()
    if org_role == "admin":
        return
    role = session.execute(
        select(EngagementMember.role).where(
            EngagementMember.engagement_id == engagement_id,
            EngagementMember.user_id == actor.id,
        )
    ).scalar_one_or_none()
    if role is None:
        raise MemberError(403, "no access to this engagement")
    if org_role == "read_only" or role != "owner":
        raise MemberError(403, "requires one of: owner")


def _user_by_email(session: Session, email: str) -> User | None:
    """The user with this email, compared without case. Two users whose emails differ only in
    case are told apart by the exact spelling; without an exact match there is no answer."""
    rows = session.scalars(select(User).where(func.lower(User.email) == email.lower())).all()
    if len(rows) == 1:
        return rows[0]
    return next((u for u in rows if u.email == email), None)


def _effective_owners(session: Session, engagement_id: str) -> set[str]:
    """The users who are effectively owners through their membership: an ``owner`` row whose
    user is not org ``read_only`` (that org role caps every engagement role, spec 002)."""
    rows = session.execute(
        select(EngagementMember.user_id)
        .join(User, User.id == EngagementMember.user_id)
        .where(
            EngagementMember.engagement_id == engagement_id,
            EngagementMember.role == "owner",
            User.org_role != "read_only",
        )
    ).all()
    return {row[0] for row in rows}


def _member(session: Session, engagement_id: str, user_id: str) -> EngagementMember:
    member = (
        session.get(EngagementMember, (engagement_id, user_id), populate_existing=True)
        if _storable(user_id)
        else None
    )
    if member is None:
        raise MemberError(404, "not a member of this engagement")
    return member


def add(
    session: Session, engagement_id: str, actor: User, *, email: object, role: object
) -> tuple[EngagementMember, User]:
    """Add the signed-in user with ``email`` as a member. Commits nothing: the caller does."""
    role = _role(role)
    email = _email(email)
    _lock_as_owner(session, engagement_id, actor)
    user = _user_by_email(session, email)
    if user is None:
        raise MemberError(404, "no user with this email has signed in yet")
    existing = session.get(EngagementMember, (engagement_id, user.id), populate_existing=True)
    if existing is not None:
        raise MemberError(409, f"already a member with role {existing.role}")
    member = EngagementMember(engagement_id=engagement_id, user_id=user.id, role=role)
    session.add(member)
    audit.record(
        session,
        action=ADDED,
        actor=actor,
        engagement_id=engagement_id,
        detail={"user_id": user.id, "role": role},
    )
    return member, user


def change_role(
    session: Session, engagement_id: str, actor: User, *, user_id: str, role: object
) -> EngagementMember:
    """Give a member another role. The role they have changes nothing and audits nothing."""
    role = _role(role)
    _lock_as_owner(session, engagement_id, actor)
    member = _member(session, engagement_id, user_id)
    before = member.role
    if before == role:
        return member
    if before == "owner" and _effective_owners(session, engagement_id) == {user_id}:
        raise MemberError(409, NO_OWNER_LEFT)
    member.role = role
    audit.record(
        session,
        action=ROLE_CHANGED,
        actor=actor,
        engagement_id=engagement_id,
        detail={"user_id": user_id, "before": before, "after": role},
    )
    return member


def remove(session: Session, engagement_id: str, actor: User, *, user_id: str) -> None:
    """Take a member off the engagement."""
    _lock_as_owner(session, engagement_id, actor)
    member = _member(session, engagement_id, user_id)
    if member.role == "owner" and _effective_owners(session, engagement_id) == {user_id}:
        raise MemberError(409, NO_OWNER_LEFT)
    role = member.role
    session.delete(member)
    audit.record(
        session,
        action=REMOVED,
        actor=actor,
        engagement_id=engagement_id,
        detail={"user_id": user_id, "role": role},
    )
