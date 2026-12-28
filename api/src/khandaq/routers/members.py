"""Engagement member management (spec 062).

Adding, re-roling and removing members needs the engagement ``owner`` role (doc 04; an org admin
is one). Reading the members stays with the engagements router and is open to any member.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response

from .. import members
from ..deps import EngagementAccess, require_engagement_role
from ..models import User
from ..schemas import MemberAdd, MemberOut, MemberRole

router = APIRouter(prefix="/api/engagements", tags=["members"])


@router.post("/{engagement_id}/members", response_model=MemberOut, status_code=201)
def add_member(
    body: MemberAdd,
    access: EngagementAccess = Depends(require_engagement_role("owner")),
) -> MemberOut:
    """Add a user who has signed in, by email. The row and its audit entry commit together."""
    try:
        member, user = members.add(
            access.session, access.engagement.id, access.user, email=body.email, role=body.role
        )
    except members.MemberError as exc:
        access.session.rollback()
        raise HTTPException(exc.status, str(exc)) from None
    out = MemberOut(user_id=user.id, role=member.role, email=user.email)
    access.session.commit()
    return out


@router.patch("/{engagement_id}/members/{user_id}", response_model=MemberOut)
def change_member_role(
    user_id: str,
    body: MemberRole,
    access: EngagementAccess = Depends(require_engagement_role("owner")),
) -> MemberOut:
    """Give a member another role."""
    try:
        member = members.change_role(
            access.session, access.engagement.id, access.user, user_id=user_id, role=body.role
        )
    except members.MemberError as exc:
        access.session.rollback()
        raise HTTPException(exc.status, str(exc)) from None
    user = access.session.get(User, user_id)
    out = MemberOut(user_id=user_id, role=member.role, email=user.email if user else None)
    access.session.commit()
    return out


@router.delete("/{engagement_id}/members/{user_id}", status_code=204)
def remove_member(
    user_id: str,
    access: EngagementAccess = Depends(require_engagement_role("owner")),
) -> Response:
    """Take a member off the engagement."""
    try:
        members.remove(access.session, access.engagement.id, access.user, user_id=user_id)
    except members.MemberError as exc:
        access.session.rollback()
        raise HTTPException(exc.status, str(exc)) from None
    access.session.commit()
    return Response(status_code=204)
