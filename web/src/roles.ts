import type { Me, Member } from "./api";

// The console's view of the API's effective engagement role (`deps.effective_role`, spec 002):
// an org admin is an owner of every engagement, an org read_only user is capped to viewer, and
// otherwise the engagement's member row names the role. Writers of the engagement's records
// (trace import, spec 052; detections, spec 054) are an owner or an operator; a finding's status
// (spec 060, 061) is set by an owner or an analyst.

/** Whether the signed-in user may write engagement records (owner or operator; an org admin). */
export function mayWrite(me: Me, members: Member[] | undefined): boolean {
  if (me.org_role === "admin") return true;
  if (me.org_role === "read_only") return false;
  const member = (members ?? []).find((m) => m.user_id === me.id);
  return member?.role === "owner" || member?.role === "operator";
}

/** Whether the signed-in user may set a finding's status (owner or analyst; an org admin). */
export function mayTriage(me: Me, members: Member[] | undefined): boolean {
  if (me.org_role === "admin") return true;
  if (me.org_role === "read_only") return false;
  const member = (members ?? []).find((m) => m.user_id === me.id);
  return member?.role === "owner" || member?.role === "analyst";
}

/** Whether the signed-in user may manage the engagement's members (owner; an org admin). */
export function mayManageMembers(me: Me, members: Member[] | undefined): boolean {
  if (me.org_role === "admin") return true;
  if (me.org_role === "read_only") return false;
  return (members ?? []).find((m) => m.user_id === me.id)?.role === "owner";
}
