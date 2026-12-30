import { describe, expect, it } from "vitest";

import type { Me, Member } from "../api";
import { mayManageMembers, mayTriage, mayWrite } from "../roles";

// Spec 061: who may set a finding's status, as the console sees the API's effective role.
const me = (org_role: string): Me => ({
  id: "usr_1",
  email: "someone@example.test",
  display_name: null,
  org_role,
  csrf_token: null,
  auth: "session",
});
const as = (role: string): Member[] => [{ user_id: "usr_1", role, email: null }];

describe("mayTriage", () => {
  it("is an owner or an analyst of the engagement", () => {
    expect(mayTriage(me("member"), as("owner"))).toBe(true);
    expect(mayTriage(me("member"), as("analyst"))).toBe(true);
    expect(mayTriage(me("member"), as("operator"))).toBe(false);
    expect(mayTriage(me("member"), as("viewer"))).toBe(false);
  });

  it("is not someone who is no member, or whose membership is unknown", () => {
    expect(mayTriage(me("member"), [{ user_id: "usr_2", role: "owner", email: null }])).toBe(false);
    expect(mayTriage(me("member"), undefined)).toBe(false);
  });

  it("follows the org role first: an admin may, a read-only user may not", () => {
    expect(mayTriage(me("admin"), undefined)).toBe(true);
    expect(mayTriage(me("read_only"), as("owner"))).toBe(false);
  });

  it("differs from writing records: an operator writes but does not triage, an analyst the reverse", () => {
    expect(mayWrite(me("member"), as("operator"))).toBe(true);
    expect(mayWrite(me("member"), as("analyst"))).toBe(false);
  });
});

// Spec 063: who may manage an engagement's members.
describe("mayManageMembers", () => {
  it("is the engagement's owner only", () => {
    expect(mayManageMembers(me("member"), as("owner"))).toBe(true);
    for (const role of ["operator", "analyst", "viewer"]) {
      expect(mayManageMembers(me("member"), as(role))).toBe(false);
    }
  });

  it("is not someone who is no member, or whose membership is unknown", () => {
    expect(mayManageMembers(me("member"), [{ user_id: "usr_2", role: "owner", email: null }])).toBe(false);
    expect(mayManageMembers(me("member"), undefined)).toBe(false);
  });

  it("follows the org role first: an admin may, a read-only user may not", () => {
    expect(mayManageMembers(me("admin"), undefined)).toBe(true);
    expect(mayManageMembers(me("read_only"), as("owner"))).toBe(false);
  });
});
