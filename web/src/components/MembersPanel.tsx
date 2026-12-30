import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { ApiError, MEMBER_ROLES, api, type Member } from "../api";
import { mayManageMembers } from "../roles";

// Spec 063: the engagement's members. Every member reads the list; an owner adds a person by
// email, changes a role and removes a member. The API decides every change (the owner role,
// the email, the role, the rule that an engagement keeps an owner) and audits it (spec 062);
// this only hides controls the API would refuse and shows the refusal when one comes anyway.

type Change =
  | { kind: "add"; email: string; role: string }
  | { kind: "role"; userId: string; role: string }
  | { kind: "remove"; userId: string };

const WHAT: Record<Change["kind"], string> = {
  add: "add the member",
  role: "change the role",
  remove: "remove the member",
};

function reason(error: unknown): string {
  if (error instanceof ApiError) return ` (${error.status}): ${error.message}`;
  return `: ${error instanceof Error ? error.message : String(error)}`;
}

function label(member: Member): string {
  return member.email ?? member.user_id;
}

/** The members of an engagement, and their management for an owner (spec 063). */
export function MembersPanel({ engagementId }: { engagementId: string }) {
  const qc = useQueryClient();
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const members = useQuery({
    queryKey: ["members", engagementId],
    queryFn: () => api.listMembers(engagementId),
  });

  const [email, setEmail] = useState("");
  const [role, setRole] = useState<string>("viewer");
  const [removing, setRemoving] = useState<string | null>(null);

  const change = useMutation({
    mutationFn: async (c: Change): Promise<void> => {
      if (c.kind === "add") await api.addMember(engagementId, c.email, c.role);
      else if (c.kind === "role") await api.changeMemberRole(engagementId, c.userId, c.role);
      else await api.removeMember(engagementId, c.userId);
    },
    onSuccess: (_data, c) => {
      if (c.kind === "add") setEmail("");
    },
    // After a refusal too: the list then shows what the API holds, for example that the
    // caller is no longer an owner.
    onSettled: () => {
      setRemoving(null);
      return qc.invalidateQueries({ queryKey: ["members", engagementId] });
    },
  });

  const canManage = me.data !== undefined && mayManageMembers(me.data, members.data);
  const busy = change.isPending;
  const sorted = [...(members.data ?? [])].sort((a, b) => label(a).localeCompare(label(b)));

  return (
    <section className="rounded border border-white/10 p-4" aria-label="Members">
      <h2 className="mb-2 font-semibold">Members</h2>
      {members.isLoading && <p className="text-sm text-[var(--muted)]">Loading…</p>}
      {members.isError && (
        <p className="text-sm text-red-400" role="alert">
          Could not load the members{reason(members.error)}{" "}
          <button type="button" className="underline" onClick={() => void members.refetch()}>
            Retry
          </button>
        </p>
      )}
      <ul className="divide-y divide-white/10">
        {sorted.map((m) => (
          <li key={m.user_id} className="flex flex-wrap items-center gap-2 py-2 text-sm" data-testid="member">
            {/* An email is another person's data: rendered as text. */}
            <span className="flex-1">
              {label(m)}
              {me.data?.id === m.user_id && <span className="text-[var(--muted)]"> (you)</span>}
            </span>
            {!canManage && <span className="text-[var(--muted)]">{m.role}</span>}
            {canManage && removing !== m.user_id && (
              <>
                <select
                  aria-label={`role of ${label(m)}`}
                  className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
                  // Controlled by the stored role: a choice shows once the list is read again.
                  value={m.role}
                  disabled={busy}
                  onChange={(e) => {
                    if (e.target.value !== m.role) {
                      change.mutate({ kind: "role", userId: m.user_id, role: e.target.value });
                    }
                  }}
                >
                  {!MEMBER_ROLES.some((r) => r === m.role) && <option value={m.role}>{m.role}</option>}
                  {MEMBER_ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="text-[var(--muted)] underline disabled:opacity-50"
                  aria-label={`remove ${label(m)}`}
                  disabled={busy}
                  onClick={() => setRemoving(m.user_id)}
                >
                  Remove
                </button>
              </>
            )}
            {canManage && removing === m.user_id && (
              <span className="flex items-center gap-2">
                Remove {label(m)}?
                <button
                  type="button"
                  className="rounded border border-white/15 px-2 py-0.5 disabled:opacity-50"
                  disabled={busy}
                  onClick={() => change.mutate({ kind: "remove", userId: m.user_id })}
                >
                  Confirm
                </button>
                <button type="button" className="underline" disabled={busy} onClick={() => setRemoving(null)}>
                  Cancel
                </button>
              </span>
            )}
          </li>
        ))}
      </ul>
      {canManage && (
        <form
          className="mt-3 flex flex-wrap items-center gap-2"
          aria-label="add member"
          onSubmit={(e) => {
            e.preventDefault();
            const trimmed = email.trim();
            // The button is disabled for these; a submit that comes another way sends nothing.
            if (trimmed === "" || busy) return;
            change.mutate({ kind: "add", email: trimmed, role });
          }}
        >
          <input
            aria-label="member email"
            className="min-w-[14rem] flex-1 rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            placeholder="email of a person who has signed in"
            value={email}
            // Not while a change runs: its success empties this field.
            disabled={busy}
            onChange={(e) => setEmail(e.target.value)}
          />
          <select
            aria-label="role"
            className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            value={role}
            disabled={busy}
            onChange={(e) => setRole(e.target.value)}
          >
            {MEMBER_ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <button
            type="submit"
            className="rounded border border-white/15 px-3 py-1 text-sm disabled:opacity-50"
            disabled={email.trim() === "" || busy}
          >
            Add member
          </button>
        </form>
      )}
      {change.isError && change.variables && (
        <p className="mt-2 text-sm text-red-400" role="alert">
          Could not {WHAT[change.variables.kind]}
          {reason(change.error)}
        </p>
      )}
    </section>
  );
}
