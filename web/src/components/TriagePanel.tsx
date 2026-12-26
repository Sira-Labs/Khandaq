import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { ApiError, FINDING_STATUSES, api, type Finding } from "../api";
import { mayTriage } from "../roles";

// Spec 061: the triage control of a finding's drawer. The API decides every change (role, status,
// note, engagement state) and audits it (spec 060); this only hides a control the API would
// refuse and shows the refusal when one comes anyway. The note is sent and kept nowhere here.

export const NOTE_MAX = 500;

function refusal(error: unknown): string {
  if (error instanceof ApiError) return `Could not set the status (${error.status}): ${error.message}`;
  return `Could not set the status: ${error instanceof Error ? error.message : String(error)}`;
}

function TriageForm({
  engagementId,
  finding,
  onTriaged,
}: {
  engagementId: string;
  finding: Finding;
  onTriaged: (f: Finding) => void;
}) {
  const qc = useQueryClient();
  const [status, setStatus] = useState(finding.status);
  const [note, setNote] = useState("");
  const [done, setDone] = useState<string | null>(null);

  const triage = useMutation({
    mutationFn: () => {
      const trimmed = note.trim();
      return api.triageFinding(engagementId, finding.id, status, trimmed === "" ? undefined : trimmed);
    },
    onSuccess: (answered) => {
      setNote("");
      setStatus(answered.status);
      setDone(answered.status);
      onTriaged(answered);
      void qc.invalidateQueries({ queryKey: ["findings", engagementId] });
    },
  });

  // The API counts the note it stores: the trimmed one, in code points (a character outside the
  // basic plane is one, though two UTF-16 units here).
  const tooLong = [...note.trim()].length > NOTE_MAX;
  const unchanged = status === finding.status;

  return (
    <form
      className="mt-2 flex flex-wrap items-center gap-2"
      aria-label="triage"
      onSubmit={(e) => {
        e.preventDefault();
        // The button is disabled for these; a submit that reaches the form another way sends nothing.
        if (unchanged || tooLong || triage.isPending) return;
        setDone(null);
        triage.mutate();
      }}
    >
      <select
        aria-label="new status"
        className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
        value={status}
        onChange={(e) => setStatus(e.target.value)}
      >
        {/* A status this console does not know is still shown as the finding's own. */}
        {!FINDING_STATUSES.some((s) => s === finding.status) && (
          <option value={finding.status}>{finding.status}</option>
        )}
        {FINDING_STATUSES.map((s) => (
          <option key={s} value={s}>
            {s}
          </option>
        ))}
      </select>
      <input
        aria-label="triage note"
        className="min-w-[14rem] flex-1 rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
        placeholder="why (optional, kept in the audit log)"
        value={note}
        onChange={(e) => setNote(e.target.value)}
      />
      <button
        type="submit"
        className="rounded border border-white/15 px-3 py-1 text-sm disabled:opacity-50"
        disabled={unchanged || tooLong || triage.isPending}
      >
        Set status
      </button>
      {tooLong && <p className="w-full text-sm text-amber-300">A note is at most {NOTE_MAX} characters.</p>}
      {triage.error && (
        <p className="w-full text-sm text-red-400" role="alert">
          {refusal(triage.error)}
        </p>
      )}
      {done && !triage.error && (
        <p className="w-full text-sm text-green-400" role="status">
          Status set to {done}.
        </p>
      )}
    </form>
  );
}

/** The triage line of a finding's drawer: the form for an owner or analyst of an open
 * engagement, the reason for anyone else, and nothing while the role is unknown. */
export function TriagePanel({
  engagementId,
  finding,
  onTriaged,
}: {
  engagementId: string;
  finding: Finding;
  onTriaged: (f: Finding) => void;
}) {
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  // The engagement page's query key, so a close made there is the state read here.
  const engagement = useQuery({
    queryKey: ["eng", engagementId],
    queryFn: () => api.getEngagement(engagementId),
  });
  const needsMembers =
    me.data !== undefined && me.data.org_role !== "admin" && me.data.org_role !== "read_only";
  const members = useQuery({
    queryKey: ["members", engagementId],
    queryFn: () => api.listMembers(engagementId),
    enabled: needsMembers,
  });

  // A read that failed is said, with a way to try again: silence would look like "no control".
  const failed = [me, engagement, members].filter((q) => q.isError);
  if (failed.length > 0) {
    const first = failed[0].error;
    const why =
      first instanceof ApiError ? ` (${first.status}): ${first.message}` : first ? `: ${first.message}` : "";
    return (
      <p className="mt-2 text-sm text-red-400" role="alert">
        Could not check whether you may set a status{why}{" "}
        <button
          type="button"
          className="underline"
          onClick={() => failed.forEach((q) => void q.refetch())}
        >
          Retry
        </button>
      </p>
    );
  }
  if (!me.data || !engagement.data) return null;
  if (needsMembers && members.data === undefined) return null;

  if (!mayTriage(me.data, members.data)) {
    return (
      <p className="mt-2 text-sm text-[var(--muted)]">
        Setting a status needs the engagement owner or analyst role.
      </p>
    );
  }
  if (engagement.data.state === "closed") {
    return <p className="mt-2 text-sm text-[var(--muted)]">A closed engagement takes no new status.</p>;
  }
  // Keyed by the finding: another finding's drawer starts from that finding's status and no note.
  return <TriageForm key={finding.id} engagementId={engagementId} finding={finding} onTriaged={onTriaged} />;
}
