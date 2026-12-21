import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";

import { ApiError, api, type Me, type Member } from "../api";

// The trace import form in the console (spec 052): an engagement owner or operator hands an
// OpenTelemetry GenAI or Langfuse export to the import route of spec 049 — pasted or as a chosen
// JSON file. The export is the request's body and the API decides everything: the source, the
// counts, the refusals. The console parses nothing and keeps nothing.

/** Whether the signed-in user may import, mirroring the API's effective role (`deps.effective_role`):
 * an org admin is an owner of every engagement, an org read_only user is capped to viewer, and
 * otherwise the engagement's member row names the role — `owner` or `operator` may import. */
export function mayImport(me: Me, members: Member[] | undefined): boolean {
  if (me.org_role === "admin") return true;
  if (me.org_role === "read_only") return false;
  const member = (members ?? []).find((m) => m.user_id === me.id);
  return member?.role === "owner" || member?.role === "operator";
}

function refusal(error: unknown): string {
  if (error instanceof ApiError) return `Import refused (${error.status}): ${error.message}`;
  return `Import failed: ${error instanceof Error ? error.message : String(error)}`;
}

/** The import form inside the Traces block (spec 052). Nothing is shown while the role is
 * unknown: the form is fail-closed and the panel claims nothing about a user it cannot place. */
export function TraceImportForm({ engagementId, state }: { engagementId: string; state: string }) {
  const qc = useQueryClient();
  const field = useRef<HTMLInputElement>(null);
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);

  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const needsMembers =
    me.data !== undefined && me.data.org_role !== "admin" && me.data.org_role !== "read_only";
  const members = useQuery({
    queryKey: ["members", engagementId],
    queryFn: () => api.listMembers(engagementId),
    enabled: needsMembers,
  });

  const clearFile = () => {
    setFile(null);
    if (field.current) field.current.value = "";
  };

  const importTraces = useMutation({
    gcTime: 0,
    mutationFn: () => api.importTraces(engagementId, file ?? text),
    onSuccess: async () => {
      // The export is sent and not kept; the list catches up from the API, never by insertion.
      setText("");
      clearFile();
      // A read still in flight carries pre-import data (an empty list, a shorter timeline, an
      // expanded trace without the new spans): cancel it so the refetch below starts a new read.
      await Promise.all([
        qc.cancelQueries({ queryKey: ["traces", engagementId] }),
        qc.cancelQueries({ queryKey: ["trace", engagementId] }),
        qc.cancelQueries({ queryKey: ["timeline", engagementId] }),
      ]);
      void qc.invalidateQueries({ queryKey: ["traces", engagementId] });
      void qc.invalidateQueries({ queryKey: ["trace", engagementId] });
      void qc.invalidateQueries({ queryKey: ["timeline", engagementId] });
    },
  });

  if (!me.data) return null;
  const roleKnown =
    me.data.org_role === "admin" ||
    me.data.org_role === "read_only" ||
    members.data !== undefined;
  if (!roleKnown) return null;

  if (!mayImport(me.data, members.data)) {
    return (
      <p className="text-sm text-[var(--muted)]">
        Importing traces needs the engagement owner or operator role.
      </p>
    );
  }
  if (state === "closed") {
    return <p className="text-sm text-[var(--muted)]">A closed engagement takes no traces.</p>;
  }

  const ready = file !== null || text.trim() !== "";

  return (
    <div className="mb-3 space-y-2" data-testid="trace-import">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (ready && !importTraces.isPending) importTraces.mutate();
        }}
      >
        <p className="text-sm text-[var(--muted)]">
          Paste an export or choose a JSON file. No prompt or completion text is stored.
        </p>
        <textarea
          aria-label="trace export"
          className="mt-1 h-24 w-full rounded border border-white/15 bg-black/30 px-2 py-1 font-mono text-xs"
          placeholder="Paste an OpenTelemetry GenAI (OTLP JSON) or Langfuse export"
          value={text}
          disabled={importTraces.isPending}
          onChange={(e) => {
            importTraces.reset();
            clearFile(); // a typed export replaces a chosen file
            setText(e.target.value);
          }}
        />
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <input
            ref={field}
            aria-label="trace export file"
            className="text-xs"
            type="file"
            accept=".json,application/json"
            disabled={importTraces.isPending}
            onChange={(e) => {
              importTraces.reset();
              const chosen = e.target.files?.[0] ?? null;
              setFile(chosen);
              if (chosen) setText(""); // a chosen file replaces the paste
            }}
          />
          <button
            className="rounded border border-white/20 px-3 py-1 text-sm disabled:opacity-40"
            disabled={!ready || importTraces.isPending}
          >
            {importTraces.isPending ? "Importing…" : "Import traces"}
          </button>
        </div>
      </form>
      {importTraces.error && (
        <p className="text-sm text-red-400" role="alert">
          {refusal(importTraces.error)}
        </p>
      )}
      {importTraces.data && (
        <p className="text-sm text-green-400" role="status" data-testid="trace-import-result">
          Imported {importTraces.data.import_id} ({importTraces.data.source}):{" "}
          {importTraces.data.spans_total} spans total, {importTraces.data.spans_kept} kept,{" "}
          {importTraces.data.spans_stored} stored, {importTraces.data.spans_duplicate} duplicate,{" "}
          {importTraces.data.spans_skipped} skipped, {importTraces.data.traces} traces.
        </p>
      )}
    </div>
  );
}
