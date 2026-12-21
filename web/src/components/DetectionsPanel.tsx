import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { ApiError, api, type Detection, type Finding } from "../api";
import { mayWrite } from "../roles";
import { formatTime } from "./RunsPanel";

// The engagement's recorded detections in the console (spec 054): a canonical finding linked to
// one span of the imported traces (spec 053). The list is the API's answer as sent — its order,
// its fields, the finding's rule id and title, the span's name, status, start time and model,
// the note, who recorded it and when. Recording and removing need the engagement owner or
// operator role and an open engagement; the API decides every link and every refusal.

const STATUS_CLASS: Record<string, string> = {
  ok: "bg-green-700",
  error: "bg-red-700",
  unset: "bg-slate-600",
};

function findingLabel(f: Pick<Finding, "rule_id" | "title">): string {
  return `${f.rule_id}${f.title ? ` — ${f.title}` : ""}`;
}

function detectionFinding(d: Detection): string {
  return `${d.rule_id ?? "?"}${d.title ? ` — ${d.title}` : ""}`;
}

function recordRefusal(error: unknown): string {
  if (error instanceof ApiError) return `Detection refused (${error.status}): ${error.message}`;
  return `Recording failed: ${error instanceof Error ? error.message : String(error)}`;
}

/** A read error with the API's status kept, so the person sees whether it was a refusal or a
 * temporary failure (spec 054 review). */
function readError(what: string, error: unknown): string {
  if (error instanceof ApiError) return `${what} (${error.status}): ${error.message}`;
  return `${what}: ${error instanceof Error ? error.message : String(error)}`;
}

function removeRefusal(error: unknown): string {
  if (error instanceof ApiError) return `Could not remove the detection (${error.status}): ${error.message}`;
  return `Could not remove the detection: ${error instanceof Error ? error.message : String(error)}`;
}

function DetectionsList({
  engagementId,
  filter,
  mayRemove,
  onRemove,
}: {
  engagementId: string;
  filter: string;
  mayRemove: boolean;
  onRemove: (detectionId: string) => void;
}) {
  const q = useQuery({
    queryKey: ["detections", engagementId, filter],
    queryFn: () => api.listDetections(engagementId, filter || undefined),
  });
  if (q.isLoading) return <p className="text-sm text-[var(--muted)]">Loading…</p>;
  if (q.error) {
    return (
      <p className="text-sm text-red-400" role="alert">
        {readError("Could not load the detections", q.error)}
      </p>
    );
  }
  if (q.data && q.data.length === 0) {
    return <p className="text-sm text-[var(--muted)]">No detections recorded.</p>;
  }
  return (
    <ol className="space-y-2">
      {q.data?.map((d) => (
        <li key={d.detection_id} className="rounded border border-white/10 p-2 text-sm" data-testid="detection-row">
          <div className="flex flex-wrap items-center gap-2">
            <span className="flex-1 break-words">
              {/* Finding text and span names are untrusted; React escapes them. */}
              <span className="font-mono text-xs">{detectionFinding(d)}</span>
            </span>
            <span className={`rounded px-2 py-0.5 text-xs font-semibold text-white ${STATUS_CLASS[d.span_status] ?? "bg-slate-600"}`}>
              {d.span_status}
            </span>
            {mayRemove && (
              <button
                className="text-xs text-[var(--ember)]"
                aria-label={`Remove detection ${d.span_name}`}
                onClick={() => onRemove(d.detection_id)}
              >
                Remove
              </button>
            )}
          </div>
          <p className="text-xs">
            <span className="font-mono">{d.span_name}</span> · {formatTime(d.span_started_at)} ·{" "}
            {d.span_model ?? "—"}
          </p>
          <p className="break-all text-xs text-[var(--muted)]">
            trace {d.trace_id} · span {d.span_id}
          </p>
          {d.note && (
            <p className="break-words text-xs" data-testid="detection-note">
              {d.note}
            </p>
          )}
          <p className="text-xs text-[var(--muted)]">
            recorded by {d.detected_by_email ?? d.detected_by} · {formatTime(d.detected_at)}
          </p>
        </li>
      ))}
    </ol>
  );
}

/** The record form (spec 054): a finding, a trace, one of its spans and an optional note. Shown
 * only to an owner or operator on an open engagement; nothing while the role is unknown. */
function RecordDetectionForm({ engagementId, findings }: { engagementId: string; findings: Finding[] }) {
  const qc = useQueryClient();
  const [findingId, setFindingId] = useState("");
  const [traceId, setTraceId] = useState("");
  const [spanId, setSpanId] = useState("");
  const [note, setNote] = useState("");

  const traces = useQuery({
    queryKey: ["traces", engagementId],
    queryFn: () => api.listTraces(engagementId),
  });
  const trace = useQuery({
    queryKey: ["trace", engagementId, traceId],
    queryFn: () => api.getTrace(engagementId, traceId),
    enabled: traceId !== "",
  });

  const record = useMutation({
    mutationFn: () =>
      api.recordDetection(engagementId, {
        finding_id: findingId,
        trace_id: traceId,
        span_id: spanId,
        ...(note.trim() ? { note } : {}),
      }),
    onSuccess: async () => {
      setNote("");
      await Promise.all([qc.cancelQueries({ queryKey: ["detections", engagementId] })]);
      void qc.invalidateQueries({ queryKey: ["detections", engagementId] });
    },
  });

  const clear = () => record.reset();
  const ready = findingId !== "" && traceId !== "" && spanId !== "";

  return (
    <div className="mb-3 space-y-2" data-testid="detection-form">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (ready && !record.isPending) record.mutate();
        }}
      >
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="detection finding"
            className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            value={findingId}
            disabled={record.isPending}
            onChange={(e) => {
              clear();
              setFindingId(e.target.value);
            }}
          >
            <option value="">select finding…</option>
            {findings.map((f) => (
              <option key={f.id} value={f.id}>
                {findingLabel(f)}
              </option>
            ))}
          </select>
          <select
            aria-label="detection trace"
            className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            value={traceId}
            disabled={record.isPending}
            onChange={(e) => {
              clear();
              setTraceId(e.target.value);
              setSpanId("");
            }}
          >
            <option value="">select trace…</option>
            {(traces.data ?? []).map((t) => (
              <option key={t.trace_id} value={t.trace_id}>
                {t.trace_id}
              </option>
            ))}
          </select>
          <select
            aria-label="detection span"
            className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            value={spanId}
            disabled={traceId === "" || record.isPending}
            onChange={(e) => {
              clear();
              setSpanId(e.target.value);
            }}
          >
            <option value="">select span…</option>
            {(trace.data?.spans ?? []).map((s) => (
              <option key={s.span_id} value={s.span_id}>
                {`${s.name} · ${s.status} · ${formatTime(s.started_at)}`}
              </option>
            ))}
          </select>
          <button
            className="rounded bg-[var(--ember)] px-3 py-1 text-sm font-medium text-black disabled:opacity-40"
            disabled={!ready || record.isPending}
          >
            {record.isPending ? "Recording…" : "Record detection"}
          </button>
        </div>
        <textarea
          aria-label="detection note"
          className="mt-1 h-16 w-full rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
          placeholder="note (optional, at most 2000 characters)"
          value={note}
          disabled={record.isPending}
          onChange={(e) => {
            clear();
            setNote(e.target.value);
          }}
        />
      </form>
      {traces.error && (
        <p className="mb-2 text-sm text-red-400" role="alert">
          {readError("Could not load the traces", traces.error)}
        </p>
      )}
      {traces.isSuccess && traces.data.length === 0 && (
        <p className="mb-2 text-sm text-[var(--muted)]">No traces imported for this engagement yet.</p>
      )}
      {trace.error && (
        <p className="text-sm text-red-400" role="alert">
          {readError("Could not load the trace's spans", trace.error)}
        </p>
      )}
      {record.data && (
        <p className="text-sm text-green-400" role="status" data-testid="detection-result">
          {`Recorded detection ${record.data.detection_id} for ${record.data.rule_id ?? "?"} on ${record.data.span_name}.`}
        </p>
      )}
      {record.error && (
        <p className="text-sm text-red-400" role="alert">
          {recordRefusal(record.error)}
        </p>
      )}
    </div>
  );
}

/** The engagement's detections (spec 054): the list, the finding filter, the form and Remove. */
export function DetectionsPanel({ engagementId, state }: { engagementId: string; state: string }) {
  const qc = useQueryClient();
  const [filter, setFilter] = useState("");

  const findings = useQuery({
    queryKey: ["findings", engagementId],
    queryFn: () => api.listFindings(engagementId),
  });
  const me = useQuery({ queryKey: ["me"], queryFn: api.me });
  const needsMembers =
    me.data !== undefined && me.data.org_role !== "admin" && me.data.org_role !== "read_only";
  const members = useQuery({
    queryKey: ["members", engagementId],
    queryFn: () => api.listMembers(engagementId),
    enabled: needsMembers,
  });

  const remove = useMutation({
    mutationFn: (detectionId: string) => api.removeDetection(engagementId, detectionId),
    onSuccess: async () => {
      await Promise.all([qc.cancelQueries({ queryKey: ["detections", engagementId] })]);
      void qc.invalidateQueries({ queryKey: ["detections", engagementId] });
    },
  });

  const roleKnown =
    me.data !== undefined &&
    (me.data.org_role === "admin" ||
      me.data.org_role === "read_only" ||
      members.data !== undefined);
  const canWrite = roleKnown && me.data !== undefined && mayWrite(me.data, members.data);
  const open = state !== "closed";

  return (
    <section className="rounded border border-white/10 p-4" aria-label="Detections">
      <h2 className="mb-1 font-semibold">Detections</h2>
      <p className="mb-3 text-sm text-[var(--muted)]">
        A finding observed in a span of the imported traces — an analyst's record, newest first.
        No prompt or completion text is stored.
      </p>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <select
          aria-label="detection filter"
          className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        >
          <option value="">all findings</option>
          {(findings.data ?? []).map((f) => (
            <option key={f.id} value={f.id}>
              {findingLabel(f)}
            </option>
          ))}
        </select>
      </div>
      {findings.error && (
        <p className="mb-2 text-sm text-red-400" role="alert">
          {readError("Could not load the findings", findings.error)}
        </p>
      )}
      {findings.isSuccess && findings.data.length === 0 && (
        <p className="mb-2 text-sm text-[var(--muted)]">No findings in this engagement yet.</p>
      )}
      {roleKnown && me.data && !canWrite && (
        <p className="mb-2 text-sm text-[var(--muted)]">
          Recording detections needs the engagement owner or operator role.
        </p>
      )}
      {roleKnown && canWrite && !open && (
        <p className="mb-2 text-sm text-[var(--muted)]">A closed engagement takes no detections.</p>
      )}
      {roleKnown && canWrite && open && (
        <RecordDetectionForm engagementId={engagementId} findings={findings.data ?? []} />
      )}
      {remove.error && (
        <p className="mb-2 text-sm text-red-400" role="alert">
          {removeRefusal(remove.error)}
        </p>
      )}
      <DetectionsList
        engagementId={engagementId}
        filter={filter}
        mayRemove={canWrite && open}
        onRemove={(id) => remove.mutate(id)}
      />
    </section>
  );
}

/** A finding's detections in the finding drawer of the Findings page (spec 054), read-only. */
export function DetectionsForFinding({
  engagementId,
  findingId,
}: {
  engagementId: string;
  findingId: string;
}) {
  const q = useQuery({
    queryKey: ["detections", engagementId, findingId],
    queryFn: () => api.listDetections(engagementId, findingId),
  });
  if (q.isLoading) return <p className="text-sm text-[var(--muted)]">Loading…</p>;
  if (q.error) {
    return (
      <p className="text-sm text-red-400" role="alert">
        {readError("Could not load the detections", q.error)}
      </p>
    );
  }
  if (q.data && q.data.length === 0) {
    return <p className="text-sm text-[var(--muted)]">No detections recorded for this finding.</p>;
  }
  return (
    <ul className="space-y-1">
      {q.data?.map((d) => (
        <li key={d.detection_id} className="text-sm" data-testid="finding-detection-row">
          <span className="font-mono">{d.span_name}</span> · {d.span_status} ·{" "}
          {formatTime(d.span_started_at)}
          {d.note && <span className="block break-words text-xs">{d.note}</span>}
          <span className="block text-xs text-[var(--muted)]">
            recorded by {d.detected_by_email ?? d.detected_by} · {formatTime(d.detected_at)}
          </span>
        </li>
      ))}
    </ul>
  );
}
