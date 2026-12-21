import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import {
  api,
  type Run,
  type Span,
  type TimelineEntry,
  type TimelineQuery,
  type TraceSummary,
} from "../api";
import { formatTime, isActiveRun, useRuns } from "./RunsPanel";
import { TraceImportForm } from "./TraceImport";

// The imported traces and the incident timeline in the console (spec 050), and the import form
// (spec 052). What the reads show is read-only: the order, the fields, the span statuses, the
// severities and the truncation flag are the API's answer (spec 049); nothing here re-sorts,
// counts or decodes a trace. The import form hands an export to the API unchanged and shows what
// the API answered. What a span carried is a digest — no prompt or completion text exists.

const SEVERITY_CLASS: Record<string, string> = {
  critical: "bg-red-600",
  high: "bg-orange-600",
  medium: "bg-amber-600",
  low: "bg-sky-700",
  info: "bg-slate-600",
};

const STATUS_CLASS: Record<string, string> = {
  ok: "bg-green-700",
  error: "bg-red-700",
  unset: "bg-slate-600",
};

/** A duration in milliseconds as the console writes it; a negative or non-finite one as a dash. */
export function formatMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const total = Math.round(ms / 1000);
  return `${Math.floor(total / 60)}m ${total % 60}s`;
}

/** Token counts as the API sends them: `in X / out Y`, a null sum as a dash. */
export function formatTokens(input: number | null | undefined, output: number | null | undefined): string {
  return `in ${input ?? "—"} / out ${output ?? "—"}`;
}

/** `sha256:` plus the first 12 hex digits, as for a corpus digest (spec 046). */
function shortDigest(value: string): string {
  const hex = value.startsWith("sha256:") ? value.slice(7) : value;
  return hex.length > 12 ? `sha256:${hex.slice(0, 12)}…` : value;
}

/** The final runs of the engagement, as a key: a run that has finished changes it, and the
 * timeline is read again (spec 050 §Behaviour 3; the guardrail panel's pattern, spec 046 §5). */
export function finalRuns(runs: Run[] | undefined): string {
  return (runs ?? [])
    .filter((r) => !isActiveRun(r))
    .map((r) => r.id)
    .sort()
    .join(",");
}

function StatusBadge({ value, colours }: { value: string; colours: Record<string, string> }) {
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-semibold text-white ${colours[value] ?? "bg-slate-600"}`}>
      {value}
    </span>
  );
}

function SpanRow({ span }: { span: Span }) {
  return (
    <li className="rounded border border-white/10 p-2 text-sm" data-testid="span-row">
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge value={span.status} colours={STATUS_CLASS} />
        <span className="flex-1 break-all font-mono text-xs">{span.name}</span>
        <span className="text-xs text-[var(--muted)]">{formatMs(span.duration_ms)}</span>
        <span className="text-xs text-[var(--muted)]">{formatTime(span.started_at)}</span>
      </div>
      <p className="text-xs text-[var(--muted)]">
        {span.operation ?? "—"} · {span.system ?? "—"} · {span.model ?? "—"}
      </p>
      <p className="text-xs">tokens {formatTokens(span.input_tokens, span.output_tokens)}</p>
      {span.parent_span_id && <p className="text-xs text-[var(--muted)]">parent {span.parent_span_id}</p>}
      <p className="text-xs text-[var(--muted)]">content {shortDigest(span.content_sha256)}</p>
    </li>
  );
}

function TraceSpans({ engagementId, traceId }: { engagementId: string; traceId: string }) {
  const q = useQuery({
    queryKey: ["trace", engagementId, traceId],
    queryFn: () => api.getTrace(engagementId, traceId),
  });
  if (q.isLoading) return <p className="text-sm text-[var(--muted)]">Loading…</p>;
  if (q.error) {
    return (
      <p className="mt-2 text-sm text-red-400" role="alert">
        Could not load the trace: {q.error.message}
      </p>
    );
  }
  return (
    <ol className="mt-2 space-y-2">
      {q.data?.spans.map((s) => (
        <SpanRow key={s.span_id} span={s} />
      ))}
    </ol>
  );
}

function TraceRow({
  engagementId,
  trace,
  selected,
  onToggle,
  onFilter,
}: {
  engagementId: string;
  trace: TraceSummary;
  selected: boolean;
  onToggle: () => void;
  onFilter: () => void;
}) {
  return (
    <li className="rounded border border-white/10 p-2 text-sm" data-testid="trace-row">
      <div className="flex flex-wrap items-center gap-2">
        {/* A trace id is text from the import: rendered as text, never markup. */}
        <span className="flex-1 break-all font-mono text-xs">{trace.trace_id}</span>
        <span className="text-xs text-[var(--muted)]">
          {trace.spans} {trace.spans === 1 ? "span" : "spans"}
        </span>
      </div>
      <p className="text-xs text-[var(--muted)]">
        {formatTime(trace.first_started_at)} – {formatTime(trace.last_ended_at)}
      </p>
      <p className="text-xs">
        models: {trace.models.length > 0 ? trace.models.join(", ") : "—"}
        {trace.error_spans > 0 && (
          <span className="ml-2 text-red-300">
            {trace.error_spans} {trace.error_spans === 1 ? "error span" : "error spans"}
          </span>
        )}
      </p>
      <p className="text-xs">tokens {formatTokens(trace.input_tokens, trace.output_tokens)}</p>
      <div className="mt-1 flex flex-wrap gap-3">
        <button className="text-xs text-[var(--ember)]" onClick={onToggle}>
          {selected ? "Hide spans" : "View spans"}
        </button>
        <button className="text-xs text-[var(--ember)]" onClick={onFilter}>
          Timeline for this trace
        </button>
      </div>
      {selected && <TraceSpans engagementId={engagementId} traceId={trace.trace_id} />}
    </li>
  );
}

function TracesBlock({
  engagementId,
  onFilter,
}: {
  engagementId: string;
  onFilter: (traceId: string) => void;
}) {
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ["traces", engagementId],
    queryFn: () => api.listTraces(engagementId),
  });
  if (q.isLoading) return <p className="text-sm text-[var(--muted)]">Loading…</p>;
  if (q.error) {
    return (
      <p className="text-sm text-red-400" role="alert">
        Could not load the traces: {q.error.message}
      </p>
    );
  }
  if (q.data && q.data.length === 0) {
    return <p className="text-sm text-[var(--muted)]">No traces imported yet.</p>;
  }
  return (
    <ol className="space-y-2">
      {q.data?.map((t) => (
        <TraceRow
          key={t.trace_id}
          engagementId={engagementId}
          trace={t}
          selected={open === t.trace_id}
          onToggle={() => setOpen((cur) => (cur === t.trace_id ? null : t.trace_id))}
          onFilter={() => onFilter(t.trace_id)}
        />
      ))}
    </ol>
  );
}

function EntryRow({ entry }: { entry: TimelineEntry }) {
  if (entry.kind === "finding") {
    return (
      <li className="rounded border border-white/10 p-2 text-sm" data-testid="timeline-entry">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-[var(--muted)]">{formatTime(entry.at)}</span>
          <span className="rounded bg-slate-700 px-2 py-0.5 text-xs">finding</span>
          <StatusBadge value={entry.severity ?? "—"} colours={SEVERITY_CLASS} />
          <span className="flex-1 break-words">
            <span className="font-mono text-xs">{entry.rule_id ?? "?"}</span>
            {entry.title ? ` — ${entry.title}` : ""}
          </span>
          <span className="text-xs text-[var(--muted)]">{entry.status ?? "—"}</span>
        </div>
        {entry.run_id && <p className="text-xs text-[var(--muted)]">run {entry.run_id}</p>}
      </li>
    );
  }
  return (
    <li className="rounded border border-white/10 p-2 text-sm" data-testid="timeline-entry">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-[var(--muted)]">{formatTime(entry.at)}</span>
        <span className="rounded bg-slate-700 px-2 py-0.5 text-xs">span</span>
        <StatusBadge value={entry.span_status ?? "—"} colours={STATUS_CLASS} />
        <span className="flex-1 break-all font-mono text-xs">{entry.name ?? "—"}</span>
        {typeof entry.duration_ms === "number" && (
          <span className="text-xs text-[var(--muted)]">{formatMs(entry.duration_ms)}</span>
        )}
      </div>
      <p className="text-xs text-[var(--muted)]">
        {entry.operation ?? "—"} · {entry.model ?? "—"}
        {(entry.input_tokens != null || entry.output_tokens != null) && (
          <> · tokens {formatTokens(entry.input_tokens, entry.output_tokens)}</>
        )}
      </p>
      <p className="text-xs text-[var(--muted)]">
        trace {entry.trace_id ?? "—"} · span {entry.span_id ?? "—"}
      </p>
    </li>
  );
}

function TimelineBlock({
  engagementId,
  traceId,
  onClearTrace,
}: {
  engagementId: string;
  traceId: string;
  onClearTrace: () => void;
}) {
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [limit, setLimit] = useState("");
  const runs = useRuns(engagementId);

  const fromValue = from.trim() || undefined;
  const toValue = to.trim() || undefined;
  const limitValue = limit.trim() === "" ? undefined : Number(limit);
  const ready = runs.data !== undefined;
  const settledRuns = finalRuns(runs.data);
  const options: TimelineQuery = {
    ...(fromValue ? { from: fromValue } : {}),
    ...(toValue ? { to: toValue } : {}),
    ...(traceId ? { traceId } : {}),
    ...(limitValue !== undefined ? { limit: limitValue } : {}),
  };
  const q = useQuery({
    queryKey: ["timeline", engagementId, fromValue ?? "", toValue ?? "", traceId, limitValue ?? "", settledRuns],
    queryFn: () => api.incidentTimeline(engagementId, options),
    enabled: ready,
  });

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <input
          aria-label="timeline from"
          className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
          placeholder="from (RFC 3339)"
          value={from}
          onChange={(e) => setFrom(e.target.value)}
        />
        <input
          aria-label="timeline to"
          className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
          placeholder="to (RFC 3339)"
          value={to}
          onChange={(e) => setTo(e.target.value)}
        />
        <input
          aria-label="timeline limit"
          className="w-28 rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
          inputMode="numeric"
          placeholder="limit (200)"
          value={limit}
          onChange={(e) => setLimit(e.target.value.replace(/[^0-9]/g, ""))}
        />
        {traceId && (
          <>
            <span className="break-all text-xs" data-testid="timeline-trace-filter">
              Trace <span className="font-mono">{traceId}</span>
            </span>
            <button className="text-xs text-[var(--ember)]" onClick={onClearTrace}>
              Show all entries
            </button>
          </>
        )}
      </div>
      {traceId && (
        <p className="text-xs text-[var(--muted)]">Findings belong to no trace and are left out.</p>
      )}
      {runs.error && (
        <p className="text-sm text-red-400" role="alert">
          Could not load the runs the incident timeline depends on: {runs.error.message}
        </p>
      )}
      {(runs.isPending || q.isLoading) && <p className="text-sm text-[var(--muted)]">Loading…</p>}
      {q.error && (
        <p className="text-sm text-red-400" role="alert">
          Could not load the incident timeline: {q.error.message}
        </p>
      )}
      {q.data && (
        <>
          {q.data.truncated && (
            <p className="text-sm text-amber-300" role="status">
              Showing the first {q.data.entries.length} entries; more match.
            </p>
          )}
          {q.data.entries.length === 0 ? (
            <p className="text-sm text-[var(--muted)]">No findings or spans in this range.</p>
          ) : (
            <ol className="space-y-2">
              {q.data.entries.map((e, i) => (
                <EntryRow
                  key={`${e.kind}|${e.finding_id ?? `${e.trace_id}|${e.span_id}`}|${e.at}|${i}`}
                  entry={e}
                />
              ))}
            </ol>
          )}
        </>
      )}
    </div>
  );
}

/** The imported traces, the import form and the incident timeline of an engagement (spec 050, 052). */
export function TracesPanel({ engagementId, state }: { engagementId: string; state: string }) {
  const [traceFilter, setTraceFilter] = useState("");
  return (
    <section className="rounded border border-white/10 p-4" aria-label="Traces and incident timeline">
      <h2 className="mb-1 font-semibold">Traces and incident timeline</h2>
      <p className="mb-3 text-sm text-[var(--muted)]">
        Imported runtime traces (an OpenTelemetry GenAI or Langfuse export) and the engagement's findings
        and model calls in time order. No prompt or completion text is stored.
      </p>
      <h3 className="mb-1 text-sm font-semibold">Traces</h3>
      <div data-testid="traces-block">
        <TraceImportForm engagementId={engagementId} state={state} />
        <TracesBlock engagementId={engagementId} onFilter={setTraceFilter} />
      </div>
      <h3 className="mb-1 mt-4 text-sm font-semibold">Incident timeline</h3>
      <div data-testid="timeline-block">
        <TimelineBlock
          engagementId={engagementId}
          traceId={traceFilter}
          onClearTrace={() => setTraceFilter("")}
        />
      </div>
    </section>
  );
}
