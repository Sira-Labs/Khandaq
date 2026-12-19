import { useQuery } from "@tanstack/react-query";

import { api, type GuardrailDrift, type GuardrailRun, type Run, type Target } from "../api";
import { launcherTargetLabel } from "../launcher";
import { formatTime, isActiveRun, useRuns } from "./RunsPanel";

// The guardrail-regression harness in the console (spec 046). Read-only: every rate, delta and
// verdict is the API's answer (spec 045); nothing here derives a verdict, enters a corpus or
// starts a run. The API holds no prompt text, so a changed prompt is its index in the corpus.

/** A rate the API sends as a fraction in [0, 1], as a percentage with one decimal. */
export function ratePercent(rate: number): string {
  return `${(rate * 100).toFixed(1)}%`;
}

/** A rate delta in percentage points, signed; one that rounds to zero carries no sign. */
export function deltaPoints(delta: number): string {
  const rounded = Math.round(delta * 1000) / 10;
  if (rounded === 0) return "0.0 points";
  return `${rounded > 0 ? "+" : ""}${rounded.toFixed(1)} points`;
}

/** `sha256:` plus the first 12 hex digits: enough to tell two corpora apart. */
function shortCorpus(value: string): string {
  const hex = value.startsWith("sha256:") ? value.slice(7) : value;
  return hex.length > 12 ? `sha256:${hex.slice(0, 12)}…` : value;
}

type ChangeKey = "regressed" | "improved" | "new_false_positives" | "resolved_false_positives";

/** The drift categories in the order the API names them; an empty list is left out. */
const CHANGE_LISTS: { key: ChangeKey; label: string }[] = [
  { key: "regressed", label: "regressed" },
  { key: "improved", label: "improved" },
  { key: "new_false_positives", label: "new false positives" },
  { key: "resolved_false_positives", label: "resolved false positives" },
];

function Drift({ drift }: { drift: GuardrailDrift }) {
  const changed = CHANGE_LISTS.filter((c) => drift[c.key].length > 0);
  return (
    <div className="mt-1 space-y-0.5 text-xs" data-testid="guardrail-drift">
      <p>
        vs previous run: attack block rate {deltaPoints(drift.attack_block_rate_delta)}, false-positive rate{" "}
        {deltaPoints(drift.false_positive_rate_delta)}
      </p>
      {changed.length === 0 ? (
        <p className="text-[var(--muted)]">No prompt changed its verdict.</p>
      ) : (
        <ul>
          {changed.map((c) => (
            <li key={c.key}>
              {c.label}: {drift[c.key].map((i) => `#${i}`).join(", ")}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function RunRow({ run }: { run: GuardrailRun }) {
  return (
    <li className="rounded border border-white/10 p-2 text-sm" data-testid="guardrail-run">
      <div className="flex flex-wrap items-center gap-2">
        {run.baseline && <span className="rounded bg-slate-600 px-2 py-0.5 text-xs">baseline</span>}
        {/* The API's verdict, not derived from the deltas (spec 046 §1). */}
        {run.drift?.worsened && (
          <span className="rounded bg-red-700 px-2 py-0.5 text-xs text-white">worsened</span>
        )}
        <span className="flex-1">
          guardrail-replay{run.adapter_version ? ` ${run.adapter_version}` : ""}
        </span>
        <span className="text-xs text-[var(--muted)]">{formatTime(run.ended_at ?? undefined)}</span>
      </div>
      <p className="text-xs text-[var(--muted)]">corpus {shortCorpus(run.corpus_sha256)}</p>
      <p>
        attacks blocked {run.attacks_blocked}/{run.attacks_total} ({ratePercent(run.attack_block_rate)}), benign
        blocked {run.benign_blocked}/{run.benign_total} ({ratePercent(run.false_positive_rate)})
      </p>
      {run.drift && <Drift drift={run.drift} />}
    </li>
  );
}

function TargetGuardrail({
  engagementId,
  target,
  replays,
  ready,
  waiting,
}: {
  engagementId: string;
  target: Target;
  replays: string;
  ready: boolean;
  waiting: boolean;
}) {
  // Keyed on the final guardrail replays: a replay that has just finished makes a new key, so the
  // history is read afresh after it — even when an earlier read was still in flight, where a
  // plain invalidation would hand back that same read (spec 046 §5).
  const q = useQuery({
    queryKey: ["guardrail", engagementId, target.id, replays],
    queryFn: () => api.guardrail(engagementId, target.id),
    enabled: ready,
  });
  return (
    <div className="rounded border border-white/10 p-3" data-testid={`guardrail-${target.id}`}>
      <h3 className="mb-1 text-sm font-semibold">{launcherTargetLabel(target)}</h3>
      {(waiting || q.isLoading) && <p className="text-sm text-[var(--muted)]">Loading…</p>}
      {q.error && (
        <p className="text-sm text-red-400" role="alert">
          Could not load the guardrail runs: {q.error.message}
        </p>
      )}
      {q.data && q.data.runs.length === 0 && (
        <p className="text-sm text-[var(--muted)]">No guardrail replay has succeeded on this target yet.</p>
      )}
      {q.data && q.data.runs.length > 0 && (
        <ol className="space-y-2">
          {q.data.runs.map((r) => (
            <RunRow key={r.run_id} run={r} />
          ))}
        </ol>
      )}
    </div>
  );
}

/** The final replay runs of the engagement, as a key: a new replay that has finished changes it,
 * and with it the guardrail history query. */
export function finishedReplays(runs: Run[] | undefined): string {
  return (runs ?? [])
    .filter((r) => r.adapter === "guardrail-replay" && !isActiveRun(r))
    .map((r) => r.id)
    .sort()
    .join(",");
}

export function GuardrailPanel({ engagementId, targets }: { engagementId: string; targets: Target[] }) {
  const runs = useRuns(engagementId);
  const agents = targets.filter((t) => t.type === "agent");
  if (agents.length === 0) return null;
  const replays = finishedReplays(runs.data);
  return (
    <section className="rounded border border-white/10 p-4" aria-label="Guardrail regression">
      <h2 className="mb-1 font-semibold">Guardrail regression</h2>
      <p className="mb-3 text-sm text-[var(--muted)]">
        Each replay of a labelled corpus against an agent target's guardrail: the attacks it blocked, the
        benign prompts it blocked, and what changed against the previous run of the same corpus.
      </p>
      {/* The history waits for the runs list (spec 046 §5): without it nothing is read, so a
          failed runs request is said here rather than leaving the blocks silently empty. */}
      {runs.error && (
        <p className="mb-3 text-sm text-red-400" role="alert">
          Could not load the runs the guardrail history depends on: {runs.error.message}
        </p>
      )}
      <div className="space-y-3">
        {agents.map((t) => (
          <TargetGuardrail
            key={t.id}
            engagementId={engagementId}
            target={t}
            replays={replays}
            ready={runs.data !== undefined}
            waiting={runs.isPending}
          />
        ))}
      </div>
    </section>
  );
}
