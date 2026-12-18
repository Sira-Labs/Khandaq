import { useQuery } from "@tanstack/react-query";

import { api, type ConsensusSubject, type ScannerConsensus, type Target } from "../api";
import { launcherTargetLabel } from "../launcher";
import { formatTime } from "./RunsPanel";

// What both model scanners report about a stored model, and what only one does (spec 042).
// Read-only: every line is the API's answer (spec 041); nothing here derives a verdict, starts
// a run or changes a finding. Member and name are text from the scanned file and are rendered
// as text.

const AGREEMENT_CLASS: Record<string, string> = {
  all: "bg-green-700",
  only: "bg-amber-700",
  unconfirmed: "bg-slate-600",
};

/** The API's agreement in words. One it does not know is shown as it is. */
export function agreementLabel(subject: ConsensusSubject): string {
  if (subject.agreement === "all") return "both";
  if (subject.agreement === "only") return `only ${Object.keys(subject.reported_by).sort().join(", ")}`;
  return subject.agreement;
}

function summaryLine(data: ScannerConsensus): string {
  const only = Object.entries(data.summary.only)
    .map(([scanner, n]) => `${n} only ${scanner}`)
    .join(", ");
  const loose = Object.values(data.summary.not_comparable).reduce((a, b) => a + b, 0);
  return `${data.summary.agreed} reported by both, ${only}, ${loose} not comparable`;
}

function Comparison({ data }: { data: ScannerConsensus }) {
  const names = data.scanners.map((s) => s.adapter);
  const missing = data.scanners.filter((s) => !s.run_id).map((s) => s.adapter);
  return (
    <div className="space-y-2">
      <ul className="text-xs text-[var(--muted)]">
        {data.scanners.map((s) => (
          <li key={s.adapter}>
            {s.adapter}
            {s.run_id
              ? ` ${s.adapter_version ?? ""}, scanned ${formatTime(s.ended_at ?? undefined)}`
              : ": no succeeded run"}
          </li>
        ))}
      </ul>
      {!data.complete && (
        <p className="text-sm text-amber-300" role="status">
          Not a comparison yet:{" "}
          {missing.length === 0
            ? "a scanner has"
            : `${missing.join(" and ")} ${missing.length === 1 ? "has" : "have"}`}{" "}
          no succeeded run on this model. What one scanner does not report means nothing until it has run.
        </p>
      )}
      {data.complete && data.subjects.length === 0 && (
        <p className="text-sm text-green-400">
          {/* Findings listed below may be imports stored before subjects existed (spec 041). */}
          {data.not_comparable.length > 0
            ? "Both scanners ran and report nothing that can be compared."
            : "Both scanners ran and neither reports an import."}
        </p>
      )}
      {data.subjects.length > 0 && (
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-[var(--muted)]">
            <tr>
              <th className="pr-3 font-normal">member</th>
              <th className="pr-3 font-normal">name</th>
              {names.map((n) => (
                <th key={n} className="pr-3 font-normal">
                  {n}
                </th>
              ))}
              <th className="font-normal">agreement</th>
            </tr>
          </thead>
          <tbody>
            {data.subjects.map((s, i) => (
              <tr key={`${s.member}|${s.name}|${i}`} data-testid="consensus-subject">
                <td className="pr-3 font-mono text-xs">{s.member}</td>
                <td className="pr-3 font-mono text-xs">{s.name}</td>
                {names.map((n) => (
                  <td key={n} className="pr-3">
                    {s.reported_by[n]?.severity ?? "—"}
                  </td>
                ))}
                <td>
                  <span className={`rounded px-2 py-0.5 text-xs ${AGREEMENT_CLASS[s.agreement] ?? "bg-slate-600"}`}>
                    {agreementLabel(s)}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {data.not_comparable.length > 0 && (
        <div className="text-sm">
          <p className="text-xs text-[var(--muted)]">
            Not comparable (one scanner's own check, or a finding from before the comparison existed):
          </p>
          <ul className="space-y-0.5">
            {data.not_comparable.map((f) => (
              <li key={`${f.adapter}|${f.finding_id}`} data-testid="consensus-loose">
                {f.adapter}: {f.rule_id ?? "?"} ({f.severity}){f.title ? ` — ${f.title}` : ""}
              </li>
            ))}
          </ul>
        </div>
      )}
      {data.complete && <p className="text-xs text-[var(--muted)]">{summaryLine(data)}</p>}
    </div>
  );
}

function TargetComparison({ engagementId, target }: { engagementId: string; target: Target }) {
  const q = useQuery({
    queryKey: ["consensus", engagementId, target.id],
    queryFn: () => api.scannerConsensus(engagementId, target.id),
  });
  return (
    <div className="rounded border border-white/10 p-3" data-testid={`consensus-${target.id}`}>
      <h3 className="mb-1 text-sm font-semibold">{launcherTargetLabel(target)}</h3>
      {q.isLoading && <p className="text-sm text-[var(--muted)]">Loading…</p>}
      {q.error && (
        <p className="text-sm text-red-400" role="alert">
          Could not load the comparison: {q.error.message}
        </p>
      )}
      {q.data && <Comparison data={q.data} />}
    </div>
  );
}

export function ScannerConsensusPanel({ engagementId, targets }: { engagementId: string; targets: Target[] }) {
  const models = targets.filter((t) => t.type === "model_artifact");
  if (models.length === 0) return null;
  return (
    <section className="rounded border border-white/10 p-4" aria-label="Model scanners compared">
      <h2 className="mb-1 font-semibold">Model scanners compared</h2>
      <p className="mb-3 text-sm text-[var(--muted)]">
        The latest succeeded run of each scanner on a stored model: what both report, and what only one does.
      </p>
      <div className="space-y-3">
        {models.map((t) => (
          <TargetComparison key={t.id} engagementId={engagementId} target={t} />
        ))}
      </div>
    </section>
  );
}
