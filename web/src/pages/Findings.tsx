import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { FINDING_STATUSES, api, type Finding } from "../api";
import { DetectionsForFinding } from "../components/DetectionsPanel";
import { EvidenceList } from "../components/EvidenceList";
import { TriagePanel } from "../components/TriagePanel";
import { SEVERITY_ORDER, groupByFamily } from "../families";
import { navigate } from "../router";

const SEV_CLASS: Record<string, string> = {
  critical: "bg-red-600",
  high: "bg-orange-600",
  medium: "bg-amber-600",
  low: "bg-sky-700",
  info: "bg-slate-600",
};

function SeverityBadge({ severity, children }: { severity: string; children: React.ReactNode }) {
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-semibold text-white ${SEV_CLASS[severity] ?? "bg-slate-600"}`}>
      {children}
    </span>
  );
}

function FindingRow({ f, onSelect }: { f: Finding; onSelect: (f: Finding) => void }) {
  return (
    <button className="flex w-full items-center gap-3 py-3 text-left" onClick={() => onSelect(f)}>
      <SeverityBadge severity={f.severity}>{f.severity}</SeverityBadge>
      <span className="rounded border border-white/15 px-2 py-0.5 text-xs text-[var(--muted)]" data-testid="finding-status">
        {f.status}
      </span>
      {/* Finding text is untrusted (attacker/model output); React escapes it. */}
      <span className="flex-1">{f.title ?? f.rule_id}</span>
      <span className="text-xs text-[var(--muted)]">{f.mappings.map((m) => m.id).join(", ")}</span>
      {f.also_found_by.length > 0 && (
        <span className="text-xs text-[var(--steel)]">+{f.also_found_by.length} tools</span>
      )}
    </button>
  );
}

export function Findings({ engagementId }: { engagementId: string }) {
  const [severity, setSeverity] = useState<string>("");
  const [status, setStatus] = useState<string>("");
  const [grouped, setGrouped] = useState<boolean>(false);
  const { data, isLoading, error } = useQuery({
    queryKey: ["findings", engagementId, severity, status],
    queryFn: () => api.listFindings(engagementId, severity || undefined, status || undefined),
  });
  const [selected, setSelected] = useState<Finding | null>(null);

  return (
    <div>
      <button className="mb-4 text-sm text-[var(--muted)]" onClick={() => navigate(`/eng/${engagementId}`)}>
        ← engagement
      </button>
      <div className="mb-4 flex items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold">Findings</h1>
        <div className="flex items-center gap-4">
          <label className="flex items-center gap-2 text-sm text-[var(--muted)]">
            <input
              type="checkbox"
              aria-label="group by probe family"
              checked={grouped}
              onChange={(e) => setGrouped(e.target.checked)}
            />
            group by probe family
          </label>
          <select
            aria-label="severity filter"
            className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="">all severities</option>
            {SEVERITY_ORDER.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            aria-label="status filter"
            className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="">all statuses</option>
            {FINDING_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
      </div>

      {isLoading && <p className="text-[var(--muted)]">Loading…</p>}
      {error && (
        <p className="text-red-400" role="alert">
          Could not load findings: {error.message}
        </p>
      )}

      {grouped && data && data.length > 0 && (
        <div className="space-y-6">
          {groupByFamily(data).map((g) => (
            <section key={g.family} data-testid="family-group" data-family={g.family}>
              <h2 className="flex flex-wrap items-center gap-2 py-2 text-sm">
                <span className="font-mono font-semibold">{g.family}</span>
                <span className="text-xs text-[var(--muted)]">
                  {g.findings.length} {g.findings.length === 1 ? "finding" : "findings"}
                </span>
                {g.counts.map((c) => (
                  <SeverityBadge key={c.severity} severity={c.severity}>
                    {c.severity} {c.count}
                  </SeverityBadge>
                ))}
              </h2>
              <ul className="divide-y divide-white/10">
                {g.findings.map((f) => (
                  <li key={f.id}>
                    <FindingRow f={f} onSelect={setSelected} />
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      )}

      {!grouped && (
        <ul className="divide-y divide-white/10">
          {data?.map((f) => (
            <li key={f.id}>
              <FindingRow f={f} onSelect={setSelected} />
            </li>
          ))}
        </ul>
      )}
      {data?.length === 0 && <p className="py-3 text-[var(--muted)]">No findings.</p>}

      {selected && (
        <aside className="mt-6 rounded border border-white/15 bg-[var(--surface)] p-4" role="dialog" aria-label="finding detail">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-lg font-semibold">{selected.title ?? selected.rule_id}</h2>
            <button className="text-[var(--muted)]" onClick={() => setSelected(null)}>
              close
            </button>
          </div>
          <dl className="grid grid-cols-[8rem_1fr] gap-y-1 text-sm">
            <dt className="text-[var(--muted)]">rule</dt>
            <dd>{selected.rule_id}</dd>
            <dt className="text-[var(--muted)]">severity</dt>
            <dd>{selected.severity}</dd>
            <dt className="text-[var(--muted)]">status</dt>
            <dd data-testid="drawer-status">{selected.status}</dd>
            <dt className="text-[var(--muted)]">phase</dt>
            <dd>{selected.phase ?? "—"}</dd>
            <dt className="text-[var(--muted)]">frameworks</dt>
            <dd>{selected.mappings.map((m) => `${m.framework}:${m.id}`).join(", ") || "unmapped"}</dd>
            <dt className="text-[var(--muted)]">evidence</dt>
            <dd>
              <EvidenceList engagementId={engagementId} evidenceIds={selected.evidence} />
            </dd>
            <dt className="text-[var(--muted)]">detections</dt>
            <dd>
              <DetectionsForFinding engagementId={engagementId} findingId={selected.id} />
            </dd>
          </dl>
          <TriagePanel
            engagementId={engagementId}
            finding={selected}
            // An answer that arrives after another finding was opened, or the drawer closed,
            // changes neither.
            onTriaged={(answered) => setSelected((now) => (now?.id === answered.id ? answered : now))}
          />
        </aside>
      )}
    </div>
  );
}
