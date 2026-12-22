import type { Finding } from "./api";

// Probe-family grouping for the findings inbox (spec 057). A finding's family is the rule id the
// API sent up to its second `.` or `:` boundary: `garak.promptinject` for
// `garak.promptinject.hijackhatehumans`, `promptfoo.harmful` for `promptfoo.harmful:hate` — the
// boundary rule of the mapping table's keys (spec 020). A rule id with fewer than two boundaries
// (`modelscan`) is its own family and an empty one is grouped separately. Read-only: the console
// compares rule ids as sent, keeps the API's order inside a family and changes no finding.

export const NO_FAMILY = "(no rule id)";
const BOUNDARY = /[.:]/;

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

/** Position of a severity in the inbox's order; anything the API sends that is not one of the
 * five known levels sorts after them, as its own badge shows. */
export function severityRank(severity: string | null | undefined): number {
  const i = SEVERITY_ORDER.indexOf((severity ?? "") as (typeof SEVERITY_ORDER)[number]);
  return i === -1 ? SEVERITY_ORDER.length : i;
}

export function probeFamily(ruleId: string): string {
  const id = (ruleId ?? "").trim();
  if (!id) return NO_FAMILY;
  if (BOUNDARY.test(id[0])) return NO_FAMILY;
  let lastBoundary = -1;
  let boundaries = 0;
  for (let i = 0; i < id.length; i++) {
    if (!BOUNDARY.test(id[i])) continue;
    boundaries += 1;
    if (boundaries === 2) return id.slice(0, i);
    lastBoundary = i;
  }
  // One boundary or none: the whole id names the family (a trailing boundary is dropped).
  return lastBoundary === id.length - 1 ? id.slice(0, -1) : id;
}

export interface FamilyGroup {
  family: string;
  /** The family's findings in the order the API sent them. */
  findings: Finding[];
  /** Severities present, worst first, with how many findings carry each. */
  counts: { severity: string; count: number }[];
  /** The worst severity of the family, or null for a family without findings. */
  worst: string | null;
}

export function groupByFamily(findings: Finding[]): FamilyGroup[] {
  const byFamily = new Map<string, Finding[]>();
  for (const f of findings) {
    const key = probeFamily(f.rule_id);
    const list = byFamily.get(key);
    if (list) list.push(f);
    else byFamily.set(key, [f]);
  }
  const groups: FamilyGroup[] = [];
  for (const [family, members] of byFamily) {
    const tally = new Map<string, number>();
    for (const f of members) tally.set(f.severity, (tally.get(f.severity) ?? 0) + 1);
    const severities = [...tally.keys()].sort(
      (a, b) => severityRank(a) - severityRank(b) || a.localeCompare(b),
    );
    groups.push({
      family,
      findings: members,
      counts: severities.map((severity) => ({ severity, count: tally.get(severity) ?? 0 })),
      worst: severities.length > 0 ? severities[0] : null,
    });
  }
  // Worst family first, then the biggest, then by name — a stable order for a screenshot.
  groups.sort(
    (a, b) =>
      severityRank(a.worst) - severityRank(b.worst) ||
      b.findings.length - a.findings.length ||
      a.family.localeCompare(b.family),
  );
  return groups;
}
