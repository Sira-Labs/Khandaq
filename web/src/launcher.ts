import type { Adapter, Target } from "./api";

// What the run launcher offers for an adapter (spec 038). This only narrows the lists and
// labels the entries: whether a run may start is the server's answer (pre-flight, then the run).

/** Targets whose subject is stored content, not something reached over a network (spec 034). */
const STORED_CONTENT_TYPES = new Set(["model_artifact", "dataset"]);

export function isStoredContent(t: Target): boolean {
  return STORED_CONTENT_TYPES.has(t.type);
}

/** The stored contents an adapter is handed; none for an older API that does not say. */
export function adapterInputs(adapter: Pick<Adapter, "offline" | "inputs"> | undefined): string[] {
  return adapter?.offline ? (adapter.inputs ?? []) : [];
}

/** The targets a run of this adapter can be started on: a model for an offline adapter, a
 * network target for a container adapter, anything for the built-in one (it sends nothing). */
export function targetsFor(
  adapter: Pick<Adapter, "offline" | "builtin"> | undefined,
  targets: Target[],
): Target[] {
  if (adapter?.offline) return targets.filter((t) => t.type === "model_artifact");
  if (adapter && !adapter.builtin) return targets.filter((t) => !isStoredContent(t));
  return targets;
}

export function datasetTargets(targets: Target[]): Target[] {
  return targets.filter((t) => t.type === "dataset");
}

/** `sha256:` plus the first 12 hex digits: enough to tell targets apart in a list. */
function shortDigest(digest: unknown): string | null {
  if (typeof digest !== "string") return null;
  const hex = digest.startsWith("sha256:") ? digest.slice(7) : digest;
  return hex ? `sha256:${hex.slice(0, 12)}…` : null;
}

export function launcherTargetLabel(t: Target): string {
  const spec = t.spec as { host?: string; url?: string; digest?: unknown };
  if (isStoredContent(t)) {
    const stored = t.has_artefact ? "content stored" : "no content stored";
    return `${t.type}: ${shortDigest(spec.digest) ?? t.id} (${stored})`;
  }
  return `${t.type}: ${String(spec.url ?? spec.host ?? t.id)}`;
}
