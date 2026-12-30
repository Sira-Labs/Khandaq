import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { api, type Adapter, type RunParams } from "../api";
import { CampaignsPanel } from "../components/CampaignsPanel";
import { DetectionsPanel } from "../components/DetectionsPanel";
import { GuardrailPanel } from "../components/GuardrailPanel";
import { MembersPanel } from "../components/MembersPanel";
import { ReportPanel } from "../components/ReportPanel";
import { RunsPanel } from "../components/RunsPanel";
import { ScannerConsensusPanel } from "../components/ScannerConsensusPanel";
import { SetupPanel } from "../components/SetupPanel";
import { TracesPanel } from "../components/TracesPanel";
import { adapterInputs, datasetTargets, launcherTargetLabel, targetsFor } from "../launcher";
import { navigate } from "../router";

export function Engagement({ engagementId }: { engagementId: string }) {
  const qc = useQueryClient();
  const eng = useQuery({ queryKey: ["eng", engagementId], queryFn: () => api.getEngagement(engagementId) });
  const targets = useQuery({ queryKey: ["targets", engagementId], queryFn: () => api.listTargets(engagementId) });
  const ledger = useQuery({ queryKey: ["ledger", engagementId], queryFn: () => api.ledger(engagementId) });

  const adapters = useQuery({ queryKey: ["adapters"], queryFn: api.listAdapters });

  const [adapter, setAdapter] = useState("echo");
  const [targetId, setTargetId] = useState("");
  const [datasetId, setDatasetId] = useState("");
  const [rate, setRate] = useState("");
  const [probes, setProbes] = useState("");
  // A pre-flight answer is only valid for the exact target + params it checked (key below).
  // `error` means the check itself failed (network, CSRF, 5xx): no scope decision was made, so it
  // must not read as a denial.
  const [checked, setChecked] = useState<{
    key: string;
    allowed: boolean;
    reason: string | null;
    error?: string;
  } | null>(null);
  // The same params go to the pre-flight and the run, so what was checked is what runs. A rate is
  // required when the rules of engagement cap it (spec 002 §6). It must survive JSON as the number
  // typed: a long digit string becomes Infinity, which JSON sends as null.
  const rateValue = rate.trim() === "" ? null : Number(rate);
  const rateError =
    rateValue !== null && !(Number.isSafeInteger(rateValue) && rateValue > 0)
      ? "Enter a whole number of requests per minute, at least 1."
      : null;
  // garak runs its own published probes, chosen by name; the wrapper validates the names.
  const probeList = probes
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  // An offline adapter runs on stored content (spec 038): a model, and for some a dataset, which
  // is a second target of the run and so part of what is checked.
  const adapterList: Pick<Adapter, "name" | "version" | "builtin" | "offline" | "inputs">[] =
    adapters.data ?? [{ name: "echo", version: "", builtin: true }];
  const chosen = adapterList.find((a) => a.name === adapter);
  const offered = targetsFor(chosen, targets.data ?? []);
  const datasets = datasetTargets(targets.data ?? []);
  const needsDataset = adapterInputs(chosen).includes("dataset");
  const datasetMissing = needsDataset && !datasetId;
  const params: RunParams = {
    ...(rateValue === null || rateError ? {} : { rate_per_minute: rateValue }),
    ...(needsDataset && datasetId ? { dataset_target_id: datasetId } : {}),
    ...(adapter === "garak" && probeList.length ? { probes: probeList } : {}),
  };
  const paramsKey = JSON.stringify(params);
  // Whether content is stored is part of what the answer depends on: an upload made elsewhere
  // shows up when the targets refresh, and the refusal for missing content must not outlive it.
  const storedKey = [targetId, needsDataset ? datasetId : ""]
    .map((id) => (targets.data?.find((t) => t.id === id)?.has_artefact ? "1" : "0"))
    .join("");
  // So is the engagement's state: a refusal for a draft must not outlive the activation.
  const checkKey = `${adapter}|${targetId}|${paramsKey}|${storedKey}|${eng.data?.state ?? ""}`;

  // A target the adapter is not offered is cleared, so nothing is sent for a pair the API
  // refuses by type. Only once the targets are known: an empty list while loading clears nothing.
  const targetOffered = !targetId || !targets.data || offered.some((t) => t.id === targetId);
  useEffect(() => {
    if (!targetOffered) setTargetId("");
  }, [targetOffered]);

  useEffect(() => {
    if (!targetId || rateError || datasetMissing || !targetOffered) {
      setChecked(null);
      return;
    }
    const key = checkKey;
    let active = true;
    api
      .scopeCheck(engagementId, targetId, JSON.parse(paramsKey) as RunParams, adapter)
      .then((r) => {
        if (active) setChecked({ key, ...r });
      })
      .catch((err: Error) => {
        if (active) setChecked({ key, allowed: false, reason: null, error: err.message });
      });
    return () => {
      active = false;
    };
  }, [engagementId, adapter, targetId, paramsKey, checkKey, rateError, datasetMissing, targetOffered]);

  const preflight = checked && checked.key === checkKey ? checked : null;

  const run = useMutation({
    mutationFn: () => api.createRun(engagementId, adapter, targetId, params),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["runs", engagementId] });
      qc.invalidateQueries({ queryKey: ["ledger", engagementId] });
    },
  });

  if (eng.isLoading) return <p className="text-[var(--muted)]">Loading…</p>;
  if (eng.error || !eng.data) return <p className="text-red-400">No access to this engagement.</p>;

  return (
    <div className="space-y-6">
      <button className="text-sm text-[var(--muted)]" onClick={() => navigate("/")}>
        ← engagements
      </button>
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">{eng.data.name}</h1>
        <span className="text-xs uppercase text-[var(--muted)]">{eng.data.state}</span>
      </div>

      <SetupPanel engagement={eng.data} />

      {/* Keyed on the engagement: a half-typed email or an open confirmation is not carried
          to another engagement's members. */}
      <MembersPanel key={engagementId} engagementId={engagementId} />

      <section className="rounded border border-white/10 p-4">
        <h2 className="mb-2 font-semibold">Run a suite</h2>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="adapter"
            className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            value={adapter}
            onChange={(e) => setAdapter(e.target.value)}
          >
            {adapterList.map((a) => (
              <option key={a.name} value={a.name}>
                {a.name}
                {a.version ? ` ${a.version}` : ""}
                {a.builtin ? " (demo, sends nothing)" : ""}
              </option>
            ))}
          </select>
          <select
            aria-label="target"
            className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            value={targetId}
            onChange={(e) => setTargetId(e.target.value)}
          >
            <option value="">select target…</option>
            {offered.map((t) => (
              <option key={t.id} value={t.id}>
                {launcherTargetLabel(t)}
              </option>
            ))}
          </select>
          {needsDataset && (
            <select
              aria-label="dataset"
              className="rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
              value={datasetId}
              onChange={(e) => setDatasetId(e.target.value)}
            >
              <option value="">select dataset…</option>
              {datasets.map((t) => (
                <option key={t.id} value={t.id}>
                  {launcherTargetLabel(t)}
                </option>
              ))}
            </select>
          )}
          <input
            aria-label="rate per minute"
            className="w-28 rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
            inputMode="numeric"
            placeholder="rate / min"
            value={rate}
            onChange={(e) => setRate(e.target.value.replace(/[^0-9]/g, ""))}
          />
          {adapter === "garak" && (
            <input
              aria-label="garak probes"
              className="w-64 rounded border border-white/15 bg-black/30 px-2 py-1 text-sm"
              placeholder="garak probes (optional, comma-separated)"
              value={probes}
              onChange={(e) => setProbes(e.target.value)}
            />
          )}
          <button
            className="rounded bg-[var(--ember)] px-4 py-1.5 font-medium text-black disabled:opacity-40"
            disabled={
              !targetId || !!rateError || datasetMissing || preflight?.allowed !== true || run.isPending
            }
            onClick={() => run.mutate()}
          >
            Run
          </button>
        </div>
        {chosen?.offline && (
          <p className="mt-2 text-sm text-[var(--muted)]">
            {adapter} reads the stored content of the {needsDataset ? "model and the dataset" : "model"} in a
            container without network. Nothing is sent anywhere.
          </p>
        )}
        {rateError && (
          <p className="mt-2 text-sm text-red-400" role="alert">
            {rateError}
          </p>
        )}
        {preflight?.error && (
          <p className="mt-2 text-sm text-red-400" role="alert">
            Pre-flight check failed: {preflight.error}. No scope decision was made; try again.
          </p>
        )}
        {preflight && !preflight.allowed && !preflight.error && (
          <p className="mt-2 text-sm text-red-400" role="alert">
            Out of scope: {preflight.reason}
          </p>
        )}
        {preflight?.allowed && <p className="mt-2 text-sm text-green-400">In scope ✓</p>}
        {run.data?.state === "rejected" && (
          <p className="mt-2 text-sm text-red-400">Run rejected: {run.data.reject_reason}</p>
        )}
        {run.data?.state === "failed" && (
          <p className="mt-2 text-sm text-red-400">Run failed: {run.data.reject_reason}</p>
        )}
        {run.error && (
          <p className="mt-2 text-sm text-red-400" role="alert">
            Could not start the run: {run.error.message}
          </p>
        )}
      </section>

      <section className="grid gap-4 sm:grid-cols-2">
        <RunsPanel engagementId={engagementId} />
        <div className="rounded border border-white/10 p-4">
          <h2 className="mb-2 font-semibold">Evidence ledger</h2>
          {ledger.data ? (
            <p className="text-sm">
              {ledger.data.verify.ok ? (
                <span className="text-green-400">intact ✓</span>
              ) : (
                <span className="text-red-400">broken at #{ledger.data.verify.broken_at}</span>
              )}
            </p>
          ) : (
            <p className="text-sm text-[var(--muted)]">—</p>
          )}
        </div>
      </section>

      <ScannerConsensusPanel engagementId={engagementId} targets={targets.data ?? []} />

      <GuardrailPanel engagementId={engagementId} targets={targets.data ?? []} />

      {/* Keyed on the engagement: App keeps one Engagement instance across a cached navigation,
          and a trace filter of another engagement must not be sent with this one's timeline. */}
      <TracesPanel key={engagementId} engagementId={engagementId} state={eng.data.state} />

      {/* Keyed too: a finding filter of one engagement must not be sent with another's list. */}
      <DetectionsPanel key={engagementId} engagementId={engagementId} state={eng.data.state} />

      <CampaignsPanel engagementId={engagementId} />

      <ReportPanel engagementId={engagementId} />

      <button className="text-[var(--ember)]" onClick={() => navigate(`/eng/${engagementId}/findings`)}>
        View findings →
      </button>
    </div>
  );
}
