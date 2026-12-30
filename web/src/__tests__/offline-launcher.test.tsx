import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Spec 038: the run launcher for offline adapters. Synthetic digests only.
const MODEL = `sha256:${"a".repeat(64)}`;
const EMPTY_MODEL = `sha256:${"b".repeat(64)}`;
const DATA = `sha256:${"c".repeat(64)}`;

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      getEngagement: vi.fn(async () => ({
        id: "eng_1", name: "Acme", client: null, state: "active",
        owner_user_id: "usr_1", authorisation_ref: "SOW-1",
      })),
      listTargets: vi.fn(async () => [
        { id: "tgt_llm", type: "llm_endpoint", spec: { host: "gw.acme.test" } },
        { id: "tgt_model", type: "model_artifact", spec: { digest: MODEL }, has_artefact: true, artefact_bytes: 10 },
        { id: "tgt_empty", type: "model_artifact", spec: { digest: EMPTY_MODEL }, has_artefact: false },
        { id: "tgt_data", type: "dataset", spec: { digest: DATA }, has_artefact: true, artefact_bytes: 20 },
      ]),
      listRuns: vi.fn(async () => []),
      // The members panel (spec 063) reads who is on the engagement.
      listMembers: vi.fn(async () => [{ user_id: "usr_1", role: "owner", email: "owner@example.test" }]),
      me: vi.fn(async () => ({
        id: "usr_1", email: "owner@example.test", display_name: null,
        org_role: "member", csrf_token: "csrf", auth: "session",
      })),
      // The engagement page also shows the imported traces and the timeline (spec 050).
      listTraces: vi.fn(async () => []),
      // …and the detections beside them (spec 054).
      listDetections: vi.fn(async () => []),
      listFindings: vi.fn(async () => []),
      incidentTimeline: vi.fn(async () => ({
        engagement_id: "eng_1",
        from: null,
        to: null,
        truncated: false,
        entries: [],
      })),
      listCampaigns: vi.fn(async () => []),
      ledger: vi.fn(async () => ({ root: null, verify: { ok: true } })),
      scopeCheck: vi.fn(),
      // The page also shows the scanner comparison for its model targets (spec 042).
      scannerConsensus: vi.fn(async (_e: string, targetId: string) => ({
        target_id: targetId,
        scanners: [],
        complete: false,
        subjects: [],
        not_comparable: [],
        summary: { agreed: 0, only: {}, not_comparable: {} },
      })),
      listAdapters: vi.fn(async () => [
        { name: "echo", version: "0.1.0", phases: [], frameworks: [], builtin: true, paces_requests: true, offline: false, inputs: [] },
        { name: "garak", version: "0.17.0", phases: [], frameworks: [], builtin: false, paces_requests: false, offline: false, inputs: [] },
        { name: "art", version: "1.20.1", phases: [], frameworks: [], builtin: false, paces_requests: true, offline: true, inputs: ["model", "dataset"] },
        { name: "modelscan", version: "0.8.8", phases: [], frameworks: [], builtin: false, paces_requests: true, offline: true, inputs: ["model"] },
      ]),
      createRun: vi.fn(async () => ({ id: "run_1", adapter: "art", state: "queued", reject_reason: null, target_id: "tgt_model" })),
    },
  };
});

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>;
}

function targetOptions(): string[] {
  const select = screen.getByLabelText("target") as HTMLSelectElement;
  return [...select.options].map((o) => o.value).filter(Boolean);
}

async function open(adapter: string) {
  const { Engagement } = await import("../pages/Engagement");
  render(wrap(<Engagement engagementId="eng_1" />));
  await screen.findByText("Acme");
  await screen.findByRole("option", { name: /modelscan/ });
  await waitFor(() => expect(targetOptions()).toContain("tgt_llm"));
  fireEvent.change(screen.getByLabelText("adapter"), { target: { value: adapter } });
}

describe("Run launcher for offline adapters (spec 038)", () => {
  beforeEach(async () => {
    const { api } = await import("../api");
    vi.mocked(api.scopeCheck).mockReset();
    vi.mocked(api.scopeCheck).mockResolvedValue({ allowed: true, reason: null });
    vi.mocked(api.createRun).mockClear();
  });

  it("offers an offline adapter only model targets", async () => {
    await open("modelscan");
    expect(targetOptions()).toEqual(["tgt_model", "tgt_empty"]);
    expect(screen.getByRole("option", { name: "model_artifact: sha256:aaaaaaaaaaaa… (content stored)" })).toBeInTheDocument();
    expect(screen.getByText(/container without network/)).toBeInTheDocument();
    expect(screen.queryByLabelText("dataset")).toBeNull();

    // A container adapter that reaches a network is offered no stored content; echo anything.
    fireEvent.change(screen.getByLabelText("adapter"), { target: { value: "garak" } });
    expect(targetOptions()).toEqual(["tgt_llm"]);
    expect(screen.queryByText(/container without network/)).toBeNull();
    fireEvent.change(screen.getByLabelText("adapter"), { target: { value: "echo" } });
    expect(targetOptions()).toEqual(["tgt_llm", "tgt_model", "tgt_empty", "tgt_data"]);
  });

  it("clears a target the adapter is not offered", async () => {
    const { api } = await import("../api");
    await open("garak");
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_llm" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Run" })).toBeEnabled());
    vi.mocked(api.scopeCheck).mockClear();

    fireEvent.change(screen.getByLabelText("adapter"), { target: { value: "modelscan" } });
    await waitFor(() => expect((screen.getByLabelText("target") as HTMLSelectElement).value).toBe(""));
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
    expect(api.scopeCheck).not.toHaveBeenCalled(); // never asked for modelscan on an endpoint
  });

  it("runs art with the chosen dataset, checked with it", async () => {
    const { api } = await import("../api");
    await open("art");
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_model" } });
    const dataset = screen.getByLabelText("dataset") as HTMLSelectElement;
    expect([...dataset.options].map((o) => o.value).filter(Boolean)).toEqual(["tgt_data"]);
    fireEvent.change(dataset, { target: { value: "tgt_data" } });

    const params = { dataset_target_id: "tgt_data" };
    await waitFor(() => expect(api.scopeCheck).toHaveBeenLastCalledWith("eng_1", "tgt_model", params, "art"));
    const run = screen.getByRole("button", { name: "Run" });
    await waitFor(() => expect(run).toBeEnabled());
    fireEvent.click(run);
    await waitFor(() => expect(api.createRun).toHaveBeenCalledWith("eng_1", "art", "tgt_model", params));
  });

  it("sends nothing for art until a dataset is chosen", async () => {
    const { api } = await import("../api");
    await open("art");
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_model" } });
    await screen.findByLabelText("dataset");
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
    expect(api.scopeCheck).not.toHaveBeenCalled();

    // An approval is for the dataset it was given with: taking the dataset away withdraws it.
    fireEvent.change(screen.getByLabelText("dataset"), { target: { value: "tgt_data" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Run" })).toBeEnabled());
    fireEvent.change(screen.getByLabelText("dataset"), { target: { value: "" } });
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
    expect(api.createRun).not.toHaveBeenCalled();
  });

  it("runs modelscan on the model alone", async () => {
    const { api } = await import("../api");
    await open("art");
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_model" } });
    fireEvent.change(screen.getByLabelText("dataset"), { target: { value: "tgt_data" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Run" })).toBeEnabled());

    // The dataset chosen for art is not carried into a run that is handed none.
    fireEvent.change(screen.getByLabelText("adapter"), { target: { value: "modelscan" } });
    await waitFor(() => expect(api.scopeCheck).toHaveBeenLastCalledWith("eng_1", "tgt_model", {}, "modelscan"));
    const run = screen.getByRole("button", { name: "Run" });
    await waitFor(() => expect(run).toBeEnabled());
    fireEvent.click(run);
    await waitFor(() => expect(api.createRun).toHaveBeenCalledWith("eng_1", "modelscan", "tgt_model", {}));
  });

  it("shows that a target has no stored content and why the run is refused", async () => {
    const { api } = await import("../api");
    vi.mocked(api.scopeCheck).mockResolvedValue({
      allowed: false,
      reason: "model: no content is stored for target tgt_empty; upload it first",
    });
    await open("modelscan");
    expect(screen.getByRole("option", { name: "model_artifact: sha256:bbbbbbbbbbbb… (no content stored)" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_empty" } });
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("no content is stored"));
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
  });

  it("asks again once the content is stored", async () => {
    const { api } = await import("../api");
    const { focusManager } = await import("@tanstack/react-query");
    vi.mocked(api.scopeCheck).mockResolvedValue({
      allowed: false,
      reason: "model: no content is stored for target tgt_empty; upload it first",
    });
    await open("modelscan");
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_empty" } });
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("no content is stored"));
    expect(api.scopeCheck).toHaveBeenCalledTimes(1);

    // Uploaded elsewhere (the API): the targets refresh, and the old refusal must not stay.
    const before = await vi.mocked(api.listTargets)("eng_1");
    vi.mocked(api.listTargets).mockResolvedValueOnce(
      before.map((t) => (t.id === "tgt_empty" ? { ...t, has_artefact: true, artefact_bytes: 5 } : t)),
    );
    vi.mocked(api.scopeCheck).mockResolvedValue({ allowed: true, reason: null });
    focusManager.setFocused(false);
    focusManager.setFocused(true);

    await waitFor(() => expect(api.scopeCheck).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByRole("button", { name: "Run" })).toBeEnabled());
    expect(screen.queryByRole("alert")).toBeNull();
    focusManager.setFocused(undefined);
  });

  it("asks again once the engagement is activated", async () => {
    const { api } = await import("../api");
    const { focusManager } = await import("@tanstack/react-query");
    const active = await vi.mocked(api.getEngagement)("eng_1");
    vi.mocked(api.getEngagement).mockResolvedValueOnce({ ...active, state: "draft" });
    vi.mocked(api.scopeCheck).mockResolvedValue({ allowed: false, reason: "engagement is 'draft', not active" });
    await open("modelscan");
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_model" } });
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("not active"));
    expect(api.scopeCheck).toHaveBeenCalledTimes(1);

    vi.mocked(api.scopeCheck).mockResolvedValue({ allowed: true, reason: null });
    focusManager.setFocused(false);
    focusManager.setFocused(true); // the engagement is read again: now active

    await waitFor(() => expect(api.scopeCheck).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByRole("button", { name: "Run" })).toBeEnabled());
    focusManager.setFocused(undefined);
  });

  it("treats an API that does not say as not offline", async () => {
    const { adapterInputs, targetsFor } = await import("../launcher");
    const targets = [
      { id: "a", type: "llm_endpoint", spec: {} },
      { id: "b", type: "model_artifact", spec: {} },
    ];
    expect(adapterInputs({})).toEqual([]);
    expect(adapterInputs({ offline: false, inputs: ["model"] })).toEqual([]);
    expect(targetsFor(undefined, targets)).toEqual(targets);
    expect(targetsFor({ builtin: false }, targets).map((t) => t.id)).toEqual(["a"]);
  });
});
