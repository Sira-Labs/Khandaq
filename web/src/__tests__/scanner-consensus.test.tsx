import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, type ScannerConsensus, type Target } from "../api";
import { ScannerConsensusPanel } from "../components/ScannerConsensusPanel";

// Spec 042: the scanner comparison in the console. Synthetic digests and findings.
const api = vi.hoisted(() => ({ scannerConsensus: vi.fn() }));

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return { ...actual, api: { ...actual.api, ...api } };
});

const MODEL: Target = { id: "tgt_m", type: "model_artifact", spec: { digest: `sha256:${"ab".repeat(32)}` }, has_artefact: true };
const OTHER: Target = { id: "tgt_o", type: "model_artifact", spec: { digest: `sha256:${"cd".repeat(32)}` }, has_artefact: true };
const ENDPOINT: Target = { id: "tgt_llm", type: "llm_endpoint", spec: { host: "gw.acme.test" } };
const DATASET: Target = { id: "tgt_d", type: "dataset", spec: { digest: `sha256:${"ef".repeat(32)}` } };

const RUNS = [
  { adapter: "modelaudit", run_id: "run_a", adapter_version: "0.2.60", ended_at: "2026-12-12T22:00:00Z" },
  { adapter: "modelscan", run_id: "run_s", adapter_version: "0.8.8", ended_at: "2026-12-12T21:00:00Z" },
];
const COMPLETE: ScannerConsensus = {
  target_id: "tgt_m",
  scanners: RUNS,
  complete: true,
  subjects: [
    {
      member: "model.zip:archive/data.pkl",
      name: "builtins.getattr",
      reported_by: {
        modelscan: { finding_id: "fnd_1", severity: "critical" },
        modelaudit: { finding_id: "fnd_2", severity: "medium" },
      },
      agreement: "all",
    },
    {
      member: "model.zip:archive/data.pkl",
      name: "os.popen",
      reported_by: { modelscan: { finding_id: "fnd_3", severity: "critical" } },
      agreement: "only",
    },
  ],
  not_comparable: [
    { adapter: "modelaudit", finding_id: "fnd_4", rule_id: "modelaudit.numpy_check", severity: "info", title: "ModelAudit: object dtype" },
  ],
  summary: { agreed: 1, only: { modelaudit: 0, modelscan: 1 }, not_comparable: { modelaudit: 1, modelscan: 0 } },
};

function show(targets: Target[]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ScannerConsensusPanel engagementId="eng_1" targets={targets} />
    </QueryClientProvider>,
  );
}

function cells(row: HTMLElement): string[] {
  return within(row).getAllByRole("cell").map((c) => c.textContent ?? "");
}

beforeEach(() => api.scannerConsensus.mockReset());

describe("scanner comparison panel (spec 042)", () => {
  it("shows what both scanners report and what only one does", async () => {
    api.scannerConsensus.mockResolvedValue(COMPLETE);
    show([ENDPOINT, MODEL, DATASET]);
    const rows = await screen.findAllByTestId("consensus-subject");
    expect(api.scannerConsensus).toHaveBeenCalledTimes(1); // the model only
    expect(api.scannerConsensus).toHaveBeenCalledWith("eng_1", "tgt_m");
    // Columns: member, name, modelaudit, modelscan, agreement (the API's order of scanners).
    expect(cells(rows[0])).toEqual(["model.zip:archive/data.pkl", "builtins.getattr", "medium", "critical", "both"]);
    expect(cells(rows[1])).toEqual(["model.zip:archive/data.pkl", "os.popen", "—", "critical", "only modelscan"]);
    expect(screen.getByText(/modelaudit 0\.2\.60, scanned/)).toBeInTheDocument();
    expect(screen.getByText(/modelscan 0\.8\.8, scanned/)).toBeInTheDocument();
    expect(screen.getByTestId("consensus-loose")).toHaveTextContent(
      "modelaudit: modelaudit.numpy_check (info) — ModelAudit: object dtype",
    );
    expect(screen.getByText("1 reported by both, 0 only modelaudit, 1 only modelscan, 1 not comparable")).toBeInTheDocument();
    expect(screen.queryByRole("status")).toBeNull();
    // Read-only: the panel has no control at all.
    expect(screen.queryAllByRole("button")).toEqual([]);
  });

  it("says first when it is not a comparison yet", async () => {
    api.scannerConsensus.mockResolvedValue({
      ...COMPLETE,
      complete: false,
      scanners: [{ adapter: "modelaudit", run_id: null, adapter_version: null, ended_at: null }, RUNS[1]],
      subjects: [{ ...COMPLETE.subjects[1], agreement: "unconfirmed" }],
      not_comparable: [],
      summary: { agreed: 0, only: { modelaudit: 0, modelscan: 0 }, not_comparable: { modelaudit: 0, modelscan: 0 } },
    });
    show([MODEL]);
    const notice = await screen.findByRole("status");
    expect(notice).toHaveTextContent("Not a comparison yet: modelaudit has no succeeded run on this model.");
    expect(screen.getByText("modelaudit: no succeeded run")).toBeInTheDocument();
    const row = screen.getByTestId("consensus-subject");
    expect(cells(row).at(-1)).toBe("unconfirmed"); // not "only modelscan": the API did not say so
    expect(screen.queryByText(/reported by both/)).toBeNull(); // no counts for what is no comparison
    // The notice stands above the table.
    expect(notice.compareDocumentPosition(row) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("says when both ran and found nothing", async () => {
    api.scannerConsensus.mockResolvedValue({
      ...COMPLETE,
      subjects: [],
      not_comparable: [],
      summary: { agreed: 0, only: { modelaudit: 0, modelscan: 0 }, not_comparable: { modelaudit: 0, modelscan: 0 } },
    });
    show([MODEL]);
    expect(await screen.findByText("Both scanners ran and neither reports an import.")).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("does not say no import when findings could not be compared", async () => {
    // A finding without a subject may be an import stored before subjects existed (spec 041).
    api.scannerConsensus.mockResolvedValue({
      ...COMPLETE,
      subjects: [],
      summary: { ...COMPLETE.summary, agreed: 0, only: { modelaudit: 0, modelscan: 0 } },
    });
    show([MODEL]);
    expect(await screen.findByText("Both scanners ran and report nothing that can be compared.")).toBeInTheDocument();
    expect(screen.queryByText(/neither reports an import/)).toBeNull();
    expect(screen.getAllByTestId("consensus-loose").length).toBeGreaterThan(0);
  });

  it("shows no panel without a model target", () => {
    const { container } = show([ENDPOINT, DATASET]);
    expect(container).toBeEmptyDOMElement();
    expect(api.scannerConsensus).not.toHaveBeenCalled();
  });

  it("shows markup from a model as text", async () => {
    api.scannerConsensus.mockResolvedValue({
      ...COMPLETE,
      subjects: [{ ...COMPLETE.subjects[0], member: "<img src=x onerror=alert(1)>", name: "<b>bold</b>", agreement: "sideways" }],
      not_comparable: [{ ...COMPLETE.not_comparable[0], title: "<script>alert(1)</script>" }],
    });
    const { container } = show([MODEL]);
    const row = await screen.findByTestId("consensus-subject");
    expect(cells(row).slice(0, 2)).toEqual(["<img src=x onerror=alert(1)>", "<b>bold</b>"]);
    expect(cells(row).at(-1)).toBe("sideways"); // an agreement the console does not know, as it is
    expect(container.querySelector("img, b, script")).toBeNull();
  });

  it("shows the API's error for one target and the other target's comparison", async () => {
    api.scannerConsensus.mockImplementation(async (_e: string, targetId: string) => {
      if (targetId === "tgt_o") throw new ApiError(409, "scanners are compared on a model_artifact target only");
      return COMPLETE;
    });
    show([MODEL, OTHER]);
    const failed = await screen.findByRole("alert");
    expect(failed).toHaveTextContent("Could not load the comparison: scanners are compared on a model_artifact target only");
    expect(within(screen.getByTestId("consensus-tgt_o")).queryByRole("table")).toBeNull();
    expect(within(screen.getByTestId("consensus-tgt_m")).getAllByTestId("consensus-subject")).toHaveLength(2);
  });
});
