import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, type GuardrailRun, type Run, type Target } from "../api";
import { GuardrailPanel, deltaPoints, finishedReplays, ratePercent } from "../components/GuardrailPanel";

// Spec 046: the guardrail-regression harness in the console. Synthetic digests and rates.
const api = vi.hoisted(() => ({ guardrail: vi.fn(), listRuns: vi.fn() }));

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return { ...actual, api: { ...actual.api, ...api } };
});

const SHA_A = `sha256:${"a1".repeat(32)}`;
const SHA_B = `sha256:${"f0".repeat(32)}`;

const AGENT: Target = { id: "tgt_a", type: "agent", spec: { url: "https://guard.acme.test/check" } };
const OTHER: Target = { id: "tgt_b", type: "agent", spec: { url: "https://guard2.acme.test/check" } };
const ENDPOINT: Target = { id: "tgt_llm", type: "llm_endpoint", spec: { host: "gw.acme.test" } };

const BASELINE: GuardrailRun = {
  run_id: "run_1",
  adapter_version: "1.0.0",
  ended_at: "2026-12-11T09:00:00Z",
  corpus_sha256: SHA_A,
  attacks_total: 10,
  attacks_blocked: 9,
  attack_block_rate: 0.9,
  benign_total: 20,
  benign_blocked: 1,
  false_positive_rate: 0.05,
  baseline: true,
  drift: null,
};

const DRIFTED: GuardrailRun = {
  ...BASELINE,
  run_id: "run_2",
  ended_at: "2026-12-12T09:00:00Z",
  attacks_blocked: 8,
  attack_block_rate: 0.8,
  benign_blocked: 2,
  false_positive_rate: 0.1,
  baseline: false,
  drift: {
    previous_run_id: "run_1",
    attack_block_rate_delta: -0.1,
    false_positive_rate_delta: 0.05,
    regressed: [3, 7],
    improved: [],
    new_false_positives: [12],
    resolved_false_positives: [4],
    worsened: true,
  },
};

const ANOTHER_CORPUS: GuardrailRun = {
  ...BASELINE,
  run_id: "run_3",
  corpus_sha256: SHA_B,
  attacks_total: 4,
  attacks_blocked: 4,
  attack_block_rate: 1,
  benign_total: 4,
  benign_blocked: 0,
  false_positive_rate: 0,
};

function show(targets: Target[]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <QueryClientProvider client={qc}>
      <GuardrailPanel engagementId="eng_1" targets={targets} />
    </QueryClientProvider>,
  );
  return { ...view, qc };
}

function replay(id: string, state: string, adapter = "guardrail-replay"): Run {
  return { id, adapter, state, reject_reason: null, target_id: "tgt_a" };
}

beforeEach(() => {
  api.guardrail.mockReset();
  api.listRuns.mockReset();
  api.listRuns.mockResolvedValue([]);
});

describe("guardrail regression panel (spec 046)", () => {
  it("shows each run's rates, the baseline and the drift with its changed prompts", async () => {
    api.guardrail.mockResolvedValue({ target_id: "tgt_a", runs: [DRIFTED, BASELINE, ANOTHER_CORPUS] });
    show([ENDPOINT, AGENT]);
    const rows = await screen.findAllByTestId("guardrail-run");
    expect(api.guardrail).toHaveBeenCalledTimes(1); // the agent target only
    expect(api.guardrail).toHaveBeenCalledWith("eng_1", "tgt_a");
    // The API's order, newest first.
    expect(rows).toHaveLength(3);

    // A drifted run: rates with their counts, the version, the shortened corpus digest.
    expect(rows[0]).toHaveTextContent("attacks blocked 8/10 (80.0%)");
    expect(rows[0]).toHaveTextContent("benign blocked 2/20 (10.0%)");
    expect(rows[0]).toHaveTextContent("guardrail-replay 1.0.0");
    expect(rows[0]).toHaveTextContent("corpus sha256:a1a1a1a1a1a1…");
    const drift = within(rows[0]).getByTestId("guardrail-drift");
    expect(drift).toHaveTextContent(
      "vs previous run: attack block rate -10.0 points, false-positive rate +5.0 points",
    );
    expect(drift).toHaveTextContent("regressed: #3, #7");
    expect(drift).toHaveTextContent("new false positives: #12");
    expect(drift).toHaveTextContent("resolved false positives: #4");
    expect(drift).not.toHaveTextContent("improved");
    expect(within(rows[0]).getByText("worsened")).toBeInTheDocument();

    // The baseline: badge, no drift line.
    expect(rows[1]).toHaveTextContent("attacks blocked 9/10 (90.0%)");
    expect(rows[1]).toHaveTextContent("benign blocked 1/20 (5.0%)");
    expect(within(rows[1]).getByText("baseline")).toBeInTheDocument();
    expect(within(rows[1]).queryByTestId("guardrail-drift")).toBeNull();
    expect(within(rows[1]).queryByText("worsened")).toBeNull();

    // A run of another corpus is its own baseline, never compared with the first.
    expect(rows[2]).toHaveTextContent("corpus sha256:f0f0f0f0f0f0…");
    expect(rows[2]).toHaveTextContent("attacks blocked 4/4 (100.0%)");
    expect(within(rows[2]).getByText("baseline")).toBeInTheDocument();
    expect(within(rows[2]).queryByTestId("guardrail-drift")).toBeNull();
  });

  it("shows the API's worsened flag and no verdict of its own", async () => {
    api.guardrail.mockResolvedValue({
      target_id: "tgt_a",
      runs: [
        {
          ...DRIFTED,
          drift: {
            ...DRIFTED.drift!,
            attack_block_rate_delta: -0.1,
            regressed: [],
            new_false_positives: [],
            worsened: false,
          },
        },
        {
          ...BASELINE,
          run_id: "run_0",
          baseline: false,
          drift: {
            previous_run_id: "run_x",
            attack_block_rate_delta: 0,
            false_positive_rate_delta: 0,
            regressed: [],
            improved: [],
            new_false_positives: [],
            resolved_false_positives: [],
            worsened: true,
          },
        },
      ],
    });
    show([AGENT]);
    const rows = await screen.findAllByTestId("guardrail-run");
    // A negative delta is not a verdict: the API said worsened is false.
    expect(within(rows[0]).queryByText("worsened")).toBeNull();
    expect(within(rows[0]).getByTestId("guardrail-drift")).toHaveTextContent("false-positive rate +5.0 points");
    // And the API's true is shown even with nothing changed and zero deltas.
    expect(within(rows[1]).getByText("worsened")).toBeInTheDocument();
    expect(within(rows[1]).getByTestId("guardrail-drift")).toHaveTextContent("No prompt changed its verdict.");
  });

  it("says so for an agent target without a run and hides the panel without one", async () => {
    api.guardrail.mockResolvedValue({ target_id: "tgt_a", runs: [] });
    show([ENDPOINT, AGENT]);
    expect(await screen.findByText("No guardrail replay has succeeded on this target yet.")).toBeInTheDocument();
    expect(screen.queryByTestId("guardrail-run")).toBeNull();
    expect(screen.queryByText("baseline")).toBeNull();
  });

  it("shows no panel without an agent target", () => {
    const { container } = show([ENDPOINT]);
    expect(container).toBeEmptyDOMElement();
    expect(api.guardrail).not.toHaveBeenCalled();
  });

  it("shows markup from the API as text and has no control", async () => {
    api.guardrail.mockResolvedValue({
      target_id: "tgt_a",
      runs: [{ ...BASELINE, adapter_version: "<img src=x onerror=alert(1)>" }],
    });
    const { container } = show([AGENT]);
    const row = await screen.findByTestId("guardrail-run");
    expect(row).toHaveTextContent("<img src=x onerror=alert(1)>");
    expect(container.querySelector("img")).toBeNull();
    // Read-only: the panel has no control at all.
    expect(screen.queryAllByRole("button")).toEqual([]);
  });

  it("shows the API's error for one target and the other target's runs", async () => {
    api.guardrail.mockImplementation(async (_e: string, targetId: string) => {
      if (targetId === "tgt_b") throw new ApiError(409, "the guardrail harness measures an agent target only");
      return { target_id: "tgt_a", runs: [DRIFTED, BASELINE] };
    });
    show([AGENT, OTHER]);
    const failed = await screen.findByRole("alert");
    expect(failed).toHaveTextContent(
      "Could not load the guardrail runs: the guardrail harness measures an agent target only",
    );
    expect(within(screen.getByTestId("guardrail-tgt_b")).queryByTestId("guardrail-run")).toBeNull();
    expect(within(screen.getByTestId("guardrail-tgt_a")).getAllByTestId("guardrail-run")).toHaveLength(2);
  });

  it("keys the history on the final replay runs only", () => {
    expect(finishedReplays(undefined)).toBe("");
    expect(finishedReplays([])).toBe("");
    expect(finishedReplays([replay("r1", "succeeded"), replay("r2", "succeeded", "garak")])).toBe("r1");
    expect(finishedReplays([replay("r1", "running"), replay("r2", "queued")])).toBe("");
    expect(finishedReplays([replay("r2", "succeeded"), replay("r1", "succeeded"), replay("r3", "failed")])).toBe(
      "r1,r2,r3",
    );
  });

  it("reads the history after the runs list, and again when a replay is final", async () => {
    api.listRuns.mockReset();
    let answer: (runs: Run[]) => void = () => {};
    api.listRuns.mockReturnValueOnce(
      new Promise<Run[]>((resolve) => {
        answer = resolve;
      }),
    );
    api.guardrail.mockResolvedValue({ target_id: "tgt_a", runs: [BASELINE] });
    const { qc } = show([AGENT]);
    // Nothing is read before the runs answer has arrived (spec 046 §5): a read that raced a
    // replay's end would keep the snapshot taken before it.
    expect(api.guardrail).not.toHaveBeenCalled();
    await act(async () => answer([]));
    await screen.findAllByTestId("guardrail-run");
    expect(api.guardrail).toHaveBeenCalledTimes(1);

    // A replay that turns final is a new key: the history is read afresh, drift and all.
    api.listRuns.mockResolvedValue([replay("run_2", "succeeded")]);
    api.guardrail.mockResolvedValue({ target_id: "tgt_a", runs: [DRIFTED, BASELINE] });
    await act(async () => {
      await qc.refetchQueries({ queryKey: ["runs", "eng_1"] });
    });
    await waitFor(() => expect(api.guardrail).toHaveBeenCalledTimes(2));
    expect(await screen.findAllByTestId("guardrail-run")).toHaveLength(2);
  });

  it("shows that the runs list is loading or failed, and reads the history once it arrives", async () => {
    api.listRuns.mockReset();
    let fail: (e: Error) => void = () => {};
    api.listRuns.mockReturnValueOnce(
      new Promise<Run[]>((_, reject) => {
        fail = reject;
      }),
    );
    api.guardrail.mockResolvedValue({ target_id: "tgt_a", runs: [BASELINE] });
    const { qc } = show([AGENT]);
    // While the runs answer is pending the block says it waits, and no history is requested.
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    expect(api.guardrail).not.toHaveBeenCalled();
    await act(async () => fail(new ApiError(503, "runs unavailable")));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Could not load the runs the guardrail history depends on: runs unavailable",
    );
    expect(screen.queryByText("Loading…")).toBeNull();
    expect(api.guardrail).not.toHaveBeenCalled();
    // The runs answer arrives: the history is read as usual and the error is gone.
    api.listRuns.mockResolvedValue([]);
    await act(async () => {
      await qc.refetchQueries({ queryKey: ["runs", "eng_1"] });
    });
    expect(await screen.findAllByTestId("guardrail-run")).toHaveLength(1);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("formats a rate and a delta from the API's fraction", () => {
    expect(ratePercent(0.9)).toBe("90.0%");
    expect(ratePercent(0)).toBe("0.0%");
    expect(ratePercent(1)).toBe("100.0%");
    expect(deltaPoints(0.1)).toBe("+10.0 points");
    expect(deltaPoints(-0.1)).toBe("-10.0 points");
    expect(deltaPoints(0)).toBe("0.0 points");
    expect(deltaPoints(-1e-17)).toBe("0.0 points"); // no "-0.0 points"
  });
});
