import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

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
      listTargets: vi.fn(async () => [{ id: "tgt_1", type: "llm_endpoint", spec: { host: "gw.acme.test" } }]),
      listRuns: vi.fn(async () => []),
      // The members panel (spec 063) reads who is on the engagement.
      listMembers: vi.fn(async () => [{ user_id: "usr_1", role: "owner", email: "owner@example.test" }]),
      me: vi.fn(async () => ({
        id: "usr_1", email: "owner@example.test", display_name: null,
        org_role: "member", csrf_token: "csrf", auth: "session",
      })),
      listTraces: vi.fn(async () => []),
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
      scopeCheck: vi.fn(async () => ({ allowed: false, reason: "host 'gw.acme.test' is not in the allow-list" })),
      listAdapters: vi.fn(async () => [
        { name: "echo", version: "0.1.0", phases: [], frameworks: [], builtin: true, paces_requests: true },
        { name: "garak", version: "0.17.0", phases: [], frameworks: [], builtin: false, paces_requests: false },
      ]),
      createRun: vi.fn(async () => ({ id: "run_1", adapter: "echo", state: "succeeded", reject_reason: null, target_id: "tgt_1" })),
    },
  };
});

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>;
}

describe("Engagement run launcher", () => {
  it("blocks an out-of-scope launch with the reason (scope pre-flight)", async () => {
    const { Engagement } = await import("../pages/Engagement");
    render(wrap(<Engagement engagementId="eng_1" />));

    await screen.findByText("Acme");
    // Select the target → pre-flight runs → Run stays disabled and the reason is shown.
    const select = screen.getByLabelText("target") as HTMLSelectElement;
    const { fireEvent } = await import("@testing-library/react");
    fireEvent.change(select, { target: { value: "tgt_1" } });

    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Out of scope"));
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
  });

  it("shows a failed pre-flight instead of leaving Run stuck", async () => {
    const { api } = await import("../api");
    vi.mocked(api.scopeCheck).mockRejectedValueOnce(new Error("missing or invalid CSRF token"));
    const { Engagement } = await import("../pages/Engagement");
    const { fireEvent } = await import("@testing-library/react");
    render(wrap(<Engagement engagementId="eng_1" />));

    await screen.findByText("Acme");
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_1" } });

    // A failed request is not a scope decision, so it must not read as "Out of scope".
    const alert = await screen.findByRole("alert");
    await waitFor(() =>
      expect(alert).toHaveTextContent("Pre-flight check failed: missing or invalid CSRF token"),
    );
    expect(alert).not.toHaveTextContent("Out of scope");
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
  });

  it("checks and runs with the same declared rate", async () => {
    const { api } = await import("../api");
    vi.mocked(api.scopeCheck).mockResolvedValue({ allowed: true, reason: null });
    const { Engagement } = await import("../pages/Engagement");
    const { fireEvent } = await import("@testing-library/react");
    render(wrap(<Engagement engagementId="eng_1" />));

    await screen.findByText("Acme");
    fireEvent.change(screen.getByLabelText("rate per minute"), { target: { value: "30" } });
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_1" } });

    await waitFor(() =>
      expect(api.scopeCheck).toHaveBeenLastCalledWith("eng_1", "tgt_1", { rate_per_minute: 30 }, "echo"),
    );
    const run = screen.getByRole("button", { name: "Run" });
    await waitFor(() => expect(run).toBeEnabled());
    fireEvent.click(run);
    await waitFor(() =>
      expect(api.createRun).toHaveBeenCalledWith("eng_1", "echo", "tgt_1", { rate_per_minute: 30 }),
    );
  });

  it("does not let an approval for one rate authorise another", async () => {
    const { api } = await import("../api");
    vi.mocked(api.scopeCheck).mockImplementation(async (_e, _t, params) =>
      (params as { rate_per_minute?: number }).rate_per_minute === 30
        ? { allowed: true, reason: null }
        : new Promise(() => {}), // the new check has not answered yet
    );
    const { Engagement } = await import("../pages/Engagement");
    const { fireEvent } = await import("@testing-library/react");
    render(wrap(<Engagement engagementId="eng_1" />));

    await screen.findByText("Acme");
    fireEvent.change(screen.getByLabelText("rate per minute"), { target: { value: "30" } });
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_1" } });
    const run = screen.getByRole("button", { name: "Run" });
    await waitFor(() => expect(run).toBeEnabled());

    fireEvent.change(screen.getByLabelText("rate per minute"), { target: { value: "999" } });
    expect(run).toBeDisabled(); // the approval was for 30/min, not 999/min
  });

  it("refuses a rate that cannot be sent as a number", async () => {
    const { api } = await import("../api");
    vi.mocked(api.scopeCheck).mockClear();
    vi.mocked(api.scopeCheck).mockResolvedValue({ allowed: true, reason: null });
    const { Engagement } = await import("../pages/Engagement");
    const { fireEvent } = await import("@testing-library/react");
    render(wrap(<Engagement engagementId="eng_1" />));

    await screen.findByText("Acme");
    // 400 digits: Number() gives Infinity, which JSON would send as null.
    fireEvent.change(screen.getByLabelText("rate per minute"), { target: { value: "9".repeat(400) } });
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_1" } });

    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("whole number"));
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
    expect(api.scopeCheck).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("rate per minute"), { target: { value: "0" } });
    expect(screen.getByRole("alert")).toHaveTextContent("at least 1");
  });

  it("runs garak with the chosen probes, checked for that adapter", async () => {
    const { api } = await import("../api");
    vi.mocked(api.scopeCheck).mockReset();
    vi.mocked(api.scopeCheck).mockImplementation(async (_e, _t, _p, adapter) =>
      adapter === "garak" ? { allowed: true, reason: null } : new Promise(() => {}),
    );
    vi.mocked(api.createRun).mockClear();
    const { Engagement } = await import("../pages/Engagement");
    const { fireEvent } = await import("@testing-library/react");
    render(wrap(<Engagement engagementId="eng_1" />));

    await screen.findByText("Acme");
    await screen.findByRole("option", { name: /garak 0\.17\.0/ });
    fireEvent.change(screen.getByLabelText("adapter"), { target: { value: "garak" } });
    fireEvent.change(screen.getByLabelText("garak probes"), { target: { value: "promptinject, dan.Dan_11_0" } });
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_1" } });

    const params = { probes: ["promptinject", "dan.Dan_11_0"] };
    await waitFor(() => expect(api.scopeCheck).toHaveBeenLastCalledWith("eng_1", "tgt_1", params, "garak"));
    const run = screen.getByRole("button", { name: "Run" });
    await waitFor(() => expect(run).toBeEnabled());
    fireEvent.click(run);
    await waitFor(() => expect(api.createRun).toHaveBeenCalledWith("eng_1", "garak", "tgt_1", params));
  });

  it("shows why a capped engagement refuses an adapter that cannot pace its requests", async () => {
    const { api } = await import("../api");
    vi.mocked(api.scopeCheck).mockReset();
    vi.mocked(api.scopeCheck).mockResolvedValue({
      allowed: false,
      reason: "adapter 'garak' cannot hold the rules of engagement's request-rate limit",
    });
    const { Engagement } = await import("../pages/Engagement");
    const { fireEvent } = await import("@testing-library/react");
    render(wrap(<Engagement engagementId="eng_1" />));

    await screen.findByRole("option", { name: /garak/ });
    fireEvent.change(screen.getByLabelText("adapter"), { target: { value: "garak" } });
    fireEvent.change(screen.getByLabelText("target"), { target: { value: "tgt_1" } });
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("request-rate limit"));
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
  });

  it("resets the traces panel's trace filter when the engagement changes (spec 050)", async () => {
    const { api } = await import("../api");
    const { fireEvent, within } = await import("@testing-library/react");
    vi.mocked(api.getEngagement).mockImplementation(async (id: string) => ({
      id,
      name: id === "eng_2" ? "Beta" : "Acme",
      client: null,
      state: "active",
      owner_user_id: "usr_1",
      authorisation_ref: "SOW-1",
    }));
    vi.mocked(api.listTraces).mockImplementation(async (id: string) =>
      id === "eng_1"
        ? [
            {
              trace_id: "t1",
              spans: 1,
              first_started_at: "2026-12-19T10:00:00Z",
              last_ended_at: "2026-12-19T10:00:01Z",
              models: [],
              error_spans: 0,
              input_tokens: null,
              output_tokens: null,
            },
          ]
        : [],
    );
    const { Engagement } = await import("../pages/Engagement");
    const view = render(wrap(<Engagement engagementId="eng_1" />));
    await screen.findByText("Acme");
    const row = await screen.findByTestId("trace-row");
    fireEvent.click(within(row).getByRole("button", { name: "Timeline for this trace" }));
    await waitFor(() => expect(api.incidentTimeline).toHaveBeenLastCalledWith("eng_1", { traceId: "t1" }));
    expect(screen.getByTestId("timeline-trace-filter")).toBeInTheDocument();

    // A cached navigation keeps the Engagement instance (app.tsx): a filter of the first
    // engagement must not be sent with the second one's timeline.
    view.rerender(wrap(<Engagement engagementId="eng_2" />));
    await screen.findByText("Beta");
    expect(screen.queryByTestId("timeline-trace-filter")).toBeNull();
    await waitFor(() => expect(api.incidentTimeline).toHaveBeenLastCalledWith("eng_2", {}));
    expect(screen.getByText("No traces imported yet.")).toBeInTheDocument();
  });

  it("resets the detections panel's finding filter when the engagement changes (spec 054)", async () => {
    const { api } = await import("../api");
    const { fireEvent, within } = await import("@testing-library/react");
    vi.mocked(api.getEngagement).mockImplementation(async (id: string) => ({
      id,
      name: id === "eng_2" ? "Beta" : "Acme",
      client: null,
      state: "active",
      owner_user_id: "usr_1",
      authorisation_ref: "SOW-1",
    }));
    vi.mocked(api.listFindings).mockResolvedValue([
      {
        id: "fnd_1",
        fingerprint: "fp1",
        rule_id: "test.rule",
        title: "A finding",
        severity: "high",
        status: "open",
        phase: null,
        mappings: [],
        evidence: [],
        also_found_by: [],
      },
    ]);
    const { Engagement } = await import("../pages/Engagement");
    const view = render(wrap(<Engagement engagementId="eng_1" />));
    await screen.findByText("Acme");
    const filter = (await screen.findByLabelText("detection filter")) as HTMLSelectElement;
    await within(filter).findByRole("option", { name: "test.rule — A finding" });
    fireEvent.change(filter, { target: { value: "fnd_1" } });
    await waitFor(() => expect(api.listDetections).toHaveBeenLastCalledWith("eng_1", "fnd_1"));

    // A filter of one engagement must not be sent with another engagement's list.
    view.rerender(wrap(<Engagement engagementId="eng_2" />));
    await screen.findByText("Beta");
    await waitFor(() => expect(api.listDetections).toHaveBeenLastCalledWith("eng_2", undefined));
    const filter2 = screen.getByLabelText("detection filter") as HTMLSelectElement;
    expect(filter2.value).toBe("");
  });
});
