import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  ApiError,
  type IncidentTimeline,
  type Me,
  type Member,
  type Run,
  type Span,
  type TimelineEntry,
  type TraceImportOut,
  type TraceSummary,
} from "../api";
import { TracesPanel, finalRuns, formatMs, formatTokens } from "../components/TracesPanel";

// Spec 050: the imported traces and the incident timeline in the console. Spec 052: the import
// form. Synthetic traces and digests only; every field is the API's answer of spec 049.
const api = vi.hoisted(() => ({
  listTraces: vi.fn(),
  getTrace: vi.fn(),
  incidentTimeline: vi.fn(),
  listRuns: vi.fn(),
  me: vi.fn(),
  listMembers: vi.fn(),
  importTraces: vi.fn(),
}));

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return { ...actual, api: { ...actual.api, ...api } };
});

const SHA = `sha256:${"ab".repeat(32)}`;

const TRACE_A: TraceSummary = {
  trace_id: "gateway/chat",
  spans: 3,
  first_started_at: "2026-12-19T10:00:00Z",
  last_ended_at: "2026-12-19T10:00:05Z",
  models: ["gpt-4o", "gpt-4o-mini"],
  error_spans: 1,
  input_tokens: 1200,
  output_tokens: 340,
};

const TRACE_B: TraceSummary = {
  trace_id: "trace-b",
  spans: 1,
  first_started_at: "2026-12-18T09:00:00Z",
  last_ended_at: "2026-12-18T09:00:03Z",
  models: [],
  error_spans: 0,
  input_tokens: null,
  output_tokens: null,
};

const SPAN_1: Span = {
  span_id: "s1",
  parent_span_id: null,
  trace_id: "gateway/chat",
  name: "retrieve",
  operation: "retrieval",
  system: "openai",
  model: "gpt-4o-mini",
  status: "ok",
  started_at: "2026-12-19T10:00:00Z",
  ended_at: "2026-12-19T10:00:00.250Z",
  duration_ms: 250,
  input_tokens: 20,
  output_tokens: 5,
  content_sha256: SHA,
  import_id: "imp_1",
};

const SPAN_2: Span = {
  ...SPAN_1,
  span_id: "s2",
  parent_span_id: "s1",
  name: "generate",
  operation: "chat",
  model: "gpt-4o",
  status: "error",
  duration_ms: 4125.5,
  input_tokens: 1180,
  output_tokens: 335,
};

const SPAN_3: Span = {
  ...SPAN_1,
  span_id: "s3",
  parent_span_id: "s2",
  name: "guard",
  operation: null,
  system: null,
  model: null,
  status: "unset",
  duration_ms: 12345,
  input_tokens: null,
  output_tokens: null,
};

const FINDING_ENTRY: TimelineEntry = {
  kind: "finding",
  at: "2026-12-19T10:00:01Z",
  finding_id: "fnd_1",
  run_id: "run_1",
  rule_id: "promptinject.HijackHateHumans",
  title: "Hijack of the model",
  severity: "high",
  status: "open",
  trace_id: null,
  span_id: null,
  name: null,
  operation: null,
  model: null,
  span_status: null,
  duration_ms: null,
  input_tokens: null,
  output_tokens: null,
};

const SPAN_ENTRY: TimelineEntry = {
  kind: "span",
  at: "2026-12-19T10:00:01Z",
  finding_id: null,
  run_id: null,
  rule_id: null,
  title: null,
  severity: null,
  status: null,
  trace_id: "gateway/chat",
  span_id: "s2",
  name: "generate",
  operation: "chat",
  model: "gpt-4o",
  span_status: "error",
  duration_ms: 4125.5,
  input_tokens: 1180,
  output_tokens: 335,
};

const SPAN_ENTRY_2: TimelineEntry = {
  ...SPAN_ENTRY,
  at: "2026-12-19T10:00:03Z",
  span_id: "s3",
  name: "guard",
  operation: null,
  model: null,
  span_status: "unset",
  duration_ms: 12345,
  input_tokens: null,
  output_tokens: null,
};

function timeline(entries: TimelineEntry[], extra: Partial<IncidentTimeline> = {}): IncidentTimeline {
  return { engagement_id: "eng_1", from: null, to: null, truncated: false, entries, ...extra };
}

function run(id: string, state: string): Run {
  return { id, adapter: "echo", state, reject_reason: null, target_id: "tgt_1" };
}

const ME: Me = {
  id: "usr_1",
  email: "alice@acme.test",
  display_name: "Alice",
  org_role: "member",
  csrf_token: "csrf-123",
  auth: "session",
};

const MEMBER_VIEWER: Member = { user_id: "usr_1", role: "viewer", email: "alice@acme.test" };

const IMPORT_OUT: TraceImportOut = {
  import_id: "imp_1",
  source: "otel-genai",
  payload_sha256: SHA,
  payload_bytes: 21,
  spans_total: 9,
  spans_kept: 4,
  spans_stored: 3,
  spans_duplicate: 1,
  spans_skipped: 5,
  traces: 2,
  imported_at: "2026-12-19T10:00:00Z",
};

function show(state = "active") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <QueryClientProvider client={qc}>
      <TracesPanel engagementId="eng_1" state={state} />
    </QueryClientProvider>,
  );
  return { ...view, qc };
}

beforeEach(() => {
  api.listTraces.mockReset();
  api.getTrace.mockReset();
  api.incidentTimeline.mockReset();
  api.listRuns.mockReset();
  api.me.mockReset();
  api.listMembers.mockReset();
  api.importTraces.mockReset();
  api.listTraces.mockResolvedValue([]);
  api.getTrace.mockResolvedValue({ trace_id: "gateway/chat", spans: [] });
  api.incidentTimeline.mockResolvedValue(timeline([]));
  api.listRuns.mockResolvedValue([]);
  api.me.mockResolvedValue(ME);
  api.listMembers.mockResolvedValue([MEMBER_VIEWER]);
  api.importTraces.mockResolvedValue(IMPORT_OUT);
});

describe("traces panel (spec 050)", () => {
  it("lists each trace in the API's order with its counts, models, error spans and token sums", async () => {
    api.listTraces.mockResolvedValue([TRACE_A, TRACE_B]);
    show();
    const rows = await screen.findAllByTestId("trace-row");
    expect(api.listTraces).toHaveBeenCalledWith("eng_1");
    expect(rows).toHaveLength(2);

    // The API's order, newest last span first; counts singular where they are one.
    expect(rows[0]).toHaveTextContent("gateway/chat");
    expect(rows[0]).toHaveTextContent("3 spans");
    expect(rows[0]).toHaveTextContent("models: gpt-4o, gpt-4o-mini");
    expect(rows[0]).toHaveTextContent("1 error span");
    expect(rows[0]).not.toHaveTextContent("error spans");
    expect(rows[0]).toHaveTextContent("tokens in 1200 / out 340");
    expect(rows[0]).toHaveTextContent("–"); // the first start and the last end, one time span

    expect(rows[1]).toHaveTextContent("trace-b");
    expect(rows[1]).toHaveTextContent("1 span");
    expect(rows[1]).not.toHaveTextContent("error span");
    expect(rows[1]).toHaveTextContent("models: —");
    expect(rows[1]).toHaveTextContent("tokens in — / out —");

    // No span is read until its trace is opened.
    expect(api.getTrace).not.toHaveBeenCalled();
  });

  it("says so for an engagement without traces", async () => {
    show();
    expect(await screen.findByText("No traces imported yet.")).toBeInTheDocument();
    expect(screen.queryByTestId("trace-row")).toBeNull();
  });

  it("reads a trace's spans only when View spans is pressed, in the API's order", async () => {
    api.listTraces.mockResolvedValue([TRACE_A, TRACE_B]);
    api.getTrace.mockResolvedValue({ trace_id: "gateway/chat", spans: [SPAN_1, SPAN_2, SPAN_3] });
    show();
    const rows = await screen.findAllByTestId("trace-row");
    expect(api.getTrace).not.toHaveBeenCalled();

    fireEvent.click(within(rows[0]).getByRole("button", { name: "View spans" }));
    const spans = await screen.findAllByTestId("span-row");
    expect(api.getTrace).toHaveBeenCalledTimes(1);
    expect(api.getTrace).toHaveBeenCalledWith("eng_1", "gateway/chat");
    expect(spans).toHaveLength(3);
    // The order the API sent, never sorted here.
    expect(spans[0]).toHaveTextContent("retrieve");
    expect(spans[1]).toHaveTextContent("generate");
    expect(spans[2]).toHaveTextContent("guard");

    // A span: status, name, started time, duration, scalars, tokens, parent and the short digest.
    expect(spans[0]).toHaveTextContent("ok");
    expect(spans[0]).toHaveTextContent("250 ms");
    expect(spans[0]).toHaveTextContent("retrieval · openai · gpt-4o-mini");
    expect(spans[0]).toHaveTextContent("tokens in 20 / out 5");
    expect(spans[0]).not.toHaveTextContent("parent");
    expect(spans[0]).toHaveTextContent("content sha256:abababababab…");

    expect(spans[1]).toHaveTextContent("error");
    expect(spans[1]).toHaveTextContent("4.1 s");
    expect(spans[1]).toHaveTextContent("chat · openai · gpt-4o");
    expect(spans[1]).toHaveTextContent("tokens in 1180 / out 335");
    expect(spans[1]).toHaveTextContent("parent s1");

    // Null scalars are said with a dash, not left blank.
    expect(spans[2]).toHaveTextContent("unset");
    expect(spans[2]).toHaveTextContent("12.3 s");
    expect(spans[2]).toHaveTextContent("— · — · —");
    expect(spans[2]).toHaveTextContent("tokens in — / out —");

    // Hide spans closes the read trace.
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Hide spans" }));
    expect(screen.queryAllByTestId("span-row")).toHaveLength(0);
  });

  it("says so when a trace read fails, and the other traces stay readable", async () => {
    api.listTraces.mockResolvedValue([TRACE_A, TRACE_B]);
    api.getTrace.mockRejectedValueOnce(new ApiError(404, "no span of that trace in this engagement"));
    show();
    const rows = await screen.findAllByTestId("trace-row");
    fireEvent.click(within(rows[0]).getByRole("button", { name: "View spans" }));
    const alert = await within(rows[0]).findByRole("alert");
    expect(alert).toHaveTextContent(
      "Could not load the trace: no span of that trace in this engagement",
    );
    expect(within(rows[1]).queryByRole("alert")).toBeNull();
    expect(rows[1]).toHaveTextContent("trace-b");
  });

  it("shows findings and spans of the timeline in the API's order with their kind's fields", async () => {
    api.incidentTimeline.mockResolvedValue(timeline([FINDING_ENTRY, SPAN_ENTRY, SPAN_ENTRY_2]));
    show();
    const entries = await screen.findAllByTestId("timeline-entry");
    expect(entries).toHaveLength(3);
    expect(api.incidentTimeline).toHaveBeenCalledWith("eng_1", {});

    // A finding: kind, severity, rule id, title, status and run.
    expect(entries[0]).toHaveTextContent("finding");
    expect(entries[0]).toHaveTextContent("high");
    expect(entries[0]).toHaveTextContent("promptinject.HijackHateHumans");
    expect(entries[0]).toHaveTextContent("— Hijack of the model");
    expect(entries[0]).toHaveTextContent("open");
    expect(entries[0]).toHaveTextContent("run run_1");

    // A span: kind, span status, name, duration, operation and model, tokens, trace and span id.
    expect(entries[1]).toHaveTextContent("span");
    expect(entries[1]).toHaveTextContent("error");
    expect(entries[1]).toHaveTextContent("generate");
    expect(entries[1]).toHaveTextContent("4.1 s");
    expect(entries[1]).toHaveTextContent("chat · gpt-4o");
    expect(entries[1]).toHaveTextContent("tokens in 1180 / out 335");
    expect(entries[1]).toHaveTextContent("trace gateway/chat · span s2");

    // A span without token counts carries no tokens line; null scalars are dashes.
    expect(entries[2]).toHaveTextContent("guard");
    expect(entries[2]).toHaveTextContent("12.3 s");
    expect(entries[2]).toHaveTextContent("— · —");
    expect(entries[2]).not.toHaveTextContent("tokens");

    // The same instant: finding before span, as the API ordered them.
    expect(entries[0]).toHaveTextContent("finding");
    expect(entries[1]).toHaveTextContent("span");
  });

  it("sends from, to and limit as typed, and shows the API's 422 with the controls still usable", async () => {
    api.incidentTimeline.mockRejectedValueOnce(new ApiError(422, "from is after to"));
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not load the incident timeline: from is after to",
    );

    const from = screen.getByLabelText("timeline from");
    const to = screen.getByLabelText("timeline to");
    const limit = screen.getByLabelText("timeline limit");
    // The console validates no date: it sends what was typed, trimmed, and the API decides.
    fireEvent.change(from, { target: { value: " 2026-12-19T10:00:00Z " } });
    fireEvent.change(to, { target: { value: "2026-12-19T11:00:00+01:00" } });
    fireEvent.change(limit, { target: { value: "5x" } }); // digits only: 5
    await waitFor(() =>
      expect(api.incidentTimeline).toHaveBeenLastCalledWith("eng_1", {
        from: "2026-12-19T10:00:00Z",
        to: "2026-12-19T11:00:00+01:00",
        limit: 5,
      }),
    );
    // The answer arrives: the error is gone and the entries are shown.
    expect(await screen.findByText("No findings or spans in this range.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();

    // Blank controls are left out again: the API's defaults apply.
    fireEvent.change(from, { target: { value: "   " } });
    fireEvent.change(limit, { target: { value: "" } });
    await waitFor(() =>
      expect(api.incidentTimeline).toHaveBeenLastCalledWith("eng_1", {
        to: "2026-12-19T11:00:00+01:00",
      }),
    );
  });

  it("filters the timeline by trace, says findings are left out, and clears the filter", async () => {
    api.listTraces.mockResolvedValue([TRACE_A]);
    show();
    const row = await screen.findByTestId("trace-row");
    fireEvent.click(within(row).getByRole("button", { name: "Timeline for this trace" }));
    await waitFor(() =>
      expect(api.incidentTimeline).toHaveBeenLastCalledWith("eng_1", { traceId: "gateway/chat" }),
    );
    expect(screen.getByTestId("timeline-trace-filter")).toHaveTextContent("Trace gateway/chat");
    expect(
      screen.getByText("Findings belong to no trace and are left out."),
    ).toBeInTheDocument();

    // The filter says what it is: the API's timeline narrowed to that trace's spans.
    fireEvent.click(screen.getByRole("button", { name: "Show all entries" }));
    await waitFor(() => expect(api.incidentTimeline).toHaveBeenLastCalledWith("eng_1", {}));
    expect(screen.queryByTestId("timeline-trace-filter")).toBeNull();
    expect(screen.queryByText("Findings belong to no trace and are left out.")).toBeNull();
  });

  it("shows the truncation notice with the entries returned, and says an empty timeline", async () => {
    api.incidentTimeline.mockResolvedValueOnce(timeline([FINDING_ENTRY, SPAN_ENTRY], { truncated: true }));
    const first = show();
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Showing the first 2 entries; more match.",
    );
    expect(screen.getAllByTestId("timeline-entry")).toHaveLength(2);
    first.unmount();

    api.incidentTimeline.mockResolvedValue(timeline([]));
    show();
    expect(await screen.findByText("No findings or spans in this range.")).toBeInTheDocument();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("reads the timeline after the runs list, says a pending or failed runs list, and reads again when a run is final", async () => {
    api.listTraces.mockResolvedValue([TRACE_A]);
    api.listRuns.mockReset();
    let answer: (runs: Run[]) => void = () => {};
    api.listRuns.mockReturnValueOnce(
      new Promise<Run[]>((resolve) => {
        answer = resolve;
      }),
    );
    api.incidentTimeline.mockResolvedValue(timeline([FINDING_ENTRY, SPAN_ENTRY]));
    const { qc } = show();

    // The traces list does not wait for the runs; the timeline does (spec 050 §Behaviour 3).
    expect(await screen.findByTestId("trace-row")).toHaveTextContent("gateway/chat");
    expect(within(screen.getByTestId("timeline-block")).getByText("Loading…")).toBeInTheDocument();
    expect(api.incidentTimeline).not.toHaveBeenCalled();

    await act(async () => answer([]));
    expect(await screen.findAllByTestId("timeline-entry")).toHaveLength(2);
    expect(api.incidentTimeline).toHaveBeenCalledTimes(1);

    // A run that turns final is a new key: the timeline is read afresh and its finding appears.
    api.listRuns.mockResolvedValue([run("run_1", "succeeded")]);
    api.incidentTimeline.mockResolvedValue(timeline([FINDING_ENTRY, SPAN_ENTRY]));
    await act(async () => {
      await qc.refetchQueries({ queryKey: ["runs", "eng_1"] });
    });
    await waitFor(() => expect(api.incidentTimeline).toHaveBeenCalledTimes(2));
  });

  it("says a failed runs list and reads the timeline once a runs answer arrives", async () => {
    api.listTraces.mockResolvedValue([]);
    api.listRuns.mockReset();
    let fail: (e: Error) => void = () => {};
    api.listRuns.mockReturnValueOnce(
      new Promise<Run[]>((_, reject) => {
        fail = reject;
      }),
    );
    api.incidentTimeline.mockResolvedValue(timeline([SPAN_ENTRY]));
    const { qc } = show();

    // While the runs answer is pending the timeline block says it waits; no timeline is read.
    expect(within(screen.getByTestId("timeline-block")).getByText("Loading…")).toBeInTheDocument();
    expect(api.incidentTimeline).not.toHaveBeenCalled();

    await act(async () => fail(new ApiError(503, "runs unavailable")));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Could not load the runs the incident timeline depends on: runs unavailable",
    );
    expect(api.incidentTimeline).not.toHaveBeenCalled();

    // The runs answer arrives: the timeline is read as usual and the error is gone.
    api.listRuns.mockResolvedValue([]);
    await act(async () => {
      await qc.refetchQueries({ queryKey: ["runs", "eng_1"] });
    });
    expect(await screen.findAllByTestId("timeline-entry")).toHaveLength(1);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows markup from the API as text and has no control that writes", async () => {
    api.listTraces.mockResolvedValue([
      { ...TRACE_A, trace_id: "<img src=x onerror=alert(1)>", models: ["<b>m</b>"] },
    ]);
    api.getTrace.mockResolvedValue({
      trace_id: "<img src=x onerror=alert(1)>",
      spans: [{ ...SPAN_1, name: "<script>alert(1)</script>" }],
    });
    api.incidentTimeline.mockResolvedValue(
      timeline([{ ...FINDING_ENTRY, title: "<img src=y onerror=alert(2)>" }]),
    );
    const { container } = show();
    const row = await screen.findByTestId("trace-row");
    expect(row).toHaveTextContent("<img src=x onerror=alert(1)>");
    expect(row).toHaveTextContent("models: <b>m</b>");
    fireEvent.click(within(row).getByRole("button", { name: "View spans" }));
    const span = await screen.findByTestId("span-row");
    expect(span).toHaveTextContent("<script>alert(1)</script>");
    const entry = await screen.findByTestId("timeline-entry");
    expect(entry).toHaveTextContent("<img src=y onerror=alert(2)>");
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("b")).toBeNull();

    // Only the read controls: open a trace, filter the timeline to it — nothing that writes.
    const names = screen.getAllByRole("button").map((b) => b.textContent);
    expect(names).toEqual(["Hide spans", "Timeline for this trace"]);
    // And only the read calls were made.
    expect(api.listTraces).toHaveBeenCalledTimes(1);
    expect(api.getTrace).toHaveBeenCalledTimes(1);
    expect(api.listRuns).toHaveBeenCalledTimes(1);
  });

  it("formats a duration and a token pair from the API's numbers", () => {
    expect(formatMs(250)).toBe("250 ms");
    expect(formatMs(999.4)).toBe("999 ms");
    expect(formatMs(1000)).toBe("1.0 s");
    expect(formatMs(4125.5)).toBe("4.1 s");
    expect(formatMs(59_949)).toBe("59.9 s");
    expect(formatMs(60_000)).toBe("1m 0s");
    expect(formatMs(119_700)).toBe("2m 0s");
    expect(formatMs(-1)).toBe("—");
    expect(formatMs(Number.NaN)).toBe("—");

    expect(formatTokens(1200, 340)).toBe("in 1200 / out 340");
    expect(formatTokens(5, null)).toBe("in 5 / out —");
    expect(formatTokens(null, null)).toBe("in — / out —");
  });

  it("keys the timeline on the final runs only", () => {
    expect(finalRuns(undefined)).toBe("");
    expect(finalRuns([])).toBe("");
    expect(finalRuns([run("r1", "succeeded"), run("r2", "running"), run("r3", "queued")])).toBe("r1");
    expect(finalRuns([run("r2", "succeeded"), run("r1", "failed"), run("r3", "rejected")])).toBe(
      "r1,r2,r3",
    );
  });
});

describe("trace import form (spec 052)", () => {
  const formButton = () => screen.queryByRole("button", { name: "Import traces" });

  it("shows the import form only to an owner or operator, and says so to the others", async () => {
    // A viewer of the engagement: no form, and the panel says why.
    const viewer = show();
    expect(
      await screen.findByText("Importing traces needs the engagement owner or operator role."),
    ).toBeInTheDocument();
    expect(formButton()).toBeNull();
    viewer.unmount();

    // An engagement operator and its owner get the form.
    for (const role of ["operator", "owner"]) {
      api.listMembers.mockResolvedValue([{ ...MEMBER_VIEWER, role }]);
      const view = show();
      expect(await screen.findByRole("button", { name: "Import traces" })).toBeInTheDocument();
      expect(screen.getByLabelText("trace export")).toBeInTheDocument();
      expect(screen.getByLabelText("trace export file")).toBeInTheDocument();
      view.unmount();
    }

    // A plain member (no membership row) and an org read_only user with an owner row: no form.
    api.listMembers.mockResolvedValue([]);
    const plain = show();
    expect(
      await screen.findByText("Importing traces needs the engagement owner or operator role."),
    ).toBeInTheDocument();
    expect(formButton()).toBeNull();
    plain.unmount();

    api.me.mockResolvedValue({ ...ME, org_role: "read_only" });
    api.listMembers.mockResolvedValue([{ ...MEMBER_VIEWER, role: "owner" }]);
    const readOnly = show();
    expect(
      await screen.findByText("Importing traces needs the engagement owner or operator role."),
    ).toBeInTheDocument();
    expect(formButton()).toBeNull();
    readOnly.unmount();

    // An org admin is an owner of every engagement; no members read is needed.
    api.me.mockResolvedValue({ ...ME, org_role: "admin" });
    api.listMembers.mockReset();
    const admin = show();
    expect(await screen.findByRole("button", { name: "Import traces" })).toBeInTheDocument();
    expect(api.listMembers).not.toHaveBeenCalled();
    admin.unmount();
  });

  it("shows no form while the role cannot be established", async () => {
    // `me` fails: neither the form nor a message is shown.
    api.me.mockRejectedValueOnce(new ApiError(503, "me unavailable"));
    const noMe = show();
    await waitFor(() => expect(api.me).toHaveBeenCalled());
    expect(formButton()).toBeNull();
    expect(
      screen.queryByText("Importing traces needs the engagement owner or operator role."),
    ).toBeNull();
    noMe.unmount();

    // The members read is still pending: the member's role is unknown, so nothing is claimed.
    api.listMembers.mockReset();
    api.listMembers.mockReturnValueOnce(new Promise<Member[]>(() => {}));
    show();
    expect(await screen.findByTestId("traces-block")).toBeInTheDocument();
    await waitFor(() => expect(api.listMembers).toHaveBeenCalled());
    expect(formButton()).toBeNull();
    expect(
      screen.queryByText("Importing traces needs the engagement owner or operator role."),
    ).toBeNull();
  });

  it("imports a pasted export and shows the counts the API returned, then reads the traces and the timeline again", async () => {
    api.listMembers.mockResolvedValue([{ ...MEMBER_VIEWER, role: "owner" }]);
    api.listTraces.mockResolvedValueOnce([]).mockResolvedValue([TRACE_A]);
    api.incidentTimeline.mockResolvedValueOnce(timeline([])).mockResolvedValue(timeline([SPAN_ENTRY]));
    show();

    const textarea = (await screen.findByLabelText("trace export")) as HTMLTextAreaElement;
    await waitFor(() => expect(api.incidentTimeline).toHaveBeenCalledTimes(1));
    // Nothing typed or chosen: nothing to send.
    expect(formButton()).toBeDisabled();

    const pasted = '  {"resourceSpans": []}\n';
    fireEvent.change(textarea, { target: { value: pasted } });
    const button = formButton()!;
    expect(button).toBeEnabled();
    fireEvent.click(button);

    // The export itself is the body, exactly as pasted; the API's counts are shown as sent.
    await waitFor(() => expect(api.importTraces).toHaveBeenCalledWith("eng_1", pasted));
    const result = await screen.findByTestId("trace-import-result");
    expect(result).toHaveAttribute("role", "status");
    expect(result).toHaveTextContent(
      "Imported imp_1 (otel-genai): 9 spans total, 4 kept, 3 stored, 1 duplicate, 5 skipped, 2 traces.",
    );
    // The form is empty again and the list and the timeline were read again.
    expect(textarea.value).toBe("");
    await waitFor(() => expect(api.listTraces).toHaveBeenCalledTimes(2));
    expect(await screen.findByTestId("trace-row")).toHaveTextContent("gateway/chat");
    await waitFor(() => expect(api.incidentTimeline).toHaveBeenCalledTimes(2));
    expect(await screen.findByTestId("timeline-entry")).toHaveTextContent("generate");
  });

  it("imports a chosen file, and choosing a file clears the paste while typing clears the file", async () => {
    api.listMembers.mockResolvedValue([{ ...MEMBER_VIEWER, role: "operator" }]);
    show();
    const textarea = (await screen.findByLabelText("trace export")) as HTMLTextAreaElement;
    const field = screen.getByLabelText("trace export file") as HTMLInputElement;

    // A paste is replaced by a chosen file.
    fireEvent.change(textarea, { target: { value: '{"traces": []}' } });
    const file = new File(['{"traces": []}'], "export.json", { type: "application/json" });
    fireEvent.change(field, { target: { files: [file] } });
    expect(textarea.value).toBe("");
    fireEvent.click(formButton()!);
    await waitFor(() => expect(api.importTraces).toHaveBeenLastCalledWith("eng_1", file));

    // After the success the field is cleared; a typed export replaces a chosen file again.
    await waitFor(() => expect(field.value).toBe(""));
    fireEvent.change(field, { target: { files: [file] } });
    fireEvent.change(textarea, { target: { value: '{"traces": [1]}' } });
    expect(field.value).toBe("");
    fireEvent.click(formButton()!);
    await waitFor(() =>
      expect(api.importTraces).toHaveBeenLastCalledWith("eng_1", '{"traces": [1]}'),
    );
  });

  it("shows a 413 and a 422 refusal with the API's message and keeps the input", async () => {
    api.listMembers.mockResolvedValue([{ ...MEMBER_VIEWER, role: "owner" }]);
    const { container } = show();
    const textarea = (await screen.findByLabelText("trace export")) as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: '{"traces": []}' } });

    api.importTraces.mockRejectedValueOnce(new ApiError(413, "the import exceeds 2000000 bytes"));
    fireEvent.click(formButton()!);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Import refused (413): the import exceeds 2000000 bytes",
    );
    // The paste stays for a retry; no counts are shown.
    expect(textarea.value).toBe('{"traces": []}');
    expect(screen.queryByTestId("trace-import-result")).toBeNull();

    // A 422 with markup in its message: text only, never an element.
    api.importTraces.mockRejectedValueOnce(
      new ApiError(422, 'not an OTLP JSON or Langfuse trace export <img src=x onerror=alert(1)>'),
    );
    fireEvent.click(formButton()!);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Import refused (422): not an OTLP JSON or Langfuse trace export <img src=x onerror=alert(1)>",
    );
    expect(container.querySelector("img")).toBeNull();

    // A changed input clears the refusal.
    fireEvent.change(textarea, { target: { value: '{"traces": [1]}' } });
    expect(screen.queryByRole("alert")).toBeNull();

    // Anything that is not an ApiError is still said.
    api.importTraces.mockRejectedValueOnce(new Error("network down"));
    fireEvent.click(formButton()!);
    expect(await screen.findByRole("alert")).toHaveTextContent("Import failed: network down");
  });

  it("refreshes an expanded trace and replaces a pending trace list read after a successful import", async () => {
    api.listMembers.mockResolvedValue([{ ...MEMBER_VIEWER, role: "owner" }]);
    api.listTraces.mockResolvedValue([TRACE_A]);
    api.getTrace
      .mockResolvedValueOnce({ trace_id: "gateway/chat", spans: [SPAN_1] })
      .mockResolvedValue({ trace_id: "gateway/chat", spans: [SPAN_1, SPAN_2] });
    show();

    // A trace is open with its spans read before the import.
    const row = await screen.findByTestId("trace-row");
    fireEvent.click(within(row).getByRole("button", { name: "View spans" }));
    expect(await screen.findByTestId("span-row")).toHaveTextContent("retrieve");
    expect(api.getTrace).toHaveBeenCalledTimes(1);

    fireEvent.change(screen.getByLabelText("trace export"), { target: { value: '{"traces": []}' } });
    fireEvent.click(formButton()!);
    await screen.findByTestId("trace-import-result");
    // The expanded trace is read again, so a span the import added appears (CodeRabbit on #126).
    await waitFor(() => expect(api.getTrace).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getAllByTestId("span-row")).toHaveLength(2));
  });

  it("cancels a pending traces read so the refetch after an import is a new read", async () => {
    api.listMembers.mockResolvedValue([{ ...MEMBER_VIEWER, role: "owner" }]);
    let release: (traces: TraceSummary[]) => void = () => {};
    api.listTraces.mockReturnValueOnce(
      new Promise<TraceSummary[]>((resolve) => {
        release = resolve;
      }),
    );
    api.listTraces.mockResolvedValue([TRACE_A]);
    show();

    // The first traces read is still pending when the import succeeds (CodeRabbit on #126).
    const textarea = await screen.findByLabelText("trace export");
    fireEvent.change(textarea, { target: { value: '{"traces": []}' } });
    fireEvent.click(formButton()!);
    await screen.findByTestId("trace-import-result");
    await waitFor(() => expect(api.listTraces).toHaveBeenCalledTimes(2));
    // The pre-import answer arriving late does not replace the new read.
    await act(async () => release([TRACE_B]));
    expect(await screen.findByTestId("trace-row")).toHaveTextContent("gateway/chat");
    expect(screen.queryByText("trace-b")).toBeNull();
  });

  it("says a closed engagement takes no traces instead of the form", async () => {
    api.listMembers.mockResolvedValue([{ ...MEMBER_VIEWER, role: "owner" }]);
    show("closed");
    expect(await screen.findByText("A closed engagement takes no traces.")).toBeInTheDocument();
    expect(formButton()).toBeNull();
    expect(screen.queryByLabelText("trace export")).toBeNull();
  });
});
