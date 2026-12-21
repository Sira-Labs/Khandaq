import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  ApiError,
  type Detection,
  type Finding,
  type Me,
  type Member,
  type Span,
  type TraceSummary,
} from "../api";
import { DetectionsForFinding, DetectionsPanel } from "../components/DetectionsPanel";

// Spec 054: the detections in the console. Synthetic detections, findings and spans only; every
// field is the API's answer of spec 053, shown as sent.
const api = vi.hoisted(() => ({
  listDetections: vi.fn(),
  recordDetection: vi.fn(),
  removeDetection: vi.fn(),
  listFindings: vi.fn(),
  listTraces: vi.fn(),
  getTrace: vi.fn(),
  me: vi.fn(),
  listMembers: vi.fn(),
}));

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return { ...actual, api: { ...actual.api, ...api } };
});

const SHA = `sha256:${"ab".repeat(32)}`;

const FINDING_1: Finding = {
  id: "fnd_1",
  fingerprint: "fp1",
  rule_id: "promptinject.HijackHateHumans",
  title: "Hijack of the model",
  severity: "high",
  status: "open",
  phase: "runtime",
  mappings: [],
  evidence: [],
  also_found_by: [],
};

const FINDING_2: Finding = {
  ...FINDING_1,
  id: "fnd_2",
  rule_id: "llm01.prompt-injection",
  title: null,
};

const TRACE_A: TraceSummary = {
  trace_id: "gateway/chat",
  spans: 2,
  first_started_at: "2026-12-19T10:00:00Z",
  last_ended_at: "2026-12-19T10:00:05Z",
  models: ["gpt-4o"],
  error_spans: 1,
  input_tokens: 1200,
  output_tokens: 340,
};

const TRACE_B: TraceSummary = {
  ...TRACE_A,
  trace_id: "8f1c0e2d4b6a4c8e9f0a1b2c3d4e5f60",
  spans: 1,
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
  started_at: "2026-12-19T10:00:01Z",
  ended_at: "2026-12-19T10:00:05.125Z",
  duration_ms: 4125.5,
  input_tokens: 1180,
  output_tokens: 335,
};

const DET_A: Detection = {
  detection_id: "det_2",
  engagement_id: "eng_1",
  finding_id: "fnd_1",
  rule_id: "promptinject.HijackHateHumans",
  title: "Hijack of the model",
  trace_id: "gateway/chat",
  span_id: "s2",
  span_name: "generate",
  span_status: "error",
  span_started_at: "2026-12-19T10:00:01Z",
  span_model: "gpt-4o",
  note: "the jailbreak answered",
  detected_by: "usr_1",
  detected_by_email: "alice@acme.test",
  detected_at: "2026-12-21T10:00:00Z",
};

const DET_B: Detection = {
  ...DET_A,
  detection_id: "det_1",
  finding_id: "fnd_2",
  rule_id: "llm01.prompt-injection",
  title: null,
  trace_id: "8f1c0e2d4b6a4c8e9f0a1b2c3d4e5f60",
  span_id: "s9",
  span_name: "chat",
  span_status: "unset",
  span_started_at: "2026-12-18T09:00:00Z",
  span_model: null,
  note: null,
  detected_by: "usr_2",
  detected_by_email: null,
  detected_at: "2026-12-20T08:00:00Z",
};

const ME: Me = {
  id: "usr_1",
  email: "alice@acme.test",
  display_name: "Alice",
  org_role: "member",
  csrf_token: "csrf-123",
  auth: "session",
};

const MEMBER_OWNER: Member = { user_id: "usr_1", role: "owner", email: "alice@acme.test" };
const MEMBER_VIEWER: Member = { user_id: "usr_1", role: "viewer", email: "alice@acme.test" };

function show(state = "active") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <QueryClientProvider client={qc}>
      <DetectionsPanel engagementId="eng_1" state={state} />
    </QueryClientProvider>,
  );
  return { ...view, qc };
}

beforeEach(() => {
  api.listDetections.mockReset();
  api.recordDetection.mockReset();
  api.removeDetection.mockReset();
  api.listFindings.mockReset();
  api.listTraces.mockReset();
  api.getTrace.mockReset();
  api.me.mockReset();
  api.listMembers.mockReset();
  api.listDetections.mockResolvedValue([]);
  api.listFindings.mockResolvedValue([FINDING_1, FINDING_2]);
  api.listTraces.mockResolvedValue([TRACE_A, TRACE_B]);
  api.getTrace.mockResolvedValue({ trace_id: "gateway/chat", spans: [SPAN_1, SPAN_2] });
  api.me.mockResolvedValue(ME);
  api.listMembers.mockResolvedValue([MEMBER_OWNER]);
});

describe("detections panel (spec 054)", () => {
  it("lists the API's detections in the API's order with their finding, span and note", async () => {
    api.listDetections.mockResolvedValue([DET_A, DET_B]);
    show();

    const rows = await screen.findAllByTestId("detection-row");
    expect(api.listDetections).toHaveBeenCalledWith("eng_1", undefined);
    expect(rows).toHaveLength(2);

    // The API's order (newest recorded first): never re-sorted here.
    expect(rows[0]).toHaveTextContent("promptinject.HijackHateHumans — Hijack of the model");
    expect(rows[0]).toHaveTextContent("generate");
    expect(rows[0]).toHaveTextContent("error");
    expect(rows[0]).toHaveTextContent("gpt-4o");
    expect(rows[0]).toHaveTextContent("the jailbreak answered");
    expect(rows[0]).toHaveTextContent("recorded by alice@acme.test");
    expect(rows[0]).toHaveTextContent("gateway/chat");
    expect(rows[0]).toHaveTextContent("s2");

    // A null title is the rule id alone; a null model a dash; a null email the user id; no note
    // leaves no note line.
    expect(rows[1]).toHaveTextContent("llm01.prompt-injection");
    expect(rows[1]).not.toHaveTextContent("llm01.prompt-injection —");
    expect(rows[1]).toHaveTextContent("—");
    expect(rows[1]).toHaveTextContent("recorded by usr_2");
    expect(rows[1].querySelector("[data-testid='detection-note']")).toBeNull();
  });

  it("says so for an engagement without detections", async () => {
    show();
    expect(await screen.findByText("No detections recorded.")).toBeInTheDocument();
    expect(screen.queryByTestId("detection-row")).toBeNull();
  });

  it("reads the list again with the finding filter and shows the API's answer as sent", async () => {
    api.listDetections.mockImplementation(async (_e: string, findingId?: string) =>
      findingId === "fnd_2" ? [DET_B] : [DET_A, DET_B],
    );
    show();
    await screen.findAllByTestId("detection-row");

    const filter = screen.getByLabelText("detection filter") as HTMLSelectElement;
    await within(filter).findByRole("option", { name: "llm01.prompt-injection" });
    fireEvent.change(filter, { target: { value: "fnd_2" } });

    await waitFor(() => expect(api.listDetections).toHaveBeenLastCalledWith("eng_1", "fnd_2"));
    await waitFor(async () => expect(await screen.findAllByTestId("detection-row")).toHaveLength(1));
    expect(screen.getByTestId("detection-row")).toHaveTextContent("chat");

    fireEvent.change(filter, { target: { value: "" } });
    await waitFor(() => expect(api.listDetections).toHaveBeenLastCalledWith("eng_1", undefined));
    await waitFor(async () => expect(await screen.findAllByTestId("detection-row")).toHaveLength(2));
  });

  it("shows the record form and Remove only to an owner or operator, and says so to the others", async () => {
    api.listDetections.mockResolvedValue([DET_A]);
    api.listMembers.mockResolvedValue([MEMBER_VIEWER]);
    show();

    await screen.findByTestId("detection-row");
    expect(
      await screen.findByText("Recording detections needs the engagement owner or operator role."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Record detection" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Remove detection/ })).toBeNull();
  });

  it("lets an org admin record and remove, and an operator too", async () => {
    api.listDetections.mockResolvedValue([DET_A]);
    api.me.mockResolvedValue({ ...ME, org_role: "admin" });
    api.listMembers.mockResolvedValue([]);
    const { unmount } = show();

    await screen.findByTestId("detection-row");
    expect(screen.getByRole("button", { name: "Record detection" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove detection generate" })).toBeInTheDocument();
    unmount();

    api.me.mockResolvedValue(ME);
    api.listMembers.mockResolvedValue([{ ...MEMBER_OWNER, role: "operator" }]);
    show();
    await screen.findByTestId("detection-row");
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Record detection" })).toBeInTheDocument(),
    );
  });

  it("shows no form while the role cannot be established and still lists the detections", async () => {
    api.listDetections.mockResolvedValue([DET_A]);
    api.me.mockImplementation(() => new Promise(() => {}));
    show();

    expect(await screen.findByTestId("detection-row")).toHaveTextContent("generate");
    expect(screen.queryByRole("button", { name: "Record detection" })).toBeNull();
    expect(screen.queryByText(/Recording detections needs/)).toBeNull();
    expect(screen.queryByRole("button", { name: /Remove detection/ })).toBeNull();
  });

  it("a closed engagement takes no detection and offers no Remove", async () => {
    api.listDetections.mockResolvedValue([DET_A]);
    show("closed");

    await screen.findByTestId("detection-row");
    expect(
      await screen.findByText("A closed engagement takes no detections."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Record detection" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Remove detection/ })).toBeNull();
  });

  it("records a detection with the chosen finding, trace, span and note", async () => {
    api.listDetections.mockResolvedValue([]);
    api.recordDetection.mockResolvedValue(DET_A);
    show();

    const finding = (await screen.findByLabelText("detection finding")) as HTMLSelectElement;
    await within(finding).findByRole("option", {
      name: "promptinject.HijackHateHumans — Hijack of the model",
    });
    fireEvent.change(finding, { target: { value: "fnd_1" } });

    const trace = screen.getByLabelText("detection trace") as HTMLSelectElement;
    const span = screen.getByLabelText("detection span") as HTMLSelectElement;
    expect(span).toBeDisabled();
    fireEvent.change(trace, { target: { value: "gateway/chat" } });

    // The span choices come from the chosen trace's spans, read from the API.
    await waitFor(() => expect(api.getTrace).toHaveBeenCalledWith("eng_1", "gateway/chat"));
    await waitFor(() => expect(span).toBeEnabled());
    await waitFor(() =>
      expect(within(span).getByRole("option", { name: /generate/ })).toBeInTheDocument(),
    );
    fireEvent.change(span, { target: { value: "s2" } });

    const note = screen.getByLabelText("detection note") as HTMLTextAreaElement;
    fireEvent.change(note, { target: { value: "  the jailbreak answered  " } });
    const button = screen.getByRole("button", { name: "Record detection" });
    expect(button).toBeEnabled();
    fireEvent.click(button);

    await waitFor(() =>
      expect(api.recordDetection).toHaveBeenCalledWith("eng_1", {
        finding_id: "fnd_1",
        trace_id: "gateway/chat",
        span_id: "s2",
        note: "  the jailbreak answered  ", // as typed; the API trims and decides
      }),
    );
    expect(await screen.findByTestId("detection-result")).toHaveTextContent(
      "Recorded detection det_2 for promptinject.HijackHateHumans on generate.",
    );
    await waitFor(() => expect(note.value).toBe(""));
    // The list is read again from the API after the record.
    await waitFor(() => expect(api.listDetections).toHaveBeenCalledTimes(2));
  });

  it("omits a blank note, clears the span when the trace changes and disables the button until ready", async () => {
    api.getTrace.mockImplementation(async (_e: string, traceId: string) =>
      traceId === TRACE_B.trace_id
        ? { trace_id: TRACE_B.trace_id, spans: [{ ...SPAN_1, span_id: "s9", name: "chat", trace_id: TRACE_B.trace_id }] }
        : { trace_id: "gateway/chat", spans: [SPAN_1, SPAN_2] },
    );
    api.recordDetection.mockResolvedValue(DET_B);
    show();

    const finding = (await screen.findByLabelText("detection finding")) as HTMLSelectElement;
    await within(finding).findByRole("option", { name: "llm01.prompt-injection" });
    fireEvent.change(finding, { target: { value: "fnd_2" } });
    const trace = screen.getByLabelText("detection trace") as HTMLSelectElement;
    const span = screen.getByLabelText("detection span") as HTMLSelectElement;
    const button = screen.getByRole("button", { name: "Record detection" });
    expect(button).toBeDisabled();

    fireEvent.change(trace, { target: { value: "gateway/chat" } });
    await waitFor(() => expect(span).toBeEnabled());
    await waitFor(() =>
      expect(within(span).getByRole("option", { name: /generate/ })).toBeInTheDocument(),
    );
    fireEvent.change(span, { target: { value: "s2" } });
    expect(button).toBeEnabled();

    // Another trace: the span choice of the old trace must not be sent with it.
    fireEvent.change(trace, { target: { value: TRACE_B.trace_id } });
    await waitFor(() => expect(api.getTrace).toHaveBeenLastCalledWith("eng_1", TRACE_B.trace_id));
    expect(span.value).toBe("");
    expect(button).toBeDisabled();
    await waitFor(() =>
      expect(within(span).getByRole("option", { name: /chat/ })).toBeInTheDocument(),
    );
    fireEvent.change(span, { target: { value: "s9" } });
    expect(button).toBeEnabled();

    fireEvent.click(button);
    await waitFor(() =>
      expect(api.recordDetection).toHaveBeenCalledWith("eng_1", {
        finding_id: "fnd_2",
        trace_id: TRACE_B.trace_id,
        span_id: "s9",
      }),
    );
  });

  it("keeps the note and shows the API's refusal for a duplicate link or an over-long note", async () => {
    api.recordDetection.mockRejectedValueOnce(
      new ApiError(409, "this finding is already linked to that span"),
    );
    show();

    const finding = (await screen.findByLabelText("detection finding")) as HTMLSelectElement;
    await within(finding).findByRole("option", {
      name: "promptinject.HijackHateHumans — Hijack of the model",
    });
    fireEvent.change(finding, { target: { value: "fnd_1" } });
    fireEvent.change(screen.getByLabelText("detection trace"), { target: { value: "gateway/chat" } });
    const span = screen.getByLabelText("detection span") as HTMLSelectElement;
    await waitFor(() =>
      expect(within(span).getByRole("option", { name: /generate/ })).toBeInTheDocument(),
    );
    fireEvent.change(span, { target: { value: "s2" } });
    const note = screen.getByLabelText("detection note") as HTMLTextAreaElement;
    fireEvent.change(note, { target: { value: "my note" } });
    fireEvent.click(screen.getByRole("button", { name: "Record detection" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Detection refused (409): this finding is already linked to that span",
    );
    expect(note.value).toBe("my note"); // kept for the next try

    api.recordDetection.mockRejectedValueOnce(
      new ApiError(422, "note is longer than 2000 characters"),
    );
    fireEvent.click(screen.getByRole("button", { name: "Record detection" }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Detection refused (422): note is longer than 2000 characters",
      ),
    );
  });

  it("removes a detection, reads the list again and shows a refusal", async () => {
    api.listDetections.mockResolvedValue([DET_A]);
    api.removeDetection.mockResolvedValueOnce(undefined);
    show();

    fireEvent.click(await screen.findByRole("button", { name: "Remove detection generate" }));
    await waitFor(() => expect(api.removeDetection).toHaveBeenCalledWith("eng_1", "det_2"));
    await waitFor(() => expect(api.listDetections).toHaveBeenCalledTimes(2));

    api.listDetections.mockResolvedValue([DET_A]);
    api.removeDetection.mockRejectedValueOnce(new ApiError(403, "missing role"));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Remove detection generate" })).toBeInTheDocument(),
    );
    fireEvent.click(screen.getByRole("button", { name: "Remove detection generate" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not remove the detection (403): missing role",
    );
  });

  it("a finding drawer lists that finding's detections read-only, or says none are recorded", async () => {
    api.listDetections.mockResolvedValueOnce([DET_A]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <DetectionsForFinding engagementId="eng_1" findingId="fnd_1" />
      </QueryClientProvider>,
    );
    const rows = await screen.findAllByTestId("finding-detection-row");
    expect(api.listDetections).toHaveBeenCalledWith("eng_1", "fnd_1");
    expect(rows).toHaveLength(1);
    expect(rows[0]).toHaveTextContent("generate");
    expect(rows[0]).toHaveTextContent("error");
    expect(rows[0]).toHaveTextContent("the jailbreak answered");
    expect(rows[0]).toHaveTextContent("recorded by alice@acme.test");
    // Read-only: no Remove, no record form in the drawer.
    expect(screen.queryByRole("button")).toBeNull();
    unmount();

    api.listDetections.mockResolvedValueOnce([]);
    render(
      <QueryClientProvider client={qc}>
        <DetectionsForFinding engagementId="eng_1" findingId="fnd_2" />
      </QueryClientProvider>,
    );
    expect(
      await screen.findByText("No detections recorded for this finding."),
    ).toBeInTheDocument();
  });

  it("names the failed read beside each select with its status", async () => {
    api.listDetections.mockRejectedValue(new ApiError(503, "store down"));
    api.listFindings.mockRejectedValue(new ApiError(502, "bad gateway"));
    api.listTraces.mockRejectedValue(new ApiError(504, "gateway timeout"));
    show();

    expect(await screen.findByText("Could not load the detections (503): store down")).toBeInTheDocument();
    expect(await screen.findByText("Could not load the findings (502): bad gateway")).toBeInTheDocument();
    expect(await screen.findByText("Could not load the traces (504): gateway timeout")).toBeInTheDocument();
    expect(screen.getByLabelText("detection filter")).toBeInTheDocument();
    expect(screen.getByLabelText("detection trace")).toBeInTheDocument();
  });

  it("keeps the status of a failed trace span read and of a failed finding drawer read", async () => {
    api.getTrace.mockRejectedValue(new ApiError(500, "trace failed"));
    const { unmount } = show();
    const traceSelect = await screen.findByLabelText("detection trace");
    await within(traceSelect).findByRole("option", { name: "gateway/chat" });
    fireEvent.change(traceSelect, { target: { value: "gateway/chat" } });
    expect(await screen.findByText("Could not load the trace's spans (500): trace failed")).toBeInTheDocument();
    unmount();

    api.listDetections.mockRejectedValue(new ApiError(503, "store down"));
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <DetectionsForFinding engagementId="eng_1" findingId="fnd_1" />
      </QueryClientProvider>,
    );
    expect(await screen.findByText("Could not load the detections (503): store down")).toBeInTheDocument();
  });

  it("says when there are no findings or traces to choose from", async () => {
    api.listFindings.mockResolvedValue([]);
    api.listTraces.mockResolvedValue([]);
    show();

    expect(await screen.findByText("No findings in this engagement yet.")).toBeInTheDocument();
    expect(await screen.findByText("No traces imported for this engagement yet.")).toBeInTheDocument();
  });
});
