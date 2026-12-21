import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// --- API client: CSRF and the dev header (spec 008 BFF) ------------------------------------------

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

const SESSION_ME = {
  id: "usr_1",
  email: "alice@acme.test",
  display_name: "Alice",
  org_role: "member",
  csrf_token: "csrf-123",
  auth: "session",
};

describe("api client", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.resetModules();
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    localStorage.clear();
  });
  afterEach(() => vi.unstubAllGlobals());

  const sentHeaders = (call: number) =>
    (fetchMock.mock.calls[call][1] as RequestInit).headers as Record<string, string>;

  it("uploadArtefact sends the bytes as an octet stream with the CSRF token", async () => {
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(
      json(201, { target_id: "tgt_1", sha256: `sha256:${"ab".repeat(32)}`, bytes: 4, stored_at: "2026-12-07T23:00:00Z" }),
    );
    const { api } = await import("../api");
    await api.me();
    const content = new Blob([new Uint8Array([1, 2, 3, 4])]);
    const stored = await api.uploadArtefact("eng_1", "tgt_1", content);

    expect(stored.bytes).toBe(4);
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(url).toBe("/api/engagements/eng_1/targets/tgt_1/artefact");
    expect(init.method).toBe("PUT");
    expect(init.body).toBe(content); // the bytes themselves, not JSON
    // Nothing is claimed about the content: the API hashes it and compares (spec 034).
    expect(sentHeaders(1)).toEqual({ "Content-Type": "application/octet-stream", "X-Khandaq-CSRF": "csrf-123" });
  });

  it("uploadArtefact reports the API's refusal", async () => {
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(413, { detail: "the upload exceeds 67108864 bytes" }));
    const { api } = await import("../api");
    await api.me();
    await expect(api.uploadArtefact("eng_1", "tgt_1", new Blob(["x"]))).rejects.toMatchObject({
      status: 413,
      message: "the upload exceeds 67108864 bytes",
    });
  });

  it("sends the session's CSRF token on mutations, never on reads", async () => {
    const { api } = await import("../api");
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(200, []));
    fetchMock.mockResolvedValueOnce(json(201, { id: "eng_1" }));

    await api.me();
    await api.listEngagements();
    await api.createEngagement("Acme");

    expect(sentHeaders(1)["X-Khandaq-CSRF"]).toBeUndefined();
    expect(sentHeaders(2)["X-Khandaq-CSRF"]).toBe("csrf-123");
  });

  it("never sends the dev identity once the API reports a real session", async () => {
    const { api, setDevUser } = await import("../api");
    setDevUser("mallory@acme.test");
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(200, []));

    await api.me();
    await api.listEngagements();

    expect(sentHeaders(1)["X-Khandaq-Dev-User"]).toBeUndefined();
  });

  it("keeps the dev identity in development", async () => {
    const { api, setDevUser } = await import("../api");
    setDevUser("dev@acme.test");
    fetchMock.mockResolvedValueOnce(json(200, { ...SESSION_ME, auth: "dev", csrf_token: null }));
    fetchMock.mockResolvedValueOnce(json(200, []));

    await api.me();
    await api.listEngagements();

    expect(sentHeaders(1)["X-Khandaq-Dev-User"]).toBe("dev@acme.test");
  });

  it("guardrail reads an agent target's replay history without a CSRF token", async () => {
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(200, { target_id: "tgt_1", runs: [] }));
    const { api } = await import("../api");
    await api.me();
    const view = await api.guardrail("eng_1", "tgt_1");

    expect(view.runs).toEqual([]);
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(url).toBe("/api/engagements/eng_1/targets/tgt_1/guardrail");
    expect(init.method).toBe("GET");
    expect(sentHeaders(1)["X-Khandaq-CSRF"]).toBeUndefined();
  });

  it("listTraces, getTrace and incidentTimeline read the trace routes", async () => {
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(200, []));
    fetchMock.mockResolvedValueOnce(json(200, { trace_id: "t1", spans: [] }));
    fetchMock.mockResolvedValueOnce(
      json(200, { engagement_id: "eng_1", from: null, to: null, truncated: false, entries: [] }),
    );
    fetchMock.mockResolvedValueOnce(
      json(200, { engagement_id: "eng_1", from: null, to: null, truncated: false, entries: [] }),
    );
    const { api } = await import("../api");
    await api.me();
    await api.listTraces("eng_1");
    await api.getTrace("eng_1", "t1");
    await api.incidentTimeline("eng_1");
    // Each option goes out as its own query parameter, and only when given (spec 049, 050).
    await api.incidentTimeline("eng_1", { from: "2026-12-19T10:00:00Z", traceId: "a/b", limit: 5 });

    expect(fetchMock.mock.calls[1][0]).toBe("/api/engagements/eng_1/traces");
    expect(fetchMock.mock.calls[2][0]).toBe("/api/engagements/eng_1/trace?trace_id=t1");
    expect(fetchMock.mock.calls[3][0]).toBe("/api/engagements/eng_1/incident-timeline");
    expect(fetchMock.mock.calls[4][0]).toBe(
      "/api/engagements/eng_1/incident-timeline?from=2026-12-19T10%3A00%3A00Z&trace_id=a%2Fb&limit=5",
    );
    for (const call of [1, 2, 3, 4]) {
      expect((fetchMock.mock.calls[call][1] as RequestInit).method).toBe("GET");
      expect(sentHeaders(call)["X-Khandaq-CSRF"]).toBeUndefined();
    }
  });

  it("getTrace URL-encodes the id in the query, holding a slash or only dots", async () => {
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(200, { trace_id: "gateway/chat", spans: [] }));
    fetchMock.mockResolvedValueOnce(json(200, { trace_id: "..", spans: [] }));
    const { api } = await import("../api");
    await api.me();
    await api.getTrace("eng_1", "gateway/chat");
    await api.getTrace("eng_1", "..");
    expect(fetchMock.mock.calls[1][0]).toBe("/api/engagements/eng_1/trace?trace_id=gateway%2Fchat");
    // A dot-only id in the query string reaches the API as given (a path segment would not).
    expect(fetchMock.mock.calls[2][0]).toBe("/api/engagements/eng_1/trace?trace_id=..");
  });

  it("importTraces sends the export itself with the CSRF token", async () => {
    const out = {
      import_id: "imp_1",
      source: "otel-genai",
      payload_sha256: `sha256:${"ab".repeat(32)}`,
      payload_bytes: 21,
      spans_total: 9,
      spans_kept: 4,
      spans_stored: 3,
      spans_duplicate: 1,
      spans_skipped: 5,
      traces: 2,
      imported_at: "2026-12-19T10:00:00Z",
    };
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(201, out));
    const { api } = await import("../api");
    await api.me();
    const export_ = '{"resourceSpans": []}';
    const stored = await api.importTraces("eng_1", export_);

    expect(stored).toEqual(out);
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(url).toBe("/api/engagements/eng_1/traces/import");
    expect(init.method).toBe("POST");
    expect(init.body).toBe(export_); // the export itself, not a JSON field around it
    expect(sentHeaders(1)).toEqual({ "Content-Type": "application/json", "X-Khandaq-CSRF": "csrf-123" });
  });

  it("importTraces reports the API's refusal", async () => {
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(422, { detail: "not an OTLP JSON or Langfuse trace export" }));
    const { api } = await import("../api");
    await api.me();
    await expect(api.importTraces("eng_1", "{}")).rejects.toMatchObject({
      status: 422,
      message: "not an OTLP JSON or Langfuse trace export",
    });
  });

  it("listDetections, recordDetection and removeDetection call the detection routes", async () => {
    const det = {
      detection_id: "det_1",
      engagement_id: "eng_1",
      finding_id: "fnd_1",
      rule_id: "test.rule",
      title: null,
      trace_id: "gateway/chat",
      span_id: "s2",
      span_name: "generate",
      span_status: "error",
      span_started_at: "2026-12-19T10:00:00Z",
      span_model: null,
      note: null,
      detected_by: "usr_1",
      detected_by_email: "alice@acme.test",
      detected_at: "2026-12-21T10:00:00Z",
    };
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(200, [det]));
    fetchMock.mockResolvedValueOnce(json(200, []));
    fetchMock.mockResolvedValueOnce(json(201, det));
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    const { api } = await import("../api");
    await api.me();

    await api.listDetections("eng_1");
    await api.listDetections("eng_1", "gateway/chat");
    const recorded = await api.recordDetection("eng_1", {
      finding_id: "fnd_1",
      trace_id: "gateway/chat",
      span_id: "s2",
      note: "seen",
    });
    const removed = await api.removeDetection("eng_1", "det/1");

    expect(recorded).toEqual(det);
    expect(removed).toBeUndefined(); // 204 has no body
    expect(fetchMock.mock.calls[1][0]).toBe("/api/engagements/eng_1/detections");
    expect(fetchMock.mock.calls[2][0]).toBe("/api/engagements/eng_1/detections?finding_id=gateway%2Fchat");
    const [postUrl, postInit] = fetchMock.mock.calls[3] as [string, RequestInit];
    expect(postUrl).toBe("/api/engagements/eng_1/detections");
    expect(postInit.method).toBe("POST");
    expect(JSON.parse(postInit.body as string)).toEqual({
      finding_id: "fnd_1",
      trace_id: "gateway/chat",
      span_id: "s2",
      note: "seen",
    });
    expect(sentHeaders(3)["X-Khandaq-CSRF"]).toBe("csrf-123");
    const [delUrl, delInit] = fetchMock.mock.calls[4] as [string, RequestInit];
    expect(delUrl).toBe("/api/engagements/eng_1/detections/det%2F1");
    expect(delInit.method).toBe("DELETE");
    expect(sentHeaders(4)["X-Khandaq-CSRF"]).toBe("csrf-123");
    for (const call of [1, 2]) {
      expect((fetchMock.mock.calls[call][1] as RequestInit).method).toBe("GET");
      expect(sentHeaders(call)["X-Khandaq-CSRF"]).toBeUndefined();
    }
  });

  it("createToken sends a lifetime only when it is given one", async () => {
    const created = { id: "tok_1", name: "ci", token: "khq_synthetic", expires_at: "2027-03-21T12:00:00Z" };
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(json(201, created));
    fetchMock.mockResolvedValueOnce(json(201, created));
    const { api } = await import("../api");
    await api.me();

    // Without one the API applies the deployment's default (spec 055): the key is absent.
    expect((await api.createToken("ci")).expires_at).toBe("2027-03-21T12:00:00Z");
    expect(JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string)).toEqual({ name: "ci" });
    await api.createToken("ci", 30);
    expect(JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string)).toEqual({ name: "ci", ttl_days: 30 });
    expect(fetchMock.mock.calls[2][0]).toBe("/api/auth/tokens");
    expect(sentHeaders(2)["X-Khandaq-CSRF"]).toBe("csrf-123");
  });

  it("listMembers reads the engagement's members", async () => {
    fetchMock.mockResolvedValueOnce(json(200, SESSION_ME));
    fetchMock.mockResolvedValueOnce(
      json(200, [{ user_id: "usr_2", role: "operator", email: "bob@acme.test" }]),
    );
    const { api } = await import("../api");
    await api.me();
    const members = await api.listMembers("eng_1");
    expect(members).toEqual([{ user_id: "usr_2", role: "operator", email: "bob@acme.test" }]);
    expect(fetchMock.mock.calls[1][0]).toBe("/api/engagements/eng_1/members");
    expect(sentHeaders(1)["X-Khandaq-CSRF"]).toBeUndefined();
  });

  it("builds a login URL that only returns to a same-origin path", async () => {
    const { loginUrl } = await import("../api");
    expect(loginUrl("/eng/eng_1")).toBe("/api/auth/login?method=google&next=%2Feng%2Feng_1");
    expect(loginUrl("//evil.example")).toBe("/api/auth/login?method=google&next=%2F");
    expect(loginUrl("https://evil.example")).toBe("/api/auth/login?method=google&next=%2F");
    expect(loginUrl("/", "passkey")).toBe("/api/auth/login?method=passkey&next=%2F");
  });
});
