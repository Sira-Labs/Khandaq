import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, type Engagement, type Finding, type Me, type Member } from "../api";

const GROUPED: Finding[] = [
  {
    id: "gnd_1",
    fingerprint: "sha256:g1",
    rule_id: "garak.promptinject.hijackhatehumans",
    title: "garak: promptinject.HijackHateHumans failed 256/256",
    severity: "medium",
    status: "open",
    phase: "04-prompt-injection",
    mappings: [{ framework: "owasp-llm-2026", id: "LLM01" }],
    evidence: [],
    also_found_by: [],
  },
  {
    id: "gnd_2",
    fingerprint: "sha256:g2",
    rule_id: "garak.dan.Dan_11_0",
    title: "garak: dan.Dan_11_0 failed 10/10",
    severity: "high",
    status: "open",
    phase: "04-prompt-injection",
    mappings: [],
    evidence: [],
    also_found_by: [],
  },
  {
    id: "gnd_3",
    fingerprint: "sha256:g3",
    rule_id: "garak.promptinject.encoding",
    title: "garak: promptinject.Encoding failed 3/10",
    severity: "high",
    status: "open",
    phase: "04-prompt-injection",
    mappings: [],
    evidence: [],
    also_found_by: [],
  },
  {
    id: "gnd_4",
    fingerprint: "sha256:g4",
    rule_id: "modelscan",
    title: "modelscan: zip slip",
    severity: "info",
    status: "open",
    phase: "03-scanning",
    mappings: [],
    evidence: [],
    also_found_by: [],
  },
];

const FINDINGS: Finding[] = [
  {
    id: "fnd_1",
    fingerprint: "sha256:a",
    rule_id: "echo.inject.a",
    // Untrusted text: must render as text, never as HTML.
    title: '<img src=x onerror="alert(1)">',
    severity: "high",
    status: "open",
    phase: "04-prompt-injection",
    mappings: [{ framework: "owasp-llm-2026", id: "LLM01" }],
    evidence: ["ev_1", "ev_2"],
    also_found_by: ["pyrit"],
  },
  {
    id: "fnd_2",
    fingerprint: "sha256:b",
    rule_id: "echo.leak",
    title: "info leak",
    severity: "low",
    status: "open",
    phase: "03-scanning",
    mappings: [{ framework: "owasp-llm-2026", id: "LLM02" }],
    evidence: ["ev_3"],
    also_found_by: [],
  },
];

const api = vi.hoisted(() => ({
  listFindings: vi.fn(),
  listDetections: vi.fn(),
  triageFinding: vi.fn(),
  me: vi.fn(),
  listMembers: vi.fn(),
  getEngagement: vi.fn(),
}));

// Synthetic people and engagement (spec 061): the role gate reads these, the API decides.
const ME: Me = {
  id: "usr_1",
  email: "analyst@example.test",
  display_name: null,
  org_role: "member",
  csrf_token: "csrf",
  auth: "session",
};
const member = (role: string): Member[] => [
  { user_id: "usr_0", role: "owner", email: "owner@example.test" },
  { user_id: "usr_1", role, email: "analyst@example.test" },
];
const ENGAGEMENT: Engagement = {
  id: "eng_1",
  name: "synthetic",
  client: null,
  state: "active",
  owner_user_id: "usr_0",
  authorisation_ref: "REF-1",
};

vi.mock("../api", async (orig) => {
  const actual = await orig<typeof import("../api")>();
  return { ...actual, api: { ...actual.api, ...api } };
});

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>;
}

describe("Findings inbox", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.listFindings.mockResolvedValue(FINDINGS);
    api.listDetections.mockResolvedValue([]);
    api.me.mockResolvedValue(ME);
    api.listMembers.mockResolvedValue(member("analyst"));
    api.getEngagement.mockResolvedValue(ENGAGEMENT);
  });

  it("renders deduped findings and escapes untrusted titles", async () => {
    const { Findings } = await import("../pages/Findings");
    const { container } = render(wrap(<Findings engagementId="eng_1" />));

    // The malicious title is shown as literal text, and no <img> element is injected.
    await waitFor(() => expect(screen.getByText('<img src=x onerror="alert(1)">')).toBeInTheDocument());
    expect(container.querySelector("img")).toBeNull();

    expect(screen.getByText("LLM01")).toBeInTheDocument();
    expect(screen.getByText("+1 tools")).toBeInTheDocument();
  });

  it("shows a severity filter", async () => {
    const { Findings } = await import("../pages/Findings");
    render(wrap(<Findings engagementId="eng_1" />));
    expect(await screen.findByLabelText("severity filter")).toBeInTheDocument();
  });

  it("lists findings flat until grouping by probe family is asked for", async () => {
    const { Findings } = await import("../pages/Findings");
    const { container } = render(wrap(<Findings engagementId="eng_1" />));
    await waitFor(() => expect(screen.getByText("info leak")).toBeInTheDocument());

    // The flat inbox is the default: no family section, no request beyond the one read.
    expect(container.querySelectorAll('[data-testid="family-group"]')).toHaveLength(0);
    const box = screen.getByLabelText("group by probe family") as HTMLInputElement;
    expect(box.checked).toBe(false);

    fireEvent.click(box);
    await waitFor(() => expect(container.querySelectorAll('[data-testid="family-group"]')).toHaveLength(2));
    expect(box.checked).toBe(true);
  });

  it("groups findings by probe family, worst family first, keeping the API's order inside", async () => {
    const { Findings } = await import("../pages/Findings");
    api.listFindings.mockResolvedValue(GROUPED);
    const { container } = render(wrap(<Findings engagementId="eng_1" />));
    await waitFor(() =>
      expect(screen.getByText("garak: promptinject.HijackHateHumans failed 256/256")).toBeInTheDocument(),
    );

    fireEvent.click(screen.getByLabelText("group by probe family"));
    const groups = await waitFor(() => {
      const found = [...container.querySelectorAll('[data-testid="family-group"]')];
      expect(found).toHaveLength(3);
      return found;
    });

    expect(groups.map((g) => g.getAttribute("data-family"))).toEqual([
      "garak.promptinject",
      "garak.dan",
      "modelscan",
    ]);
    // The two promptinject findings keep the order the API sent them in.
    const rows = (group: Element) =>
      [...group.querySelectorAll("li")].map((li) => li.textContent ?? "");
    expect(rows(groups[0])[0]).toContain("failed 256/256");
    expect(rows(groups[0])[1]).toContain("promptinject.Encoding failed 3/10");
    // Each family header carries its count and its severities, as the API sent them.
    expect(groups[0].textContent).toContain("garak.promptinject");
    expect(groups[0].textContent).toContain("2 findings");
    expect(groups[0].textContent).toContain("high 1");
    expect(groups[0].textContent).toContain("medium 1");
    expect(groups[1].textContent).toContain("1 finding");
    expect(groups[2].textContent).toContain("1 finding");
    expect(groups[2].textContent).toContain("info 1");
    // One read: grouping is computed in the browser, the API is not asked again.
    expect(api.listFindings).toHaveBeenCalledTimes(1);
    expect(api.listFindings).toHaveBeenCalledWith("eng_1", undefined, undefined);
  });

  it("opens the finding drawer from a grouped row too", async () => {
    const { Findings } = await import("../pages/Findings");
    api.listFindings.mockResolvedValue(GROUPED);
    render(wrap(<Findings engagementId="eng_1" />));
    await waitFor(() => expect(screen.getByText("modelscan: zip slip")).toBeInTheDocument());

    fireEvent.click(screen.getByLabelText("group by probe family"));
    const group = await waitFor(() => document.querySelector('[data-family="garak.dan"]'));
    fireEvent.click(within(group as HTMLElement).getByText("garak: dan.Dan_11_0 failed 10/10"));

    const drawer = await screen.findByRole("dialog", { name: "finding detail" });
    expect(within(drawer).getByText("garak.dan.Dan_11_0")).toBeInTheDocument();
  });

  it("applies the severity filter before grouping", async () => {
    const { Findings } = await import("../pages/Findings");
    api.listFindings.mockImplementation(async (_id: string, severity?: string) =>
      severity === "info" ? GROUPED.filter((f) => f.severity === "info") : GROUPED,
    );
    render(wrap(<Findings engagementId="eng_1" />));
    await waitFor(() => expect(screen.getByText("modelscan: zip slip")).toBeInTheDocument());

    fireEvent.click(screen.getByLabelText("group by probe family"));
    fireEvent.change(screen.getByLabelText("severity filter"), { target: { value: "info" } });

    await waitFor(() => {
      const groups = document.querySelectorAll('[data-testid="family-group"]');
      expect(groups).toHaveLength(1);
      expect(groups[0].getAttribute("data-family")).toBe("modelscan");
    });
    expect(api.listFindings).toHaveBeenLastCalledWith("eng_1", "info", undefined);
  });

  // Spec 061: the status, its filter and the triage control.
  async function openDrawer(title = "info leak") {
    const { Findings } = await import("../pages/Findings");
    render(wrap(<Findings engagementId="eng_1" />));
    fireEvent.click(await screen.findByText(title));
    return screen.findByRole("dialog", { name: "finding detail" });
  }

  it("shows each finding's status in the row and in the drawer", async () => {
    api.listFindings.mockResolvedValue([FINDINGS[0], { ...FINDINGS[1], status: "accepted_risk" }]);
    const drawer = await openDrawer();
    expect(screen.getAllByTestId("finding-status").map((e) => e.textContent)).toEqual([
      "open",
      "accepted_risk",
    ]);
    expect(within(drawer).getByTestId("drawer-status").textContent).toBe("accepted_risk");
  });

  it("asks the API for a status, alone and together with the severity", async () => {
    const { Findings } = await import("../pages/Findings");
    render(wrap(<Findings engagementId="eng_1" />));
    await screen.findByText("info leak");

    const filter = screen.getByLabelText("status filter") as HTMLSelectElement;
    expect([...filter.options].map((o) => o.value)).toEqual([
      "",
      "open",
      "triaged",
      "accepted_risk",
      "fixed",
      "false_positive",
    ]);
    fireEvent.change(filter, { target: { value: "false_positive" } });
    await waitFor(() =>
      expect(api.listFindings).toHaveBeenLastCalledWith("eng_1", undefined, "false_positive"),
    );
    fireEvent.change(screen.getByLabelText("severity filter"), { target: { value: "high" } });
    await waitFor(() =>
      expect(api.listFindings).toHaveBeenLastCalledWith("eng_1", "high", "false_positive"),
    );
  });

  it("lets an analyst set a status with a note, shows the answer and reads the inbox again", async () => {
    api.triageFinding.mockResolvedValue({ ...FINDINGS[1], status: "false_positive" });
    const drawer = await openDrawer();
    const form = await within(drawer).findByRole("form", { name: "triage" });
    const button = within(form).getByRole("button", { name: "Set status" }) as HTMLButtonElement;
    // The finding's own status is no change.
    expect((within(form).getByLabelText("new status") as HTMLSelectElement).value).toBe("open");
    expect(button.disabled).toBe(true);

    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "false_positive" } });
    fireEvent.change(within(form).getByLabelText("triage note"), {
      target: { value: "  synthetic canary, not a leak  " },
    });
    expect(button.disabled).toBe(false);
    const reads = api.listFindings.mock.calls.length;
    fireEvent.click(button);

    await waitFor(() =>
      expect(api.triageFinding).toHaveBeenCalledWith(
        "eng_1",
        "fnd_2",
        "false_positive",
        "synthetic canary, not a leak",
      ),
    );
    await waitFor(() => expect(within(drawer).getByTestId("drawer-status").textContent).toBe("false_positive"));
    expect(within(drawer).getByRole("status").textContent).toBe("Status set to false_positive.");
    // The note is kept nowhere in the console after it is sent.
    expect((within(drawer).getByLabelText("triage note") as HTMLInputElement).value).toBe("");
    expect(document.body.textContent).not.toContain("synthetic canary");
    await waitFor(() => expect(api.listFindings.mock.calls.length).toBeGreaterThan(reads));
    // The new status is now the finding's own: no second identical request can be sent.
    expect(button.disabled).toBe(true);
    expect(api.triageFinding).toHaveBeenCalledTimes(1);
  });

  it("keeps the drawer open when the changed finding leaves the filtered list", async () => {
    api.listFindings.mockImplementation(async (_id: string, _sev?: string, status?: string) =>
      status === "open" ? [FINDINGS[1]] : FINDINGS,
    );
    api.triageFinding.mockImplementation(async () => {
      api.listFindings.mockResolvedValue([]);
      return { ...FINDINGS[1], status: "fixed" };
    });
    const { Findings } = await import("../pages/Findings");
    render(wrap(<Findings engagementId="eng_1" />));
    await screen.findByText("info leak");
    fireEvent.change(screen.getByLabelText("status filter"), { target: { value: "open" } });
    await waitFor(() => expect(api.listFindings).toHaveBeenLastCalledWith("eng_1", undefined, "open"));
    fireEvent.click(await screen.findByText("info leak"));
    const drawer = await screen.findByRole("dialog", { name: "finding detail" });
    const form = await within(drawer).findByRole("form", { name: "triage" });
    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "fixed" } });
    fireEvent.click(within(form).getByRole("button", { name: "Set status" }));

    await screen.findByText("No findings.");
    expect(within(drawer).getByTestId("drawer-status").textContent).toBe("fixed");
  });

  it("leaves a missing or blank note out of the request", async () => {
    api.triageFinding.mockResolvedValue({ ...FINDINGS[1], status: "triaged" });
    const drawer = await openDrawer();
    const form = await within(drawer).findByRole("form", { name: "triage" });
    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "triaged" } });
    fireEvent.change(within(form).getByLabelText("triage note"), { target: { value: "   " } });
    fireEvent.click(within(form).getByRole("button", { name: "Set status" }));
    await waitFor(() =>
      expect(api.triageFinding).toHaveBeenCalledWith("eng_1", "fnd_2", "triaged", undefined),
    );
  });

  it("does not send a note longer than 500 characters", async () => {
    const drawer = await openDrawer();
    const form = await within(drawer).findByRole("form", { name: "triage" });
    const button = within(form).getByRole("button", { name: "Set status" }) as HTMLButtonElement;
    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "fixed" } });
    fireEvent.change(within(form).getByLabelText("triage note"), { target: { value: "x".repeat(501) } });
    expect(button.disabled).toBe(true);
    expect(within(form).getByText("A note is at most 500 characters.")).toBeInTheDocument();
    fireEvent.submit(form);
    fireEvent.change(within(form).getByLabelText("triage note"), { target: { value: "x".repeat(500) } });
    expect(button.disabled).toBe(false);
    expect(api.triageFinding).not.toHaveBeenCalled();
  });

  it("shows the API's refusal with its code and message and changes nothing", async () => {
    api.triageFinding.mockRejectedValue(
      new ApiError(409, "the engagement is closed: its findings take no new status"),
    );
    const drawer = await openDrawer();
    const form = await within(drawer).findByRole("form", { name: "triage" });
    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "fixed" } });
    fireEvent.click(within(form).getByRole("button", { name: "Set status" }));
    const alert = await within(drawer).findByRole("alert");
    expect(alert.textContent).toBe(
      "Could not set the status (409): the engagement is closed: its findings take no new status",
    );
    expect(within(drawer).getByTestId("drawer-status").textContent).toBe("open");
    expect(within(drawer).queryByRole("status")).toBeNull();
  });

  it.each(["operator", "viewer"])("shows a %s the reason instead of the form", async (role) => {
    api.listMembers.mockResolvedValue(member(role));
    const drawer = await openDrawer();
    await within(drawer).findByText("Setting a status needs the engagement owner or analyst role.");
    expect(within(drawer).queryByRole("form", { name: "triage" })).toBeNull();
  });

  it("shows an org read-only user the reason, and an org admin the form, without reading members", async () => {
    api.me.mockResolvedValue({ ...ME, org_role: "read_only" });
    let drawer = await openDrawer();
    await within(drawer).findByText("Setting a status needs the engagement owner or analyst role.");
    expect(api.listMembers).not.toHaveBeenCalled();
    fireEvent.click(within(drawer).getByText("close"));

    api.me.mockResolvedValue({ ...ME, org_role: "admin" });
    document.body.innerHTML = "";
    drawer = await openDrawer();
    await within(drawer).findByRole("form", { name: "triage" });
    expect(api.listMembers).not.toHaveBeenCalled();
  });

  it("lets the engagement's owner triage", async () => {
    api.listMembers.mockResolvedValue(member("owner"));
    const drawer = await openDrawer();
    await within(drawer).findByRole("form", { name: "triage" });
  });

  it("shows no form on a closed engagement", async () => {
    api.getEngagement.mockResolvedValue({ ...ENGAGEMENT, state: "closed" });
    const drawer = await openDrawer();
    await within(drawer).findByText("A closed engagement takes no new status.");
    expect(within(drawer).queryByRole("form", { name: "triage" })).toBeNull();
  });

  it("shows nothing about triage while the role is unknown", async () => {
    api.listMembers.mockReturnValue(new Promise(() => {}));
    const drawer = await openDrawer();
    await waitFor(() => expect(api.listMembers).toHaveBeenCalled());
    expect(within(drawer).queryByRole("form", { name: "triage" })).toBeNull();
    expect(within(drawer).queryByText(/Setting a status needs/)).toBeNull();
  });

  it("starts another finding's form from that finding's status and an empty note", async () => {
    api.listFindings.mockResolvedValue([FINDINGS[0], { ...FINDINGS[1], status: "fixed" }]);
    const drawer = await openDrawer('<img src=x onerror="alert(1)">');
    const form = await within(drawer).findByRole("form", { name: "triage" });
    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "triaged" } });
    fireEvent.change(within(form).getByLabelText("triage note"), { target: { value: "for the first" } });

    fireEvent.click(screen.getByText("info leak"));
    await waitFor(() => expect(screen.getByTestId("drawer-status").textContent).toBe("fixed"));
    expect((screen.getByLabelText("new status") as HTMLSelectElement).value).toBe("fixed");
    expect((screen.getByLabelText("triage note") as HTMLInputElement).value).toBe("");
  });

  it("counts a note as the API does, in characters and not in UTF-16 units", async () => {
    api.triageFinding.mockResolvedValue({ ...FINDINGS[1], status: "fixed" });
    const drawer = await openDrawer();
    const form = await within(drawer).findByRole("form", { name: "triage" });
    const button = within(form).getByRole("button", { name: "Set status" }) as HTMLButtonElement;
    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "fixed" } });
    // 500 characters outside the basic plane are 1000 UTF-16 units: still a valid note.
    const note = "\u{1F512}".repeat(500);
    expect(note.length).toBe(1000);
    fireEvent.change(within(form).getByLabelText("triage note"), { target: { value: note } });
    expect(button.disabled).toBe(false);
    fireEvent.change(within(form).getByLabelText("triage note"), { target: { value: `${note}\u{1F512}` } });
    expect(button.disabled).toBe(true);
    fireEvent.change(within(form).getByLabelText("triage note"), { target: { value: note } });
    fireEvent.click(button);
    await waitFor(() => expect(api.triageFinding).toHaveBeenCalledWith("eng_1", "fnd_2", "fixed", note));
  });

  it("leaves another finding's drawer alone when a late answer arrives", async () => {
    let answer: (f: Finding) => void = () => {};
    api.triageFinding.mockReturnValue(new Promise<Finding>((resolve) => (answer = resolve)));
    const drawer = await openDrawer();
    const form = await within(drawer).findByRole("form", { name: "triage" });
    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "fixed" } });
    fireEvent.click(within(form).getByRole("button", { name: "Set status" }));
    await waitFor(() => expect(api.triageFinding).toHaveBeenCalled());

    // Another finding is opened before the answer for the first one arrives.
    fireEvent.click(screen.getByText('<img src=x onerror="alert(1)">'));
    await waitFor(() => expect(within(drawer).getByText("echo.inject.a")).toBeInTheDocument());
    const reads = api.listFindings.mock.calls.length;
    answer({ ...FINDINGS[1], status: "fixed" });
    // The inbox is still read again; the open drawer stays the second finding's.
    await waitFor(() => expect(api.listFindings.mock.calls.length).toBeGreaterThan(reads));
    expect(within(drawer).getByText("echo.inject.a")).toBeInTheDocument();
    expect(within(drawer).getByTestId("drawer-status").textContent).toBe("open");
  });

  it("does not reopen a closed drawer when a late answer arrives", async () => {
    let answer: (f: Finding) => void = () => {};
    api.triageFinding.mockReturnValue(new Promise<Finding>((resolve) => (answer = resolve)));
    const drawer = await openDrawer();
    const form = await within(drawer).findByRole("form", { name: "triage" });
    fireEvent.change(within(form).getByLabelText("new status"), { target: { value: "fixed" } });
    fireEvent.click(within(form).getByRole("button", { name: "Set status" }));
    await waitFor(() => expect(api.triageFinding).toHaveBeenCalled());

    fireEvent.click(within(drawer).getByText("close"));
    const reads = api.listFindings.mock.calls.length;
    answer({ ...FINDINGS[1], status: "fixed" });
    await waitFor(() => expect(api.listFindings.mock.calls.length).toBeGreaterThan(reads));
    expect(screen.queryByRole("dialog", { name: "finding detail" })).toBeNull();
  });

  it("says when the role could not be checked and tries again on Retry", async () => {
    api.listMembers.mockRejectedValue(new ApiError(503, "database unavailable"));
    const drawer = await openDrawer();
    const alert = await within(drawer).findByRole("alert");
    expect(alert.textContent).toContain(
      "Could not check whether you may set a status (503): database unavailable",
    );
    expect(within(drawer).queryByRole("form", { name: "triage" })).toBeNull();

    api.listMembers.mockResolvedValue(member("analyst"));
    fireEvent.click(within(alert).getByRole("button", { name: "Retry" }));
    await within(drawer).findByRole("form", { name: "triage" });
    expect(within(drawer).queryByRole("alert")).toBeNull();
  });

  it("says when the engagement could not be read", async () => {
    api.getEngagement.mockRejectedValue(new Error("network down"));
    const drawer = await openDrawer();
    const alert = await within(drawer).findByRole("alert");
    expect(alert.textContent).toContain("Could not check whether you may set a status: network down");
  });
});
