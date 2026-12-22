import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Finding } from "../api";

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

const api = vi.hoisted(() => ({ listFindings: vi.fn(), listDetections: vi.fn() }));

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
    expect(api.listFindings).toHaveBeenCalledWith("eng_1", undefined);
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
    expect(api.listFindings).toHaveBeenLastCalledWith("eng_1", "info");
  });
});
