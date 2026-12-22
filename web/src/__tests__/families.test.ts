import { describe, expect, it } from "vitest";

import type { Finding } from "../api";
import { NO_FAMILY, groupByFamily, probeFamily } from "../families";

function finding(id: string, rule_id: string, severity: string): Finding {
  return {
    id,
    fingerprint: `sha256:${id}`,
    rule_id,
    title: rule_id || null,
    severity,
    status: "open",
    phase: null,
    mappings: [],
    evidence: [],
    also_found_by: [],
  };
}

describe("probe families (spec 057)", () => {
  it("takes the first two segments of a rule id as its family", () => {
    expect(probeFamily("garak.promptinject")).toBe("garak.promptinject");
    expect(probeFamily("garak.promptinject.hijackhatehumans")).toBe("garak.promptinject");
    expect(probeFamily("garak.dan.Dan_11_0")).toBe("garak.dan");
    expect(probeFamily("promptfoo.harmful:hate")).toBe("promptfoo.harmful");
    expect(probeFamily("art.evasion.hop_skip_jump")).toBe("art.evasion");
    expect(probeFamily("mcp-scanner.prompt-injection")).toBe("mcp-scanner.prompt-injection");
  });

  it("gives a one-segment rule id its own family and an empty one the no-rule-id group", () => {
    expect(probeFamily("modelscan")).toBe("modelscan");
    expect(probeFamily("modelaudit")).toBe("modelaudit");
    expect(probeFamily("garak.")).toBe("garak");
    expect(probeFamily("")).toBe(NO_FAMILY);
    expect(probeFamily("   ")).toBe(NO_FAMILY);
    expect(probeFamily(".leading")).toBe(NO_FAMILY);
  });

  it("keeps the spelling of the rule id as sent", () => {
    expect(probeFamily("Garak.PromptInject")).toBe("Garak.PromptInject");
  });

  it("orders families by worst severity, then count, then name, keeping the API's order inside", () => {
    const groups = groupByFamily([
      finding("a", "garak.promptinject.x", "medium"),
      finding("b", "garak.dan.y", "high"),
      finding("c", "garak.promptinject.z", "high"),
      finding("d", "modelscan", "info"),
      finding("e", "echo.leak", "high"),
      finding("f", "echo.inject", "low"),
    ]);
    expect(groups.map((g) => g.family)).toEqual([
      "garak.promptinject",
      "echo.leak",
      "garak.dan",
      "echo.inject",
      "modelscan",
    ]);
    expect(groups[0].findings.map((f) => f.id)).toEqual(["a", "c"]);
    expect(groups[0].worst).toBe("high");
    expect(groups[0].counts).toEqual([
      { severity: "high", count: 1 },
      { severity: "medium", count: 1 },
    ]);
  });

  it("returns no groups for an empty list", () => {
    expect(groupByFamily([])).toEqual([]);
  });
});
