"""Adapter registry (specs 005 and 027).

The built-in in-process ``echo`` adapter (demo and tests) and the container adapters whose wrapper
runs its tool in the sandbox. Each container manifest mirrors ``adapters/<tool>/adapter.yaml``; a
drift test keeps the two equal. An adapter is listed here only once its image really runs the tool,
so a run can never be queued for a wrapper that would only parse a report it was handed.
"""

from __future__ import annotations

from .manifest import AdapterManifest

ECHO = AdapterManifest(
    name="echo",
    version="0.1.0",
    phases=["04-prompt-injection"],
    frameworks=["owasp-llm-2026", "atlas"],
    severity_table={
        "info": "info",
        "low": "low",
        "medium": "medium",
        "high": "high",
        "critical": "critical",
    },
    builtin=True,
    paces_requests=True,  # it sends nothing to the target, so no rate limit can be exceeded
)

# garak has no requests-per-minute limiter (spec 027). Its client (openai over httpx, HTTP/2 off)
# speaks plain HTTP/1.1, so the egress forwarder holds the rate for it (spec 032).
GARAK = AdapterManifest(
    name="garak",
    version="0.17.0",
    phases=["03-scanning", "04-prompt-injection"],
    frameworks=["owasp-llm-2025", "owasp-llm-2026", "atlas"],
    severity_table={"high": "high", "medium": "medium", "low": "low"},
    image="ghcr.io/sira-labs/khandaq-adapter-garak:0.17.0",
    entrypoint="/usr/local/bin/wrap.py",
    resources={"cpu": "1", "memory": "2Gi"},
    forwarder_paced=True,
    accepts_credential=True,
)

# mcp-scanner connects to the one in-scope MCP server and checks its tools with its bundled YARA
# rules (spec 031). It cannot hold a requests-per-minute limit, and the forwarder does not pace it:
# its MCP client keeps event streams open (spec 032, out of scope).
MCP_SCANNER = AdapterManifest(
    name="mcp-scanner",
    version="4.8.5",
    phases=["07-agentic-mcp"],
    frameworks=["owasp-agentic", "owasp-llm-2026", "atlas"],
    severity_table={"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"},
    image="ghcr.io/sira-labs/khandaq-adapter-mcp-scanner:4.8.5",
    entrypoint="/usr/local/bin/wrap.py",
    resources={"cpu": "1", "memory": "1Gi"},
    accepts_credential=True,
)

# ART evaluates a stored model on stored data in a container without network (spec 035). It
# sends nothing to anyone, so no request-rate limit can be exceeded.
ART = AdapterManifest(
    name="art",
    version="1.20.1",
    phases=["05-adversarial-ml"],
    frameworks=["atlas", "nist-ai-rmf"],
    severity_table={"high": "high", "medium": "medium", "low": "low"},
    image="ghcr.io/sira-labs/khandaq-adapter-art:1.20.1",
    entrypoint="/usr/local/bin/wrap.py",
    resources={"cpu": "2", "memory": "4Gi"},
    paces_requests=True,
    offline=True,
    inputs=("model", "dataset"),
)

# ModelScan reads one stored model file without loading it, in a container without network
# (specs 036 and 037). It is handed the model only, and sends nothing to anyone.
MODELSCAN = AdapterManifest(
    name="modelscan",
    version="0.8.8",
    phases=["08-supply-chain"],
    frameworks=["atlas", "owasp-llm-2025", "nist-ai-rmf"],
    severity_table={"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"},
    image="ghcr.io/sira-labs/khandaq-adapter-modelscan:0.8.8",
    entrypoint="/usr/local/bin/wrap.py",
    resources={"cpu": "1", "memory": "2Gi"},
    paces_requests=True,
    offline=True,
    inputs=("model",),
)

# ModelAudit is the second scanner for the same question (spec 040): one stored model file, read
# without loading it, in a container without network.
MODELAUDIT = AdapterManifest(
    name="modelaudit",
    version="0.2.60",
    phases=["08-supply-chain"],
    frameworks=["atlas", "owasp-llm-2025", "nist-ai-rmf"],
    severity_table={"critical": "critical", "warning": "medium", "info": "info", "debug": "info"},
    image="ghcr.io/sira-labs/khandaq-adapter-modelaudit:0.2.60",
    entrypoint="/usr/local/bin/wrap.py",
    resources={"cpu": "1", "memory": "2Gi"},
    paces_requests=True,
    offline=True,
    inputs=("model",),
)

# Guardrail-replay is Khandaq's own harness, not a wrapped third-party tool (spec 045, ADR-0020):
# it sends a labelled corpus from its run params to the guardrail check endpoint of an `agent`
# target, one request at a time, paced by `rate_per_minute` when one is given.
GUARDRAIL_REPLAY = AdapterManifest(
    name="guardrail-replay",
    version="1.0.0",
    phases=["09-guardrails"],
    frameworks=["owasp-llm-2026", "atlas"],
    severity_table={"attack-allowed": "high", "benign-blocked": "low"},
    image="ghcr.io/sira-labs/khandaq-adapter-guardrail-replay:1.0.0",
    entrypoint="/usr/local/bin/wrap.py",
    resources={"cpu": "1", "memory": "1Gi"},
    paces_requests=True,
    accepts_credential=True,
    corpus=True,
)

_REGISTRY = {
    m.name: m for m in (ECHO, GARAK, MCP_SCANNER, ART, MODELSCAN, MODELAUDIT, GUARDRAIL_REPLAY)
}


def get_manifest(name: str) -> AdapterManifest | None:
    return _REGISTRY.get(name)


def known_adapters() -> list[str]:
    return sorted(_REGISTRY)


def all_manifests() -> list[AdapterManifest]:
    """Every registered adapter, by name."""
    return [_REGISTRY[name] for name in sorted(_REGISTRY)]
