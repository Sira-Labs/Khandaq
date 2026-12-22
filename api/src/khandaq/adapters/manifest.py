"""Adapter manifest model (spec 005).

An adapter is the only sanctioned way to add a tool (ADR-0001): a thin wrapper, an exact pinned
upstream version, and a documented native→canonical severity table. The manifest describes it. The
on-disk `adapter.yaml` files under `adapters/` are validated in CI by
`adapters/_tooling/validate_manifests.py`; this dataclass is the in-process representation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# What an offline adapter can be handed (spec 037): the run's model, and a dataset target.
OFFLINE_INPUTS = ("model", "dataset")

# A content digest an image may be pinned to (spec 058): sha256 of its manifest, lowercase hex.
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def valid_digest(value: object) -> bool:
    """True for a ``sha256:`` digest of exactly 64 lowercase hex digits (spec 058)."""
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


@dataclass(frozen=True)
class AdapterManifest:
    name: str
    version: str  # exact upstream version (ADR-0001)
    phases: list[str]
    frameworks: list[str] = field(default_factory=list)
    severity_table: dict[str, str] = field(default_factory=dict)
    image: str | None = None
    # The image's content digest (spec 058): when set, a run starts `repo@sha256:<digest>` and
    # Docker refuses any image whose content differs. KHANDAQ_ADAPTER_DIGESTS wins over this.
    image_digest: str | None = None
    entrypoint: str | None = None
    resources: dict = field(default_factory=dict)
    builtin: bool = False  # True for in-process adapters (e.g. echo) that need no container
    # True when the adapter holds a requests-per-minute limit itself (spec 027). One that cannot is
    # refused when the rules of engagement cap the rate, rather than risk exceeding it.
    paces_requests: bool = False
    # True when the adapter speaks plain request/response HTTP/1.1 to its target (no HTTP/2, no
    # pipelining, no upgrade), so the egress forwarder can hold the rate for it (spec 032). Set per
    # pinned tool version and reviewed when the pin moves.
    forwarder_paced: bool = False
    # True when the adapter consumes KHANDAQ_TARGET_CREDENTIAL (spec 028). A target's credential is
    # handed only to an adapter that declares it, never to one that would ignore or mishandle it.
    accepts_credential: bool = False
    # True when the adapter reaches no network and takes the stored content of its targets as
    # input (spec 035). It runs in a container without any network, on a `model_artifact` target.
    offline: bool = False
    # The stored contents an offline adapter is handed, by name (spec 037): ``model`` is the
    # content of the run's own target, ``dataset`` that of the target in ``dataset_target_id``.
    # The scope lock decides each of them; nothing that is not named here reaches the container.
    inputs: tuple[str, ...] = ()
    # True when the adapter replays a labelled corpus of the assessor's from its run params
    # (spec 045). Such an adapter is a container adapter that reaches its one `agent` target over
    # the network: it is neither builtin nor offline.
    corpus: bool = False

    @property
    def holds_rate_per_run(self) -> bool:
        """True when the adapter reaches its target at a rate it holds for its own run only:
        the forwarder-paced adapters (spec 032) and a container adapter that paces its own
        requests over the network (spec 045 ``guardrail-replay``). Offline adapters and the
        builtin echo send nothing, so no cap can be exceeded by them. Two such runs of one
        engagement under a rate cap side by side would each send at their own rate and together
        exceed the cap, so only one of them runs at a time (spec 032 §6, spec 045 §8).
        """
        return self.forwarder_paced or (
            self.paces_requests and not self.offline and not self.builtin
        )

    def problems(self) -> list[str]:
        """Return reasons this manifest is invalid (empty list = valid)."""
        issues = []
        if not self.name:
            issues.append("name is required")
        if not self.version:
            issues.append("version (exact upstream) is required")
        if not self.phases:
            issues.append("at least one phase is required")
        if not self.severity_table:
            issues.append("a severity_table (native→canonical) is required")
        else:
            valid = {"info", "low", "medium", "high", "critical"}
            bad = sorted(set(self.severity_table.values()) - valid)
            if bad:
                issues.append(f"severity_table maps to unknown severities: {bad}")
        if not self.builtin and not self.image:
            issues.append("a container image is required (or mark the adapter builtin)")
        if self.image_digest is not None and not valid_digest(self.image_digest):
            issues.append(
                "image_digest must be sha256: followed by 64 lowercase hex digits (spec 058)"
            )
        unknown = sorted(set(self.inputs) - set(OFFLINE_INPUTS))
        if unknown:
            issues.append(f"inputs names unknown contents: {unknown}")
        if len(set(self.inputs)) != len(self.inputs):
            issues.append("inputs names a content twice")
        if self.offline and "model" not in self.inputs:
            issues.append("an offline adapter is handed at least the model (inputs)")
        if self.inputs and not self.offline:
            issues.append("only an offline adapter is handed stored contents (inputs)")
        if self.corpus and (self.builtin or self.offline):
            issues.append(
                "a corpus adapter is a container adapter that reaches its target (corpus)"
            )
        return issues
