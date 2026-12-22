"""Unit tests for egress-contained container execution (spec 012, ADR-0009).

A fake Docker CLI records every call, so the sandbox's construction, its cleanup on every failure
path and the checks on the adapter's output are tested without a daemon. The real-daemon
containment test lives in ``tests/e2e``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import os
import tarfile

import pytest

from khandaq.adapters.docker import (
    OVERHEAD_SECONDS,
    RESOLVE_SECONDS,
    CliResult,
    DockerRunner,
    LeftoversError,
    RunnerError,
    check_address,
    read_output,
    remove_run_leftovers,
)
from khandaq.adapters.manifest import AdapterManifest
from khandaq.settings import Settings

MANIFEST = AdapterManifest(
    name="garak",
    version="0.17.0",
    phases=["03-scanning"],
    severity_table={"high": "high"},
    image="ghcr.io/sira-labs/khandaq-adapter-garak:0.17.0",
    resources={"cpu": "1", "memory": "2Gi"},
)
SETTINGS = Settings(
    forwarder_image="ghcr.io/sira-labs/khandaq-api:test",
    adapter_egress_network="khandaq_default",
    adapter_timeout_seconds=600,
    adapter_output_limit_mb=8,
)


def _request(spec: dict | None = None) -> dict:
    return {
        "run_id": "run_abc",
        "engagement_id": "eng_1",
        "target": {
            "type": "llm_endpoint",
            "spec": spec or {"host": "target.test", "base_url": "https://target.test/v1"},
        },
        "params": {},
    }


def _tar(files: dict[str, bytes], extra: list[tarfile.TarInfo] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        for info in extra or []:
            tar.addfile(info)
    return buf.getvalue()


FINDING = {"schema": "khandaq.finding/2", "rule_id": "garak.x", "_evidence_local": ["report.jsonl"]}
GOOD_OUTPUT = _tar(
    {"findings.jsonl": (json.dumps(FINDING) + "\n").encode(), "report.jsonl": b'{"entry":1}\n'}
)


class FakeCli:
    """Records calls; ``start`` returns the scripted adapter result (or raises)."""

    def __init__(self, start: CliResult | Exception, fail_on: str | None = None) -> None:
        self.calls: list[list[str]] = []
        self.start = start
        self.fail_on = fail_on
        self.start_kwargs: dict = {}

    def __call__(self, args, *, timeout=None, stdout_limit=None):
        self.calls.append(list(args))
        if "--env-file" in args:  # read it now: the runner deletes it once the run is over
            path = args[args.index("--env-file") + 1]
            self.env_file = (path, open(path).read(), os.stat(path).st_mode & 0o777)
        if self.fail_on and args[:2] == self.fail_on.split():
            return CliResult(1, b"", b"daemon said no")
        if args[0] == "start":
            self.start_kwargs = {"timeout": timeout, "stdout_limit": stdout_limit}
            if isinstance(self.start, Exception):
                raise self.start
            return self.start
        return CliResult(0, b"", b"")

    def find(self, *prefix: str) -> list[str]:
        return next(c for c in self.calls if c[: len(prefix)] == list(prefix))

    def cleaned_up(self) -> bool:
        return self.calls[-3:] == [
            ["rm", "--force", "khq-run-run_abc"],
            ["rm", "--force", "khq-fwd-run_abc"],
            ["network", "rm", "khq-net-run_abc"],
        ]


def _runner(cli: FakeCli, addresses: list[str] | None = None) -> DockerRunner:
    return DockerRunner(
        MANIFEST, SETTINGS, cli=cli, resolver=lambda host, port: addresses or ["203.0.113.7"]
    )


def _value(args: list[str], flag: str) -> str:
    return args[args.index(flag) + 1]


def test_the_sandbox_is_built_in_order_and_torn_down():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    out = _runner(cli).run(_request())

    order = [c[:2] for c in cli.calls]
    assert order == [
        ["network", "create"],
        ["run", "--detach"],
        ["network", "connect"],
        ["create", "--name"],
        ["start", "--attach"],
        ["rm", "--force"],  # the adapter
        ["rm", "--force"],  # the forwarder
        ["network", "rm"],
    ]
    assert "--internal" in cli.find("network", "create")  # no route out of the run network
    assert cli.find("network", "connect") == [
        "network",
        "connect",
        "--alias",
        "target.test",  # the adapter's lookup of the target lands on the forwarder
        "khq-net-run_abc",
        "khq-fwd-run_abc",
    ]
    assert cli.start_kwargs == {"timeout": 600, "stdout_limit": 8 * 1024 * 1024}
    assert out["findings"] == [FINDING]
    [ev] = out["evidence"]
    assert ev["local_id"] == "report.jsonl" and ev["kind"] == "report"
    assert ev["object_key"] == "eng_1/run_abc/report.jsonl"
    assert ev["content"] == b'{"entry":1}\n' and ev["bytes"] == 12


def test_the_forwarder_relays_only_to_the_checked_address():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    _runner(cli).run(_request())
    fwd = cli.find("run", "--detach")
    assert _value(fwd, "--network") == "khandaq_default"
    assert fwd[fwd.index("--connect") + 1] == "203.0.113.7:443"
    assert _value(fwd, "--listen-port") == "443"
    assert _value(fwd, "--entrypoint") == "python3"
    assert _value(fwd, "--user") == "65534:65534" and "--read-only" in fwd
    assert _value(fwd, "--cap-drop") == "ALL"


def test_the_adapter_is_locked_down_and_gets_only_the_request():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    _runner(cli).run(_request())
    adapter = cli.find("create", "--name")
    assert _value(adapter, "--network") == "khq-net-run_abc"  # the internal network only
    assert adapter.count("--network") == 1
    assert "--read-only" in adapter and _value(adapter, "--cap-drop") == "ALL"
    assert _value(adapter, "--security-opt") == "no-new-privileges"
    assert _value(adapter, "--user") == "65534:65534"
    assert _value(adapter, "--memory") == "2g" and _value(adapter, "--cpus") == "1"
    assert _value(adapter, "--pids-limit") == "512"
    assert not any(a in ("-v", "--volume", "--mount", "--privileged") for a in adapter)
    # The request is not on any command line (visible in `ps`); it is in a private env file.
    assert not any("KHANDAQ_RUN_REQUEST" in a for c in cli.calls for a in c)
    path, content, mode = cli.env_file
    assert mode == 0o600 and not os.path.exists(path)
    key, value = content.rstrip("\n").split("=", 1)
    assert key == "KHANDAQ_RUN_REQUEST" and "\n" not in content.rstrip("\n")
    assert json.loads(value) == _request()
    assert adapter[-1] == MANIFEST.image


@pytest.mark.parametrize(
    "fail_on", ["network create", "run --detach", "network connect", "create --name"]
)
def test_a_failed_setup_step_still_tears_everything_down(fail_on):
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""), fail_on=fail_on)
    with pytest.raises(RunnerError, match="daemon said no"):
        _runner(cli).run(_request())
    assert cli.cleaned_up()
    assert not any(c[0] == "start" for c in cli.calls)


@pytest.mark.parametrize(
    "start",
    [
        RunnerError("adapter did not finish within 600s"),
        RunnerError("adapter output exceeded 8388608 bytes"),
        CliResult(3, b"", b"garak: connection refused"),
    ],
)
def test_a_failed_or_runaway_adapter_is_torn_down_and_reported(start):
    cli = FakeCli(start)
    with pytest.raises(RunnerError) as exc:
        _runner(cli).run(_request())
    assert cli.cleaned_up()
    if isinstance(start, CliResult):
        assert "exited with 3" in str(exc.value) and "connection refused" in str(exc.value)


@pytest.mark.parametrize(
    ("spec", "addresses", "reason"),
    [
        ({"base_url": "http://10.0.0.5:8000/v1"}, None, "IP-literal"),
        ({"host": "target.test"}, None, "needs the target's URL"),
        ({"base_url": "https://target.test/v1"}, ["127.0.0.1"], "forbidden address"),
        ({"base_url": "https://target.test/v1"}, ["169.254.169.254"], "forbidden address"),
        ({"base_url": "https://target.test/v1"}, ["203.0.113.7", "fe80::1"], "forbidden address"),
    ],
)
def test_unusable_or_forbidden_endpoints_launch_nothing(spec, addresses, reason):
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    with pytest.raises(RunnerError, match=reason):
        _runner(cli, addresses).run(_request(spec))
    assert cli.calls == []


def test_container_runs_are_refused_without_a_forwarder_image():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    runner = DockerRunner(MANIFEST, Settings(), cli=cli, resolver=lambda h, p: ["203.0.113.7"])
    with pytest.raises(RunnerError, match="KHANDAQ_FORWARDER_IMAGE"):
        runner.run(_request())
    assert cli.cleaned_up()


def _symlink(name: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = "/etc/passwd"
    return info


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (_tar({"../escape": b"x", "findings.jsonl": b""}), "unsafe name"),
        (_tar({"sub/dir.txt": b"x", "findings.jsonl": b""}), "unsafe name"),
        (_tar({"findings.jsonl": b""}, [_symlink("link")]), "not a regular file"),
        (b"not a tar archive at all" * 40, "not a tar archive"),
    ],
)
def test_untrustworthy_output_is_refused(data, reason):
    with pytest.raises(RunnerError, match=reason):
        read_output(data)


def test_output_without_findings_or_with_bad_lines_is_refused():
    cli = FakeCli(CliResult(0, _tar({"report.jsonl": b"{}"}), b""))
    with pytest.raises(RunnerError, match="no findings.jsonl"):
        _runner(cli).run(_request())
    cli = FakeCli(CliResult(0, _tar({"findings.jsonl": b"[1, 2]\n"}), b""))
    with pytest.raises(RunnerError, match="not an object"):
        _runner(cli).run(_request())


def test_evidence_hashes_are_computed_not_trusted():
    content = b"transcript"
    cli = FakeCli(CliResult(0, _tar({"findings.jsonl": b"", "t.txt": content}), b""))
    [ev] = _runner(cli).run(_request())["evidence"]
    import hashlib

    assert ev["sha256"] == "sha256:" + hashlib.sha256(content).hexdigest()


@pytest.mark.parametrize("raw", ["127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0"])
def test_forbidden_addresses(raw):
    with pytest.raises(RunnerError):
        check_address(raw)


def test_private_addresses_are_allowed_for_self_hosted_targets():
    assert check_address("172.18.0.5") == "172.18.0.5"


def test_an_oversized_request_is_refused_before_anything_is_created():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    request = _request()
    request["params"] = {"notes": "x" * 70_000}
    with pytest.raises(RunnerError, match="exceeds"):
        _runner(cli).run(request)
    assert cli.calls == []


# --- target credentials (spec 028) ---------------------------------

KEY = "synthetic/runner+key=for:tests-0123456789"  # synthetic; every encodable character
ACCEPTING = AdapterManifest(
    name="garak",
    version="0.17.0",
    phases=["03-scanning"],
    severity_table={"high": "high"},
    image="ghcr.io/sira-labs/khandaq-adapter-garak:0.17.0",
    resources={"cpu": "1", "memory": "2Gi"},
    accepts_credential=True,
)


def _keyed_runner(cli: FakeCli) -> DockerRunner:
    return DockerRunner(ACCEPTING, SETTINGS, cli=cli, resolver=lambda host, port: ["203.0.113.7"])


def test_the_credential_is_only_in_the_env_file_never_in_any_docker_argument():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))

    _keyed_runner(cli).run(_request(), credential=KEY)

    path, content, mode = cli.env_file
    request_line, credential_line = content.splitlines()
    assert mode == 0o600
    assert credential_line == f"KHANDAQ_TARGET_CREDENTIAL={KEY}"
    assert request_line.startswith("KHANDAQ_RUN_REQUEST=") and KEY not in request_line
    assert all(KEY not in arg for call in cli.calls for arg in call)
    assert not os.path.exists(path)

    # Without a credential the file is exactly what it was before spec 028: one line.
    plain = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    _keyed_runner(plain).run(_request())
    assert (
        plain.env_file[1].count("\n") == 1 and "KHANDAQ_TARGET_CREDENTIAL" not in plain.env_file[1]
    )


@pytest.mark.parametrize(
    "start", [CliResult(2, b"", b"boom"), RunnerError("adapter did not finish within 600s")]
)
def test_the_env_file_is_removed_even_when_the_run_fails(start):
    cli = FakeCli(start)
    with pytest.raises(RunnerError):
        _keyed_runner(cli).run(_request(), credential=KEY)
    assert not os.path.exists(cli.env_file[0]) and cli.cleaned_up()


def test_a_credential_is_never_handed_to_an_adapter_that_does_not_accept_one():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    with pytest.raises(RunnerError) as exc:
        _runner(cli).run(_request(), credential=KEY)  # MANIFEST declares no accepts_credential
    assert "does not accept a credential" in str(exc.value) and KEY not in str(exc.value)
    assert cli.calls == []  # nothing was created, and no env file was written


def test_echoed_credentials_are_redacted_from_findings_and_evidence_before_hashing():
    from urllib.parse import quote

    finding = {**FINDING, "title": f"the target replayed {KEY}"}
    report = f'{{"output":"key={KEY}"}}\n'.encode()
    hitlog = f'{{"url":"?k={quote(KEY, safe="")}"}}\n'.encode()
    output = _tar(
        {
            "findings.jsonl": (json.dumps(finding) + "\n").encode(),
            "report.jsonl": report,
            "hitlog.jsonl": hitlog,
            "clean.log": b"nothing to see\n",
        }
    )
    cli = FakeCli(CliResult(0, output, f"garak said {KEY}".encode()))

    result = _keyed_runner(cli).run(_request(), credential=KEY)

    marker = b"[REDACTED:target-credential]"
    by_name = {e["local_id"]: e for e in result["evidence"]}
    assert by_name["report.jsonl"]["content"] == b'{"output":"key=' + marker + b'"}\n'
    assert by_name["hitlog.jsonl"]["content"] == b'{"url":"?k=' + marker + b'"}\n'
    assert by_name["clean.log"]["content"] == b"nothing to see\n"
    assert {name: e["redacted"] for name, e in by_name.items()} == {
        "report.jsonl": True,
        "hitlog.jsonl": True,
        "clean.log": False,
    }
    for e in result["evidence"]:  # the hash and size are those of the bytes that will be stored
        assert e["sha256"] == "sha256:" + hashlib.sha256(e["content"]).hexdigest()
        assert e["bytes"] == len(e["content"])
    assert by_name["report.jsonl"]["sha256"] != "sha256:" + hashlib.sha256(report).hexdigest()
    [found] = result["findings"]
    assert found["title"] == "the target replayed [REDACTED:target-credential]"
    assert KEY not in json.dumps(result["findings"])

    # The same output without a credential is untouched and unmarked.
    untouched = _keyed_runner(FakeCli(CliResult(0, output, b""))).run(_request())
    assert all(e["redacted"] is False for e in untouched["evidence"])


def test_stderr_and_error_text_are_redacted_before_they_are_recorded():
    # The key sits across the point where the 2000-character tail is cut: cutting first would
    # leave half a key that no longer matches.
    stderr = ("x" * 100 + KEY + "y" * (2000 - len(KEY) // 2)).encode()
    with pytest.raises(RunnerError) as exc:
        _keyed_runner(FakeCli(CliResult(2, b"", stderr))).run(_request(), credential=KEY)
    message = str(exc.value)
    assert KEY not in message and KEY[len(KEY) // 2 :] not in message
    assert exc.value.__cause__ is None and exc.value.__suppress_context__  # no chained original

    # A setup step whose daemon error repeats the env file is redacted too.
    class Leaky(FakeCli):
        def __call__(self, args, *, timeout=None, stdout_limit=None):
            if args[0] == "create":
                return CliResult(1, b"", f"invalid env file line: {KEY}".encode())
            return super().__call__(args, timeout=timeout, stdout_limit=stdout_limit)

    with pytest.raises(RunnerError) as exc:
        _keyed_runner(Leaky(CliResult(0, GOOD_OUTPUT, b""))).run(_request(), credential=KEY)
    assert "[REDACTED:target-credential]" in str(exc.value) and KEY not in str(exc.value)


def _leaky(rm_fails: bool) -> FakeCli:
    # The key straddles the 2000-character cut of a daemon error.
    daemon = ("x" * 50 + KEY + "y" * (2000 - len(KEY) // 2)).encode()

    class Leaky(FakeCli):
        def __call__(self, args, *, timeout=None, stdout_limit=None):
            if args[0] == "create":
                return CliResult(1, b"", daemon)
            if args[0] == "rm" and rm_fails:
                return CliResult(1, b"", f"cannot remove: env {KEY}".encode())
            return super().__call__(args, timeout=timeout, stdout_limit=stdout_limit)

    return Leaky(CliResult(0, GOOD_OUTPUT, b""))


def test_a_setup_error_is_redacted_before_it_is_cut(caplog):
    with caplog.at_level("DEBUG"), pytest.raises(RunnerError) as exc:
        _keyed_runner(_leaky(rm_fails=False)).run(_request(), credential=KEY)
    message = str(exc.value)
    assert "could not create the adapter" in message
    assert KEY not in message and KEY[len(KEY) // 2 :] not in message
    assert KEY not in caplog.text


def test_a_failed_removal_is_reported_as_leftovers_and_its_logs_are_redacted(caplog):
    with caplog.at_level("DEBUG"), pytest.raises(LeftoversError) as exc:
        _keyed_runner(_leaky(rm_fails=True)).run(_request(), credential=KEY)
    # The setup error, which held the key, is not carried along.
    assert KEY not in str(exc.value) and exc.value.__cause__ is None
    assert KEY not in caplog.text and "[REDACTED:target-credential]" in caplog.text
    # A container that could not be removed still holds the key: that is an error, not a warning.
    assert any(r.levelname == "ERROR" and "removing" in r.message for r in caplog.records)


@pytest.mark.parametrize(
    "start",
    [
        RunnerError("adapter did not finish within 600s"),  # a timeout: the adapter may live on
        CliResult(3, b"", b"garak: connection refused"),
        CliResult(0, GOOD_OUTPUT, b""),  # even a run that went well
    ],
)
@pytest.mark.parametrize("stuck", ["khq-run-run_abc", "khq-fwd-run_abc", "khq-net-run_abc"])
def test_a_run_whose_containers_cannot_be_removed_ends_in_leftovers(start, stuck):
    """Whatever the run's own outcome: while something of it is left, its forwarder may still
    relay, and the caller must not record the run as ended (spec 032)."""

    removal = {
        "khq-run-run_abc": ["rm", "--force", "khq-run-run_abc"],
        "khq-fwd-run_abc": ["rm", "--force", "khq-fwd-run_abc"],
        "khq-net-run_abc": ["network", "rm", "khq-net-run_abc"],
    }[stuck]

    class Stuck(FakeCli):
        def __call__(self, args, *, timeout=None, stdout_limit=None):
            # Only the removal fails: `network create` and `network connect` end in the same
            # names, and failing those would end the run before the scripted outcome.
            if list(args) == removal:
                self.calls.append(list(args))
                return CliResult(1, b"", b"permission denied")
            return super().__call__(args, timeout=timeout, stdout_limit=stdout_limit)

    cli = Stuck(start)
    with pytest.raises(LeftoversError, match="could not be removed"):
        _runner(cli).run(_request())
    assert cli.cleaned_up()  # all three removals were still tried
    started = cli.calls.index(["start", "--attach", "khq-run-run_abc"])
    assert started == len(cli.calls) - 4  # the adapter ran, and only then the removals


def test_the_time_a_run_takes_outside_its_adapter_is_what_recovery_allows_for():
    """Stale-run recovery adds OVERHEAD_SECONDS to the adapter timeout. If a Docker call is added
    or its limit raised without that constant, recovery could take a live run for a lost one and
    remove its containers."""

    class Timed(FakeCli):
        def __init__(self) -> None:
            super().__init__(CliResult(0, GOOD_OUTPUT, b""))
            self.limits: list[tuple[str, float]] = []

        def __call__(self, args, *, timeout=None, stdout_limit=None):
            self.limits.append((args[0], timeout))
            return super().__call__(args, timeout=timeout, stdout_limit=stdout_limit)

    cli = Timed()
    runner = _runner(cli)
    runner.run(_request())
    assert all(limit is not None for _, limit in cli.limits)  # nothing may wait for ever
    around = sum(limit for what, limit in cli.limits if what != "start")
    assert around + RESOLVE_SECONDS == OVERHEAD_SECONDS == 690
    assert runner.resolve_seconds == RESOLVE_SECONDS
    assert dict(cli.limits)["start"] == runner.settings.adapter_timeout_seconds


def test_a_resolver_that_does_not_answer_fails_the_run_before_anything_starts():
    """``getaddrinfo`` has no deadline of its own. A run that hung there would outlive the
    cutoff recovery works with, and start its containers after it was recorded as failed."""
    import threading

    release = threading.Event()

    def hangs(host: str, port: int) -> list[str]:
        release.wait(10)
        return ["203.0.113.7"]

    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    runner = DockerRunner(MANIFEST, SETTINGS, cli=cli, resolver=hangs)
    runner.resolve_seconds = 0.05
    try:
        with pytest.raises(RunnerError, match="took longer than"):
            runner.run(_request())
    finally:
        release.set()
    assert cli.calls == []  # no network, no forwarder, no adapter


def test_lookups_that_never_return_are_bounded():
    """Each timed-out lookup keeps its thread until the resolver comes back. Beyond the bound a
    run fails without starting another, and a returned lookup frees its place."""
    import threading

    from khandaq.adapters import docker

    def lookups_ended() -> None:
        for thread in threading.enumerate():
            if thread.name == "khq-resolve":
                thread.join(5)

    lookups_ended()  # an earlier test's lookup may still be on its way out
    release, asked = threading.Event(), []

    def entered(count: int) -> bool:
        """Whether ``count`` lookups have reached the resolver, within a deadline: a lookup
        holds its place before its thread gets as far as the resolver."""
        import time

        deadline = time.monotonic() + 5
        while len(asked) < count and time.monotonic() < deadline:
            time.sleep(0.005)
        return len(asked) == count

    def hangs(host: str, port: int) -> list[str]:
        asked.append(host)
        release.wait(10)
        return ["203.0.113.7"]

    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    runner = DockerRunner(MANIFEST, SETTINGS, cli=cli, resolver=hangs)
    runner.resolve_seconds = 0.02
    try:
        for _ in range(docker.RESOLVER_SLOTS):
            with pytest.raises(RunnerError, match="took longer than"):
                runner.run(_request())
        assert entered(docker.RESOLVER_SLOTS)
        with pytest.raises(RunnerError, match="have not returned"):
            runner.run(_request())
        assert len(asked) == docker.RESOLVER_SLOTS  # the refused one asked no resolver
    finally:
        release.set()
    lookups_ended()
    # Every place is free again, not just one: a second full group gets in, and one more does not.
    release, before = threading.Event(), len(asked)
    try:
        for _ in range(docker.RESOLVER_SLOTS):
            with pytest.raises(RunnerError, match="took longer than"):
                runner.run(_request())
        assert entered(before + docker.RESOLVER_SLOTS)
        with pytest.raises(RunnerError, match="have not returned"):
            runner.run(_request())
        assert len(asked) - before == docker.RESOLVER_SLOTS
    finally:
        release.set()
    lookups_ended()
    runner.resolver = lambda host, port: ["203.0.113.7"]
    runner.resolve_seconds = 5
    runner.run(_request())
    assert cli.calls != []


def test_a_resolver_error_still_reaches_the_caller():
    def fails(host: str, port: int) -> list[str]:
        raise RunnerError("cannot resolve target host 'gw.acme.test': no such name")

    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    runner = DockerRunner(MANIFEST, SETTINGS, cli=cli, resolver=fails)
    with pytest.raises(RunnerError, match="no such name"):
        runner.run(_request())
    assert cli.calls == []


@pytest.mark.parametrize("rm_fails", [True, False])
def test_the_containers_are_removed_even_if_the_env_file_cannot_be_deleted(monkeypatch, rm_fails):
    """After a timeout the adapter may live on. A failure to delete the env file must not skip
    the removal, nor hide that the removal failed."""
    from khandaq.adapters import docker

    class Cli(FakeCli):
        def __call__(self, args, *, timeout=None, stdout_limit=None):
            if args[0] == "rm" and rm_fails:
                self.calls.append(list(args))
                return CliResult(1, b"", b"permission denied")
            return super().__call__(args, timeout=timeout, stdout_limit=stdout_limit)

    real_unlink = os.unlink

    def unlink(path):
        if "khq-env-" not in os.path.basename(path):
            return real_unlink(path)  # only the runner's env file: `tempfile` unlinks its probes
        real_unlink(path)  # the file does go; the call still reports an error
        raise OSError("read-only file system")

    monkeypatch.setattr(docker.os, "unlink", unlink)
    cli = Cli(RunnerError("adapter did not finish within 600s"))
    with pytest.raises(LeftoversError if rm_fails else OSError):
        _runner(cli).run(_request())
    assert cli.cleaned_up()  # all three removals were tried


def test_a_run_that_never_reached_docker_leaves_nothing_to_remove(monkeypatch):
    """The env file could not be written, so no command of the run was handed to Docker. Even
    with a daemon that cannot remove anything, that is an ordinary failure: nothing of the run
    can be there, and the engagement's next paced run must not be held back for it."""
    from khandaq.adapters import docker

    class Cli(FakeCli):
        def __call__(self, args, *, timeout=None, stdout_limit=None):
            self.calls.append(list(args))
            return CliResult(1, b"", b"cannot connect to the Docker daemon")

    def no_space(fd, mode):
        os.close(fd)
        raise OSError("no space left on device")

    monkeypatch.setattr(docker.os, "fdopen", no_space)
    cli = Cli(CliResult(0, GOOD_OUTPUT, b""))
    with pytest.raises(OSError, match="no space left"):
        _runner(cli).run(_request())
    assert cli.calls == []  # nothing was started, so nothing is asked of the daemon


# --- pacing (spec 032) ----------------------------------------------------------------------------

PACED = dataclasses.replace(MANIFEST, forwarder_paced=True)


def _paced_request(rate: object) -> dict:
    request = _request()
    request["params"] = {"rate_per_minute": rate}
    return request


def _forwarder(manifest: AdapterManifest, request: dict) -> list[str]:
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    DockerRunner(manifest, SETTINGS, cli=cli, resolver=lambda host, port: ["203.0.113.7"]).run(
        request
    )
    return cli.find("run", "--detach")


@pytest.mark.parametrize(("rate", "flag"), [(60, "60.0"), (0.5, "0.5")])
def test_forwarder_is_paced_for_a_paced_adapter(rate, flag):
    fwd = _forwarder(PACED, _paced_request(rate))
    assert _value(fwd, "--pace-per-minute") == flag
    assert fwd[fwd.index("--connect") + 1] == "203.0.113.7:443"  # still the one checked address


def test_forwarder_is_not_paced_without_a_rate_or_flag():
    assert "--pace-per-minute" not in _forwarder(PACED, _request())
    assert "--pace-per-minute" not in _forwarder(MANIFEST, _paced_request(60))


@pytest.mark.parametrize(
    "rate",
    [0, -1, "60", True, float("inf"), 10**400, 10**5000, 60001, [60]],
    # Named: an integer of 5000 digits cannot even be turned into text for a test id.
    ids=["zero", "negative", "text", "bool", "inf", "1e400", "1e5000", "above-max", "list"],
)
def test_unusable_pace_refuses_the_run(rate):
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    runner = DockerRunner(PACED, SETTINGS, cli=cli, resolver=lambda host, port: ["203.0.113.7"])
    with pytest.raises(RunnerError, match="cannot be paced"):
        runner.run(_paced_request(rate))
    assert cli.calls == []  # nothing started, and nothing fell back to an unpaced forwarder


# --- leftovers of a lost run (spec 032) -----------------------------------------------------------


class ScriptedCli:
    """Answers each removal by the name of the object it removes."""

    def __init__(self, **answers: CliResult | Exception) -> None:
        self.answers = answers
        self.calls: list[list[str]] = []

    def __call__(self, args, *, timeout=None, stdout_limit=None):
        self.calls.append(list(args))
        answer = self.answers.get(args[-1].split("-")[1], OK)
        if isinstance(answer, Exception):
            raise answer
        return answer


OK = CliResult(0, b"", b"")
ABSENT_CONTAINER = CliResult(
    1, b"", b"Error response from daemon: No such container: khq-run-run_abc"
)
ABSENT_FORWARDER = CliResult(
    1, b"", b"Error response from daemon: No such container: khq-fwd-run_abc"
)
ABSENT_NETWORK = CliResult(1, b"", b"Error response from daemon: network khq-net-run_abc not found")
REMOVALS = [
    ["rm", "--force", "khq-run-run_abc"],
    ["rm", "--force", "khq-fwd-run_abc"],
    ["network", "rm", "khq-net-run_abc"],
]


def test_a_setup_command_that_did_not_return_leaves_the_run_unsettled():
    """Starting the forwarder is cut off at its time limit. The CLI was killed; the daemon may
    still create the container. A removal right after finds nothing, and that is no proof: the
    run is reported as having leftovers (it stays `running`) and recovery removes what is there
    later. A command that returned an error is different: what it did not create is not there."""

    def absent(name: str) -> CliResult:
        kind = "network {} not found" if name.startswith("khq-net") else "No such container: {}"
        return CliResult(1, b"", ("Error response from daemon: " + kind.format(name)).encode())

    class CutOff(FakeCli):
        def __call__(self, args, *, timeout=None, stdout_limit=None):
            self.calls.append(list(args))
            if args[0] == "run":
                raise RunnerError("adapter did not finish within 120s")
            if args[0] == "rm" or args[:2] == ["network", "rm"]:
                return absent(args[-1])  # nothing there (yet)
            return CliResult(0, b"", b"")

    cli = CutOff(CliResult(0, GOOD_OUTPUT, b""))
    with pytest.raises(LeftoversError, match="did not return in time"):
        _runner(cli).run(_request())
    assert ["rm", "--force", "khq-fwd-run_abc"] in cli.calls  # the removal was still tried

    # An error on the way out (the env file cannot be deleted) does not turn it back into an
    # ordinary failure: the setup is still unsettled, and the removal is still tried.
    from khandaq.adapters import docker

    def unlink_fails(path):
        os.remove(path)
        if "khq-env-" in os.path.basename(path):  # only the runner's env file
            raise OSError("read-only file system")

    cli = CutOff(CliResult(0, GOOD_OUTPUT, b""))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(docker.os, "unlink", unlink_fails)
        with pytest.raises(LeftoversError, match="did not return in time"):
            _runner(cli).run(_request())
    assert ["rm", "--force", "khq-fwd-run_abc"] in cli.calls

    class Refused(CutOff):
        def __call__(self, args, *, timeout=None, stdout_limit=None):
            if args[0] == "run":
                self.calls.append(list(args))
                return CliResult(125, b"", b"docker: invalid reference format")
            return super().__call__(args, timeout=timeout, stdout_limit=stdout_limit)

    with pytest.raises(RunnerError, match="could not start the forwarder") as exc:
        _runner(Refused(CliResult(0, GOOD_OUTPUT, b""))).run(_request())
    assert not isinstance(exc.value, LeftoversError)


def test_a_credential_that_is_a_word_of_the_daemons_answer_does_not_hide_a_removal():
    """ "No such container: khq-fwd-…" is the daemon saying the object is gone. It is judged as
    the daemon said it; only the log is redacted. A credential like `container` would otherwise
    be cut out of the answer, and a clean run would be reported as having leftovers."""
    from khandaq.adapters import docker

    class Gone(FakeCli):
        def __call__(self, args, *, timeout=None, stdout_limit=None):
            self.calls.append(list(args))
            kind = "network {} not found" if args[0] == "network" else "No such container: {}"
            message = "Error response from daemon: " + kind.format(args[-1])
            return CliResult(1, b"", message.encode())

    assert docker._remove(Gone(CliResult(0, b"", b"")), "run_abc", "container") is True
    assert docker._remove(Gone(CliResult(0, b"", b"")), "run_abc", "not found") is True


def test_the_daemon_is_identified_by_its_own_id():
    from khandaq.adapters.docker import daemon_id

    class Info:
        def __init__(self, answer):
            self.answer, self.calls = answer, []

        def __call__(self, args, *, timeout=None, stdout_limit=None):
            self.calls.append(list(args))
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

    cli = Info(CliResult(0, b"7TRN:WDCD:3YNW\n", b""))
    assert daemon_id(cli) == "7TRN:WDCD:3YNW"
    assert cli.calls == [["info", "--format", "{{.ID}}"]]
    for answer in (
        CliResult(1, b"", b"Cannot connect to the Docker daemon"),
        CliResult(0, b"\n", b""),  # a daemon that names none is not identified
        CliResult(0, b"two words\n", b""),
        FileNotFoundError("docker"),
        RunnerError("adapter did not finish within 120s"),
    ):
        with pytest.raises(RunnerError):
            daemon_id(Info(answer))


def test_leftovers_of_a_lost_run_are_removed():
    cli = ScriptedCli()
    assert remove_run_leftovers("run_abc", cli) is True
    assert cli.calls == REMOVALS  # one object per call


def test_leftovers_that_are_already_gone_count_as_removed():
    cli = ScriptedCli(run=ABSENT_CONTAINER, fwd=ABSENT_FORWARDER, net=ABSENT_NETWORK)
    assert remove_run_leftovers("run_abc", cli) is True


@pytest.mark.parametrize(
    "answers",
    [
        {"run": CliResult(1, b"", b"permission denied")},
        {"fwd": CliResult(1, b"", b"permission denied")},
        {"net": CliResult(1, b"", b"network has active endpoints")},
        {"run": RunnerError("adapter did not finish within 60s")},
        {"run": FileNotFoundError("docker"), "fwd": FileNotFoundError("docker")},
        # The adapter is gone, the forwarder cannot be removed: the absence must not hide it.
        {"run": ABSENT_CONTAINER, "fwd": CliResult(1, b"", b"cannot remove: permission denied")},
        {"run": ABSENT_CONTAINER, "fwd": ABSENT_FORWARDER, "net": CliResult(1, b"", b"in use")},
        # Failures that say "not found" without the daemon saying the object is gone: a Docker
        # context that does not exist never reached a daemon, and another object's absence says
        # nothing about this one.
        {"run": CliResult(1, b"", b'context "staging" not found')},
        {"net": CliResult(1, b"", b"docker: 'network' command not found")},
        {"fwd": ABSENT_CONTAINER},
        {"net": CliResult(1, b"", b"Error response from daemon: network khq-net-other not found")},
    ],
)
def test_leftovers_that_cannot_be_removed_are_reported(answers):
    cli = ScriptedCli(**answers)
    assert remove_run_leftovers("run_abc", cli) is False
    assert cli.calls == REMOVALS  # every object is still tried after a failure


# --- offline runs (spec 035) ----------------------------------------------------------------------

OFFLINE = AdapterManifest(
    name="art",
    version="1.20.1",
    phases=["05-adversarial-ml"],
    severity_table={"high": "high"},
    image="ghcr.io/sira-labs/khandaq-adapter-art:1.20.1",
    resources={"cpu": "2", "memory": "4Gi"},
    paces_requests=True,
    offline=True,
    inputs=("model", "dataset"),
)
INPUTS = {"model": b"synthetic model bytes", "dataset": b"synthetic,rows\n"}


class OfflineCli(FakeCli):
    """FakeCli that also records what a call was given on standard input."""

    def __init__(self, start: CliResult | Exception, rm_fails: bool = False) -> None:
        super().__init__(start)
        self.stdin: dict[str, bytes | None] = {}
        self.rm_fails = rm_fails

    def __call__(self, args, *, timeout=None, stdout_limit=None, stdin=None):
        self.stdin[args[0]] = stdin
        if args[0] == "rm" and self.rm_fails:
            self.calls.append(list(args))
            return CliResult(1, b"", b"permission denied")
        return super().__call__(args, timeout=timeout, stdout_limit=stdout_limit)


def _offline_request() -> dict:
    return {
        "run_id": "run_abc",
        "engagement_id": "eng_1",
        "target": {"type": "model_artifact", "spec": {"digest": "sha256:" + "ab" * 32}},
        "params": {"dataset_target_id": "tgt_data"},
        "inputs": {"model": {"bytes": 21}, "dataset": {"bytes": 15}},
    }


def test_an_offline_run_has_no_network_and_takes_its_inputs_on_stdin():
    cli = OfflineCli(CliResult(0, GOOD_OUTPUT, b""))
    result = DockerRunner(OFFLINE, SETTINGS, cli=cli).run(_offline_request(), inputs=INPUTS)
    assert result["findings"]

    # One container and nothing else: no per-run network, no forwarder, no target resolution.
    assert [c[0] for c in cli.calls] == ["create", "start", "rm"]
    assert not any(c[0] == "network" or c[0] == "run" for c in cli.calls)
    create = cli.find("create")
    assert _value(create, "--network") == "none"
    assert "--interactive" in create and "--read-only" in create
    assert _value(create, "--user") == "65534:65534" and _value(create, "--cap-drop") == "ALL"
    assert _value(create, "--memory") == "4g" and _value(create, "--cpus") == "2"
    assert not any(arg in ("-v", "--volume", "--mount") for arg in create)
    assert create[-1] == OFFLINE.image
    assert cli.find("start") == ["start", "--attach", "--interactive", "khq-run-run_abc"]
    assert cli.start_kwargs["timeout"] == SETTINGS.adapter_timeout_seconds

    # The hand-over: one tar with exactly the two inputs, on the start call only.
    assert cli.stdin["create"] is None and cli.stdin["rm"] is None
    with tarfile.open(fileobj=io.BytesIO(cli.stdin["start"]), mode="r:") as tar:
        members = {m.name: (tar.extractfile(m).read(), m.isfile(), m.mode) for m in tar}
    assert members == {
        "dataset": (INPUTS["dataset"], True, 0o444),
        "model": (INPUTS["model"], True, 0o444),
    }
    # The request reaches the adapter through the env file, without the bytes.
    assert cli.env_file[1].startswith("KHANDAQ_RUN_REQUEST=")
    assert "synthetic model bytes" not in cli.env_file[1]
    assert not os.path.exists(cli.env_file[0])


@pytest.mark.parametrize(
    "start",
    [
        RunnerError("adapter did not finish within 600s"),
        CliResult(2, b"", b"art adapter: the model is not a skops file: BadZipFile"),
        CliResult(0, GOOD_OUTPUT, b""),
    ],
)
def test_an_offline_run_is_cleaned_up_whatever_happened(start):
    cli = OfflineCli(start)
    runner = DockerRunner(OFFLINE, SETTINGS, cli=cli)
    if isinstance(start, CliResult) and start.returncode == 0:
        runner.run(_offline_request(), inputs=INPUTS)
    else:
        with pytest.raises(RunnerError) as exc:
            runner.run(_offline_request(), inputs=INPUTS)
        if isinstance(start, CliResult):
            assert "not a skops file" in str(exc.value)
    assert cli.calls[-1] == ["rm", "--force", "khq-run-run_abc"]
    assert not os.path.exists(cli.env_file[0])


def test_an_offline_container_that_cannot_be_created_or_removed():
    # Not created: the run fails, and the removal is still attempted (a half-made container).
    cli = OfflineCli(CliResult(0, GOOD_OUTPUT, b""))
    cli.fail_on = "create --name"
    with pytest.raises(RunnerError, match="could not create the adapter"):
        DockerRunner(OFFLINE, SETTINGS, cli=cli).run(_offline_request(), inputs=INPUTS)
    assert [c[0] for c in cli.calls] == ["create", "rm"]
    assert not os.path.exists(cli.env_file[0])

    # Not removed: an offline container relays nothing and holds no credential, so the run's
    # result stands; the failure is logged.
    cli = OfflineCli(CliResult(0, GOOD_OUTPUT, b""), rm_fails=True)
    result = DockerRunner(OFFLINE, SETTINGS, cli=cli).run(_offline_request(), inputs=INPUTS)
    assert result["findings"] and cli.calls[-1] == ["rm", "--force", "khq-run-run_abc"]


def test_the_real_cli_feeds_standard_input_without_a_file_on_disk(tmp_path, monkeypatch):
    """``SubprocessDockerCli`` with a stand-in binary: what it is given reaches the process's
    standard input whole, a process without input reads none, and the input is not written to
    the temporary directory."""
    from khandaq.adapters import docker

    monkeypatch.setattr(docker.tempfile, "tempdir", str(tmp_path))
    payload = os.urandom(3 * 1024 * 1024)
    cli = docker.SubprocessDockerCli(binary="cat", poll_seconds=0.01)
    assert cli([], timeout=30, stdin=payload).stdout == payload
    assert cli([], timeout=30).stdout == b""  # no input: standard input is empty, not inherited
    assert list(tmp_path.iterdir()) == []  # only unnamed files were ever there
    if hasattr(os, "memfd_create"):
        with docker._memory_file() as source:  # and the input's file is not a file on a disk
            assert os.readlink(f"/proc/self/fd/{source.fileno()}").startswith("/memfd:")


def test_an_offline_adapter_without_inputs_is_refused():
    from khandaq.adapters import docker

    cli = OfflineCli(CliResult(0, GOOD_OUTPUT, b""))
    runner = DockerRunner(OFFLINE, SETTINGS, cli=cli)
    with pytest.raises(RunnerError, match="got no inputs"):
        runner.run(_offline_request())
    with pytest.raises(RunnerError, match="does not accept a credential"):
        runner.run(_offline_request(), credential="synthetic-key-0123456789", inputs=INPUTS)
    # Exactly the contents its manifest declares (spec 037): not one more, less or other.
    for wrong in ({"../model": b"x"}, {"model": b"x"}, {**INPUTS, "extra": b"x"}):
        with pytest.raises(RunnerError, match="is handed"):
            runner.run(_offline_request(), inputs=wrong)
    with pytest.raises(RunnerError, match="unsafe name"):
        docker.inputs_tar({"../model": b"x"})  # and the tar itself takes no such name
    one = dataclasses.replace(OFFLINE, name="modelscan", inputs=("model",))
    with pytest.raises(RunnerError, match="is handed"):
        DockerRunner(one, SETTINGS, cli=cli).run(_offline_request(), inputs=INPUTS)
    # And a network adapter takes none: nothing is started for either mistake.
    with pytest.raises(RunnerError, match="takes no inputs"):
        _runner(cli).run(_request(), inputs=INPUTS)
    assert cli.calls == []


def test_a_one_input_offline_run_hands_over_the_model_only():
    """Spec 037: an adapter that declares the model as its only input gets a tar with that one
    member, in the same container without network."""
    one = dataclasses.replace(OFFLINE, name="modelscan", inputs=("model",))
    cli = OfflineCli(CliResult(0, GOOD_OUTPUT, b""))
    model = {"model": INPUTS["model"]}
    result = DockerRunner(one, SETTINGS, cli=cli).run(_offline_request(), inputs=model)
    assert result["findings"]
    assert [c[0] for c in cli.calls] == ["create", "start", "rm"]
    assert _value(cli.find("create"), "--network") == "none"
    with tarfile.open(fileobj=io.BytesIO(cli.stdin["start"]), mode="r:") as tar:
        members = {m.name: (tar.extractfile(m).read(), m.isfile(), m.mode) for m in tar}
    assert members == {"model": (INPUTS["model"], True, 0o444)}


# --- digest-pinned adapter images (spec 058) ------------------------------------------------------

DIGEST_GARAK = "sha256:" + "ab" * 32
DIGEST_ART = "sha256:" + "cd" * 32
PINNED_GARAK = "ghcr.io/sira-labs/khandaq-adapter-garak@" + DIGEST_GARAK


def _digest_runner(cli, manifest=None, digests: str = "garak=" + DIGEST_GARAK) -> DockerRunner:
    settings = SETTINGS.model_copy(update={"adapter_digests": digests})
    return DockerRunner(
        manifest or MANIFEST,
        settings,
        cli=cli,
        resolver=lambda host, port: ["203.0.113.7"],
    )


def test_the_pinned_digest_is_the_image_docker_creates():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    _digest_runner(cli).run(_request())
    create = cli.find("create", "--name")
    assert create[-1] == PINNED_GARAK
    assert ":0.17.0" not in create[-1]


def test_an_offline_run_uses_the_pinned_digest():
    cli = OfflineCli(CliResult(0, GOOD_OUTPUT, b""))
    settings = SETTINGS.model_copy(update={"adapter_digests": "art=" + DIGEST_ART})
    DockerRunner(OFFLINE, settings, cli=cli).run(_offline_request(), inputs=INPUTS)
    assert cli.find("create")[-1] == "ghcr.io/sira-labs/khandaq-adapter-art@" + DIGEST_ART


def test_the_env_pin_wins_over_the_manifest_pin():
    manifest = dataclasses.replace(MANIFEST, image_digest="sha256:" + "11" * 32)
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    _digest_runner(cli, manifest=manifest).run(_request())
    assert cli.find("create", "--name")[-1] == PINNED_GARAK


def test_the_manifest_pin_is_used_without_an_env_pin():
    manifest = dataclasses.replace(MANIFEST, image_digest=DIGEST_GARAK)
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    _digest_runner(cli, manifest=manifest, digests="").run(_request())
    assert cli.find("create", "--name")[-1] == PINNED_GARAK


def test_an_unpinned_adapter_keeps_its_tag_reference():
    cli = FakeCli(CliResult(0, GOOD_OUTPUT, b""))
    _digest_runner(cli, digests="mcp-scanner=" + DIGEST_ART).run(_request())
    assert cli.find("create", "--name")[-1] == MANIFEST.image


def test_image_reference_pins_a_tag_and_keeps_an_image_without_a_tag():
    from khandaq.adapters.docker import image_reference

    assert (
        image_reference("ghcr.io/sira-labs/khandaq-adapter-garak:0.17.0", DIGEST_GARAK)
        == PINNED_GARAK
    )
    assert image_reference("ghcr.io/sira-labs/khandaq-adapter-garak", DIGEST_GARAK) == PINNED_GARAK
    assert image_reference("localhost:5000/khandaq/adapter:1.0", DIGEST_GARAK) == (
        "localhost:5000/khandaq/adapter@" + DIGEST_GARAK
    )
    assert image_reference(PINNED_GARAK, None) == PINNED_GARAK
    assert image_reference(PINNED_GARAK, DIGEST_ART) == PINNED_GARAK  # already a digest
    assert image_reference(MANIFEST.image, None) == MANIFEST.image
