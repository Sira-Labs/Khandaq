# Spec 032 — A pacing forwarder lets capped engagements run garak

Sprint 8, story S8-1. Depends on: 002 (scope lock, `roe.max_requests_per_minute`), 012 (adapter
execution, egress forwarder), 027 (garak in the sandbox, `paces_requests`). Packages: `api/`,
`adapters/garak/`, `web/`, `docs/`.

## Goal

Since spec 027 an engagement whose rules of engagement cap the request rate refuses garak: garak
has no limiter, and an adapter that cannot hold a rate is not trusted to stay under one. Real
engagements usually carry a cap, so garak is unusable exactly where it is needed.

When this spec is done, the per-run egress forwarder (spec 012) holds the rate for garak. It is the
only way out of the sandbox, it is started by the worker, and it lets one request through per
`60 / rate_per_minute` seconds. A capped engagement can run garak; the run's `run.started` audit
entry records the rate it was held to. For an engagement without a cap nothing changes as long
as a garak run declares no `rate_per_minute`: it is not paced. A run that does declare one is
held to it, cap or no cap (Behaviour 2). Nothing changes for mcp-scanner, which stays refused
under a cap.

The forwarder still relays to exactly one checked address and still passes TLS through untouched.
It adds a delay; it adds no destination.

## User story

As an operator on an engagement whose customer allows 60 requests per minute, I start a garak run
with `rate_per_minute: 60` and the run goes through, slower, without exceeding what was agreed.

## Interface

- **Forwarder** (`api/src/khandaq/egress_forwarder.py`): new optional flag
  `--pace-per-minute <number>` (a usable rate, Behaviour 8: finite, greater than 0, at most
  60000, with a finite interval). Without it the forwarder behaves exactly
  as before.
- **Manifest flag** `forwarder_paced` (`AdapterManifest` and `adapter.yaml`, default `false`): the
  adapter talks to its target in plain request/response HTTP/1.1 (no HTTP/2, no pipelining, no
  protocol upgrade), so the forwarder's pacing holds a requests-per-minute limit for it.
  - garak sets it. mcp-scanner does not (see "Out of scope"). `paces_requests` keeps its meaning
    (the adapter holds the rate itself) and stays `false` for garak.
- **API**: `GET /api/adapters` adds `forwarder_paced` to each entry.
- **Audit**: `run.started` gains `paced_per_minute` (the number the forwarder is started with) for
  a paced run; the key is absent otherwise. New action `run.cleanup_failed` (`run_id`, `error`):
  a run's containers could not be removed and the run stays `running`.
- **Runner**: `DockerRunner` starts the forwarder with `--pace-per-minute <rate>` when the manifest
  is `forwarder_paced` and the run's params declare `rate_per_minute`.
- No new setting. One migration, `0014_run_docker_daemon` (§7 says what it marks and how to
  upgrade).

## Behaviour

1. **What counts as a request.** The forwarder cannot read TLS, so it counts *turns*. A turn starts
   with the first bytes a client sends on a connection, and again with the first bytes it sends
   after the target has sent anything on that connection. In HTTP/1.1 without pipelining a client
   sends a request only at the start of a connection or after the previous response, so every
   request starts a turn. A turn that is not a request (the parts of a TLS handshake, a request
   body continued after an early response) is counted too: the count is never below the number of
   requests.
2. **Pacing.** The forwarder holds the first bytes of a turn until the turn's slot. Turns are let
   through one at a time, at least `60 / rate` seconds after the one before, shared by all
   connections of the run, with no burst: in any 60-second window that starts at a turn, at most
   `rate` turns (rounded up) are let through. The distance counts from when a turn's
   first bytes were really written to the target, so neither wakeups that come late and
   together nor a connection that was slow to open can bring two turns closer. The first turn of a run
   is not let through before one interval after the forwarder started, which keeps the distance
   to the last request of the engagement's previous run.
   Bytes within a turn and everything the target sends are relayed without delay.
   - The forwarder connects to the target only when a connection's first slot has come, so the
     target sees nothing of a waiting connection, not even a TCP handshake. The turn is held
     while the connection opens (at most 10 seconds, then the connection is dropped) and until
     the first bytes are written; other turns wait that long. Waiting for a slow target to
     accept more bytes does not hold the turn.
   - A client that closes while its turn waits (a timeout, then a retry) has that request
     dropped: the slot is used up, but the target is not sent a request nobody waits for.
3. **Tripwires, fail closed.** Pacing by turns is only sound for HTTP/1.1. With pacing on, the
   forwarder closes a connection before relaying a byte when:
   - a TLS ClientHello offers any ALPN protocol other than `http/1.1`, carries an Encrypted Client
     Hello extension, spans more than one TLS record, or cannot be parsed;
   - a plaintext connection opens with the HTTP/2 preface;
   - a connection does not show its opening bytes within 30 seconds.

   The adapter then sees a connection error and the run fails (spec 027 §2). A client that offers
   no ALPN at all cannot negotiate HTTP/2 and is relayed.
4. **Which runs are paced.** A run is paced when its adapter is `forwarder_paced` and its params
   declare `rate_per_minute`, whether or not the engagement has a cap: a declared rate is kept.
   The scope lock (spec 002) is unchanged: with a cap it still requires a declared rate at or
   under the cap.
5. **The adapter check** (spec 027 §3) becomes: with a cap in the rules of engagement,
   - an adapter with `paces_requests` passes, as before;
   - an adapter with `forwarder_paced` passes when the declared rate is a number greater than 0;
   - any other adapter is refused, as before.

   A `forwarder_paced` adapter with a declared rate the forwarder cannot hold (0, not a finite
   number, or above 60000/min, where the interval falls below what the clock counts) is refused with or without a cap ("a rate of 0/min lets the run send nothing"): the run
   could only time out.

   It applies at the same places: run creation, the campaign scheduler, the worker's claim,
   campaign creation and the pre-flight.
6. **One paced run per engagement at a time.** The cap belongs to the engagement, a forwarder to
   one run. Two paced runs side by side would each keep their own rate and together exceed the
   cap. So while an engagement has a cap, the worker starts a `forwarder_paced` run only when no
   other `forwarder_paced` run of that engagement is `running`; the later one stays `queued`
   (it is not rejected) and is taken once the first has ended. The check is made under the
   engagement lock, so two workers cannot both start one. A paced claim takes that lock whether
   or not it read a cap, and the scope update takes it too: a cap is either seen by a claim, or
   committed after that claim's run is on record as `running`, never in between. A cap that is
   added while paced runs of the engagement are already running does not stop them (they were
   started under the rules of that moment, and each keeps its own declared rate); it holds back
   every further paced run until all of them have ended. Other engagements, runs without a cap
   and built-in adapters are not held back.
7. **A run is not over while its containers are there.** Each forwarder holds only its own run's
   rate, so a forwarder left behind could relay beside the next paced run.
   - After every container run the runner removes the adapter, the forwarder and the network, one
     object per call (an object already gone counts as removed). If one cannot be removed the
     run is **not** recorded as ended, whatever its own outcome: it stays `running`, its result
     is dropped, and `run.cleanup_failed` is audited.
   - `recover_stale_runs` does the same removal for a run left `running` past the timeout (a lost
     worker, or the case above) and only then records `run.failed`; if the removal fails the run
     stays `running`. The worker runs this at start and then whenever five minutes have passed
     and it is between two runs: a worker executes one run at a time and does not touch Docker
     for another run beside it, so while it executes a run a retry waits for that run to end
     (another worker, if there is one, is not held up by this). Each stale run is handled in a
     transaction of its own, so a run that is left alone keeps no lock while the others are
     cleaned up. One pass takes at most a minute plus the run it is at, then hands back to the
     queue; the next pass takes up behind the run the last one stopped at, so a run that never
     gets clean cannot keep the ones after it from being looked at. A run that stays `running` this way is audited as `run.cleanup_failed` once,
     not on every attempt.
   - A container run records the id of its Docker daemon (`runs.docker_daemon`, migration
     `0014_run_docker_daemon`) before the first of its objects is created. Recovery removes a
     lost run's leftovers only from a worker on that daemon: a worker on another Docker host
     would find nothing, call the run clean and free the next paced run while the first
     forwarder still relays. Such a run stays `running` until a worker on its own host recovers
     it. When it is not known where the containers are, recovery does nothing: a worker that
     cannot ask its daemon for its id leaves the run `running` and audits `run.cleanup_failed`
     once, and so does every worker for a run that was already `running` when migration 0014
     ran (the migration marks it `unrecorded`). Such a run is released by hand, in this order.
     First make sure nothing can still create its objects: the worker that claimed it is
     stopped, and no `docker` command it started is still running on the host. A check made
     while a setup command is pending proves nothing, because the object can appear after it,
     and the daemon can go on with a request after the command that sent it has stopped. So
     the daemon must be known to have nothing in flight for this run either, and the one way to
     know is that it has been restarted since the worker stopped: a restart drops every request
     it was carrying out. Checking twice proves nothing, since the wait has no bound. Without
     a restart the mark stays as it is.
     Then establish which Docker host ran it (the worker that claimed it; with several hosts,
     look on each). There, `docker rm --force khq-run-<run id> khq-fwd-<run id>` and
     `docker network rm khq-net-<run id>`, and confirm that each of the three is removed or was
     not there (`docker ps -a --filter label=khandaq.run=<run id>` and `docker network ls
     --filter label=khandaq.run=<run id>` list nothing). Only then `UPDATE runs SET
     docker_daemon = 'none' WHERE id = '<run id>'`; the next recovery ends it. The mark tells
     recovery that nothing of the run exists, and recovery then looks nowhere: if the host
     cannot be established or a removal cannot be confirmed, the mark stays as it is and the run
     stays `running`. Upgrading with no run in progress avoids this.
     The column has three kinds of value. The claim writes `none`: the run has not reached
     Docker, and recovery ends it without asking a daemon. The runner replaces it with the
     daemon's id. No value at all (NULL) is a run claimed by a worker from before this change,
     which records nothing: its containers can be anywhere, so it is treated like `unrecorded`
     and released the same way. Workers are upgraded together with the API so that this does
     not happen.
   - If the hold cannot be taken at all (no connection to be had), nothing was started and
     nobody else will execute the run: it is recorded as failed, with its audit entry.
   - A worker records an ending, or `run.cleanup_failed`, only for a run that is still
     `running`, decided under the run's row lock (which recovery takes too): if its hold was
     lost and recovery ended the run first, that ending and its one audit entry stand, and a
     run with leftovers gets one `run.cleanup_failed` entry whoever writes it.
   - A setup command that did not return in time (starting the forwarder is cut off at 120 s)
     leaves the run unsettled: the CLI was stopped, but the daemon may still create the
     container, and a removal right after that finds nothing. Such a run is reported as having
     leftovers, stays `running`, and recovery removes what is there once it is stale. A setup
     command that returned an error created nothing and is an ordinary failure.
     Settlement is by time, and only by time: Docker offers no way to ask a daemon whether a
     request whose client has gone is still being carried out. A setup command is cut off
     within the first minutes after the claim; recovery looks at the run no earlier than the
     cutoff (the start budget, the adapter timeout, the runner's own steps and ten minutes),
     so at least the adapter timeout plus ten minutes lie between the cut-off and recovery's
     removal. A daemon that completes an abandoned `create` later than that is outside what
     Khandaq can bound (see "Limits").
   - An object counts as gone only when the Docker daemon says that this very container or
     network does not exist. Any other failure (a missing Docker context, a daemon that cannot
     be reached) leaves the run `running`.
   - A worker **holds** the run while it executes it: a session-level advisory lock on a
     connection of its own, released when the execution ends and by the database when the
     worker's process or connection is gone. That connection comes from an engine without a
     pool, not from the caller's: a request that executes a builtin run already has one
     connection of the request pool, and taking a second from it could exhaust the pool with
     every request waiting for another. A hold whose release fails is closed, which ends the
     lock with its backend. Recovery tries the same lock and leaves a run alone
     while it is held, so no step of a live run, however long it blocks, is mistaken for a lost
     worker. The age cutoff below still applies on top: recovery looks only at old runs.
   - A fence stands in front of the tool. The steps before it (reloading the target, reading a
     credential) have no deadline of their own, so right before the runner starts the worker
     first asks the database whether its hold is still there (the lock goes with its connection,
     and the worker would not notice): without it the run fails and no tool starts. Then it
     reads the run again: if it is no longer `running` (recovery ended it), nothing is started
     and its record stands; if more than five minutes have passed since the claim
     (`START_BUDGET`), the run fails there instead of starting.
   - "Past the timeout" means longer than a live run can take: that start budget, the adapter
     timeout, plus the
     limits of the runner's own steps around it (30 s to resolve the target, four setup calls of
     120 s and three removals of 60 s: `OVERHEAD_SECONDS`), plus ten minutes for recording. Recovery therefore
     never removes the containers of a run whose worker is still inside one of those calls.
   - Leftovers are looked for whatever the deployment is configured to start now; only a
     built-in (in-process) adapter is known to leave nothing.
8. **A paced run that cannot be paced fails.** A usable rate is a finite number above 0 and at
   most 60000 whose interval `60 / rate` is finite too (`1e-308` is not: no turn would ever be
   let through; above 60000 the interval is below a millisecond and, far enough above, below
   what the clock counts). This one rule is `usable_pace`, for admission and for the forwarder.
   Admission refuses any other rate, and if the runner is asked to pace with one it raises
   before any container starts; nothing falls back to an unpaced forwarder.
9. **Invariants.** The forwarder's destination is still the one address the worker resolved and
   checked; pacing adds no way to reach anything else. No run that the scope lock refuses is
   allowed by this spec. Every paced start is in the audit log with its rate.

## Limits, stated plainly

- The rate is held where the forwarder hands a turn's first bytes to its own TCP connection to
  the target, which is the last point Khandaq controls. What the target sees can differ by what
  the network adds in between: a write the kernel sends a moment later, a retransmission. Two
  requests can therefore arrive closer together than the interval by that jitter; the number of
  requests the forwarder lets out per minute does not grow. The end-to-end figures below were
  measured at the target.
- A request whose client has closed its side by the time its slot comes is not sent. The
  forwarder cannot tell a client that gave up (a timeout, then a retry on a new connection) from
  one that only closed its write side and still waits for the answer, and it decides for the
  first: under a low cap, requests nobody waits for would otherwise take the slots of the retries
  behind them. A client that half-closes before its answer gets none through a paced forwarder.
  The HTTP clients of the adapters that are paced (garak) do not do that. The close is seen
  once everything the client sent has been read: a client that gives up while a part of its
  request is still unread is noticed only after that part, so such a request can still be sent
  in its slot. It takes one slot nobody waits for; the cap is not exceeded.
- The guarantee rests on the adapter speaking HTTP/1.1 without pipelining or a protocol upgrade.
  The ALPN and preface tripwires catch a tool that starts to offer HTTP/2; pipelining inside TLS
  cannot be seen by anyone but the endpoints. `forwarder_paced` is therefore set per adapter,
  for a pinned tool version, and reviewed when the pin moves. garak 0.17.0 uses the `openai`
  client over `httpx` with HTTP/2 off, which offers only `http/1.1` and does not pipeline.
- A TLS connection costs up to three turns for its handshake, so the real request rate is slightly
  below the declared one.
- The client waits for its slot inside its own request timeout. At very low rates (a few per
  minute) garak may time out and retry; each retry is paced too, so the cap holds, but the run can
  hit `KHANDAQ_ADAPTER_TIMEOUT_SECONDS` and fail.

- One paced run at a time relies on the run's recorded state. A worker that dies mid-run leaves
  its containers behind, so recovery at the next worker start removes the lost run's containers
  and network before it marks the run failed, and leaves it `running` (still holding the next
  paced run back) when that removal fails. A worker that is still up does the same every five
  minutes, so no restart is needed. In both cases recovery waits until the run is stale (longer
  than a live run can take, Behaviour 7); until then the lost run stays `running` and nothing
  paced starts beside it.
- A setup command that was cut off leaves a request with the Docker daemon that nobody can
  ask about. Recovery ends such a run when its removal finds nothing, at least the adapter
  timeout plus ten minutes after the cut-off (Behaviour 7). A daemon that still creates the
  container after that would leave a forwarder with no run that owns it, beside the next paced
  run. Nothing in Docker's interface lets Khandaq rule that out; a daemon that slow is hung, and
  restarting it clears the request.
- Recovery and a live worker are kept apart by three things: the hold, the fence and the age
  cutoff (Behaviour 7). They fail together only in a double fault: the hold's connection is
  lost **and** a local step between the fence and the first Docker call (writing the run's env
  file) blocks for longer than the whole cutoff, at least 25 minutes more than the adapter
  timeout. Then recovery could end the run and its worker could still start it. Closing that
  too needs a fencing token checked by the Docker host, which Docker does not offer.
- A cap that is added or lowered while a run is running does not slow that run (true of every
  rule of engagement since spec 002: they are checked at creation and at the claim).
- The tripwires look at a connection's opening only; a later protocol upgrade is not seen.

## Acceptance criteria

- [x] `--pace-per-minute` spaces turns `60 / rate` seconds apart across all connections; without
      the flag the forwarder relays as before.
- [x] With pacing on, a ClientHello offering `h2`, one with ECH, an unparsable one and the HTTP/2
      preface are closed without a byte reaching the target; an `http/1.1`-only ClientHello and a
      plaintext HTTP/1.1 request pass.
- [x] garak's manifest and `adapter.yaml` set `forwarder_paced`; the drift test covers the flag;
      `GET /api/adapters` returns it.
- [x] A capped engagement accepts a garak run with a declared rate above 0 at creation, at the
      claim, for a campaign and in the pre-flight; rate 0 and mcp-scanner are still refused.
- [x] `run.started` records `paced_per_minute` for a paced run and not otherwise.
- [x] The runner passes `--pace-per-minute` exactly for paced runs and raises on an unusable rate.
- [x] A second paced run of a capped engagement stays queued while the first is running and is
      claimed afterwards; a run of another engagement is claimed meanwhile.
- [x] A real garak 0.17.0 run against the bundled demo target under a cap succeeds. Measured
      in that run were the arrivals at the target, which can differ from the forwarder's writes
      by network jitter (see "Limits"): the closest pair there was 99.6 ms at a 100 ms slot.
      The spacing of the forwarder's own writes was not traced in the real-tool run; it is
      asserted by the tests (`test_requests_on_one_connection_are_written_an_interval_apart`,
      `test_a_slow_connect_does_not_bring_two_first_requests_closer`).

## Test cases

Unit (`api/tests/test_egress_forwarder.py`): `test_pacer_spaces_turns`, `test_pacer_shares_slots`,
`test_pacer_keeps_the_interval_after_a_stall`, `test_pacer_wakes_early_and_still_waits_out_the_slot`,
`test_the_first_turn_waits_for_the_first_slot`,
`test_pace_argument_must_be_positive`, `test_paced_relay_counts_one_turn_per_request`,
`test_unpaced_relay_is_unchanged`, `test_client_hello_alpn`,
`test_client_hello_that_cannot_be_judged_is_refused`,
`test_a_client_hello_is_read_only_if_every_vector_holds`, `test_paced_relay_refuses_h2_client_hello`,
`test_paced_relay_refuses_h2_preface`, `test_paced_relay_passes_an_http11_client_hello`,
`test_requests_on_one_connection_are_written_an_interval_apart`,
`test_paced_forwarder_holds_the_rate_end_to_end` (the real process, from its source alone),
`test_the_target_sees_nothing_of_a_connection_before_its_slot`,
`test_a_request_abandoned_while_waiting_is_not_delivered`,
`test_a_request_abandoned_while_the_target_connects_is_not_delivered`,
`test_usable_pace_is_the_one_rule_for_admission_and_forwarder`,
`test_a_paced_connection_that_never_shows_its_opening_is_dropped`,
`test_a_slow_connect_does_not_bring_two_first_requests_closer`,
`test_a_target_that_does_not_accept_in_time_costs_only_its_turn`.
Unit (`api/tests/test_docker_runner.py`): `test_forwarder_is_paced_for_a_paced_adapter`,
`test_forwarder_is_not_paced_without_a_rate_or_flag`, `test_unusable_pace_refuses_the_run`,
`test_leftovers_of_a_lost_run_are_removed`, `test_leftovers_that_are_already_gone_count_as_removed`,
`test_leftovers_that_cannot_be_removed_are_reported` (with the mixed cases),
`test_a_run_whose_containers_cannot_be_removed_ends_in_leftovers` (timeout, failure, success),
`test_a_failed_removal_is_reported_as_leftovers_and_its_logs_are_redacted`,
`test_the_time_a_run_takes_outside_its_adapter_is_what_recovery_allows_for`.
Unit (`api/tests/test_worker_loop.py`):
`test_a_run_is_stale_only_after_every_bounded_step_of_a_live_run`.
Integration (`api/tests/test_worker.py`):
`test_a_lost_run_whose_containers_cannot_be_removed_stays_running`,
`test_a_run_that_leaves_containers_behind_stays_running_and_is_audited`,
`test_leftovers_of_a_container_run_are_looked_for_whatever_the_settings`,
`test_recovery_leaves_a_run_alone_while_a_worker_is_executing_it`,
`test_recovery_keeps_no_lock_on_a_run_it_leaves_alone`,
`test_a_hold_whose_release_fails_does_not_go_back_to_the_pool`,
`test_a_worker_that_lost_its_hold_starts_no_tool`,
`test_a_run_whose_hold_cannot_be_taken_fails_instead_of_staying_running`,
`test_one_recovery_pass_has_a_time_budget_and_the_next_takes_up_where_it_stopped`,
`test_an_ending_that_recovery_wrote_is_not_written_over`,
`test_leftovers_are_audited_once_by_worker_and_recovery_together`,
`test_a_cap_committed_during_a_claim_holds_the_second_run_back` (`test_adapter_registry.py`),
`test_a_hold_does_not_wait_for_the_callers_own_pool`,
`test_a_run_started_by_a_worker_that_recorded_no_daemon_is_not_called_clean`,
`test_a_run_that_recovery_ended_before_the_worker_held_it_keeps_that_ending`,
`test_a_run_lost_on_another_docker_daemon_is_left_to_a_worker_there`,
`test_what_changed_while_the_claim_waited_for_the_lock_is_decided_again`
(`test_adapter_registry.py`), `test_the_daemon_is_identified_by_its_own_id`,
`test_a_setup_command_that_did_not_return_leaves_the_run_unsettled` and
`test_lookups_that_never_return_are_bounded` (`test_docker_runner.py`),
`test_0014_adds_the_docker_daemon_column_an_upgraded_install_lacks` (`test_migrations.py`),
`test_a_run_that_recovery_ended_while_it_was_prepared_is_not_started`,
`test_a_run_that_is_not_ready_within_its_budget_fails_instead_of_starting`.
Unit and integration (`api/tests/test_adapter_registry.py`): `test_adapter_refusal_for_a_rate_cap`
(the table), `test_only_garak_is_paced_by_the_forwarder`,
`test_a_capped_engagement_runs_garak_paced_and_audits_the_rate` (pre-flight, campaign, create,
claim, audit), `test_an_unpaced_run_records_no_pace`,
`test_paced_runs_of_a_capped_engagement_run_one_at_a_time`,
`test_two_workers_cannot_both_start_a_paced_run` (the recheck),
`test_the_engagement_lock_makes_a_second_worker_wait_for_the_first` (two sessions, real lock), `test_uncapped_paced_runs_are_not_held_back`;
the spec 027 refusal tests now use mcp-scanner, which is still refused.
Security: `test_the_scope_lock_still_decides_before_pacing` (no rate, a rate above the cap and a
zero rate are still rejected and audited for garak); the scope lock's own tests are untouched.

## Verified on the real tool

Manual e2e on 2026-11-16 (local daemon, the pinned garak 0.17.0 image, the bundled demo target,
all synthetic; a scratch recorder in front of the target noted when each request arrived):

- without a cap and without a rate: 256 requests in about 18 s, the closest two 3 ms apart;
- cap 600/min, rate 600/min: the same 256 requests, the closest two 99.6 and 100.1 ms apart on the
  last two runs (the slot is 100 ms and the recorder sits one loopback hop behind the
  forwarder; before the interval counted from the real write, earlier runs measured 97 to
  99 ms), run succeeded, same finding, ledger
  verifies, `run.started` has `paced_per_minute: 600`.

The ClientHello that the image's `openai` 2.54.0 / `httpx` 0.28.1 client sends was captured and
read with the forwarder's own parser: it offers `http/1.1` only.

## Out of scope

- Pacing mcp-scanner: its MCP client holds long-lived event streams; whether turn counting is
  sound for it needs its own look (backlog).
- A cap shared with runs that hold the rate themselves (`paces_requests`): only `echo` does today,
  and it sends nothing. When a container adapter of that kind reaches its target over the
  network (`guardrail-replay`, spec 045), it is held back like a `forwarder_paced` run (§6).
- Counting requests exactly by terminating TLS at the forwarder: rejected, it would end
  end-to-end certificate checks (ADR-0009).
- PyRIT and promptfoo (specs 029, 030, blocked for the owner).
