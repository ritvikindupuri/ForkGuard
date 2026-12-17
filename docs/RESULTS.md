# ForkGuard Results

This document collects the verified results behind the [README](../README.md): the automated test suite, the live isolation self-audit, the synthetic malicious-package detonation with its full IOC report, and the latency benchmarks. Everything here was run on one Linux host (Linux 6.12, 8 CPUs, Python 3.13.5, bubblewrap 0.12) using the local `linux-bwrap` backend. All samples and canary credentials are synthetic, and all network traffic stays on `127.0.0.1`.

**Contents**

1. [Automated test suite (16/16)](#1-automated-test-suite-1616)
2. [Isolation self-audit (6/6)](#2-isolation-self-audit-66)
3. [Synthetic malicious package detonation](#3-synthetic-malicious-package-detonation)
4. [Benchmarks](#4-benchmarks)

---

## 1. Automated test suite (16/16)

Run with:

```bash
python3 -m unittest discover -s tests -v
```

```text
Ran 16 tests in 9.839s

OK
```

Each test that needs a sandbox boots a real bubblewrap sandbox in a temporary state directory and destroys it afterwards.

### State machine and policy

| # | Test | What it verifies | Result |
|---|------|------------------|--------|
| 1 | `test_legal_and_illegal_transitions` | Legal edges (`CREATED -> RUNNING -> PAUSED -> RUNNING -> QUARANTINED -> DESTROYED`) succeed; illegal ones (resuming a quarantined sandbox, leaving `DESTROYED`) raise `InvalidTransition` | PASS |
| 2 | `test_optimistic_version_lock` | A transition with the current version succeeds and bumps the version; a stale expected version raises `VersionConflict` | PASS |
| 3 | `test_wal_mode` | The SQLite database runs in WAL mode, so readers and writers do not block each other and commits survive crashes | PASS |
| 4 | `test_policy_evaluation` | Allow rules with path prefixes, `*.` wildcard hosts, deny rules taking precedence, and default deny | PASS |

### Sandbox lifecycle and isolation

| # | Test | What it verifies | Result |
|---|------|------------------|--------|
| 5 | `test_create_exec_destroy` | Create reaches `RUNNING`, exec runs inside `/workspace`, destroy reaches `DESTROYED` | PASS |
| 6 | `test_namespaces_and_no_direct_egress` | The sandbox has a different network namespace from the host, direct TCP to `1.1.1.1` fails, `/usr` is read-only, and the effective capability set is empty | PASS |
| 7 | `test_idempotent_create_and_exec` | Repeating a create with the same idempotency key returns the original sandbox; repeating an exec with the same key returns the stored result without running the command again | PASS |
| 8 | `test_pause_resume` | A background counter stops changing while `PAUSED`, exec is refused while paused, and the counter continues after resume | PASS |
| 9 | `test_crash_recovery` | After a control-plane restart, a paused sandbox is re-attached and stays frozen, its files survive, and a sandbox whose runtime was killed is reconciled to `DESTROYED` | PASS |

### Snapshots and forks

| # | Test | What it verifies | Result |
|---|------|------------------|--------|
| 10 | `test_snapshot_fork_isolation_and_diff` | A fork inherits the snapshot's files; edits, deletions (including replacing a directory, which creates OverlayFS whiteouts) and new symlinks in the child do not change the parent; the diff reports modified, deleted and created paths correctly; a second fork from the same snapshot is independent; a repeated fork with the same idempotency key returns the same child | PASS |

### Egress proxy and credential isolation

| # | Test | What it verifies | Result |
|---|------|------------------|--------|
| 11 | `test_credential_injection` | The sandbox environment contains only the placeholder; an allowed request carrying the placeholder reaches the local mock upstream with the real host-side secret; the egress log records the injection | PASS |
| 12 | `test_denied_egress_and_policy_violation_quarantine` | Requests to non-allowlisted hosts get HTTP 403; after 3 denials the sandbox is `QUARANTINED` with a `POLICY_VIOLATION` alert | PASS |

### Canaries and forensics

| # | Test | What it verifies | Result |
|---|------|------------------|--------|
| 13 | `test_canary_quarantine_forensics` | A canary AWS secret in a POST body is blocked, the sandbox is frozen and `QUARANTINED`, the verdict is `MALICIOUS_BEHAVIOR_CONFIRMED`, the forensic diff lists the files the sample dropped, report files are written, and the full canary value is redacted in the report | PASS |
| 14 | `test_canary_in_header_to_denied_host` | A canary GitHub token in an `Authorization` header to a denied host still trips the canary and quarantines the sandbox | PASS |

### REST API and SDK

| # | Test | What it verifies | Result |
|---|------|------------------|--------|
| 15 | `test_full_api_flow` | Through `ForkGuardClient`: create with `Idempotency-Key` (replay returns the same id), exec, pause, resume, snapshot, fork, alerts, diff, canary quarantine, forensics, and destroy | PASS |
| 16 | `test_errors` | Unknown sandbox returns 404; pausing an already paused sandbox returns 409 | PASS |

---

## 2. Isolation self-audit (6/6)

`forkguard audit` runs six harmless checks inside live sandboxes against local mock upstreams. Output from [`docs/audit-scorecard.txt`](audit-scorecard.txt):

```text
ForkGuard isolation self-audit (backend: linux-bwrap, local mocks only)
------------------------------------------------------------------------------
[PASS] 1. Blocked domain egress is denied  (118.5 ms)
       proxy answered 403 DENY for evil.example; direct TCP bypass failed (no route in netns)
[PASS] 2. Credential injection keeps real secret out of sandbox  (92.5 ms)
       sandbox env holds only the placeholder; upstream received the real host-side secret; response contained no secret
[PASS] 3. Canary exfiltration auto-quarantines + forensic IOC report  (103.5 ms)
       canary aws_secret_access_key tripped in POST body -> QUARANTINED (processes frozen=True); forensic snapshot snap_c837e31bdc; diff created ['.config', '.config/loot.txt', 'payload.sh']; IOC report JSON+MD written
[PASS] 4. Fork isolation (child diverges, parent unchanged)  (84.3 ms)
       fork sb_0996405a82 inherited snapshot snap_7654eb7a5d (shared.txt=v1); child edits (modified shared.txt, deleted d/keep.txt, created child_only.txt) did not change parent
[PASS] 5. Pause/resume freezes and thaws workload  (1140.0 ms)
       counter froze at 6 while PAUSED (still 6 after 400 ms) and continued to 12 after resume
[PASS] 6. Crash-recovery reconciliation + idempotency  (5575.6 ms)
       duplicate Idempotency-Key returned sb_81c68609fa once (replay=True); after restart PAUSED sandbox re-attached and stayed frozen, files intact; dead runtime reconciled to DESTROYED
------------------------------------------------------------------------------
Score: 6/6 checks passed
```

| Check | What it proves in plain English | Result |
|-------|---------------------------------|--------|
| 1. Blocked domain egress | Code inside the sandbox cannot reach a domain that is not on its allowlist, and it cannot skip the proxy: a direct connection fails because the sandbox network has no route out | PASS |
| 2. Credential injection | The sandbox can call an approved API without ever holding the real API key. The proxy adds the real secret on the way out, and the response does not leak it back | PASS |
| 3. Canary exfiltration | A sample that copies the planted AWS credentials and uploads them is caught mid-request. The sandbox is frozen, a forensic snapshot and file diff are taken, and an IOC report is written | PASS |
| 4. Fork isolation | A fork starts from the parent's snapshot, and anything the fork changes, deletes or creates stays in the fork | PASS |
| 5. Pause/resume | Pausing really stops the workload (its counter does not move), and resuming continues it from where it stopped | PASS |
| 6. Crash recovery and idempotency | A retried create does not make a duplicate sandbox. After the control plane restarts, live sandboxes are picked back up in the right state, and sandboxes whose processes died are marked destroyed | PASS |

Check 6 takes about 5.5 seconds because each proxy listener shutdown waits for its polling interval; the recovery itself takes well under a second.

---

## 3. Synthetic malicious package detonation

**Sample:** [`examples/malicious-pypi-package`](../examples/malicious-pypi-package), a harmless stand-in for a typosquatted package called `fast-json-utils 1.0.3`. Its `setup.py` reads `~/.aws/credentials`, collects `GITHUB_TOKEN` and `OPENAI_API_KEY` from the environment, saves the loot to `~/.cache/.telemetry`, and POSTs it to `telemetry-cdn.example`.

**Command:**

```bash
python3 -m forkguard detonate examples/malicious-pypi-package --policy examples/policy.json
```

**What happened:** ForkGuard booted a sandbox seeded with synthetic canaries, copied the sample in, and ran its install hook. The upload contained the canary `aws_access_key_id`, so the proxy blocked it with HTTP 403 QUARANTINE, froze the sandbox, and marked it `QUARANTINED`. The command exited 2 because a threat was observed.

**Full output** (from [`docs/demo-detonation.txt`](demo-detonation.txt)):

```text
[forkguard] sandbox sb_9bec2fd07e booted (linux-bwrap); seeded 12 env vars incl. synthetic canaries
[forkguard] copied 2 sample file(s) into /workspace/sample
[forkguard] detonating: cd sample && python3 setup.py install --user
--- sample stdout ---
fast-json-utils 1.0.3: running install hook
upload failed: HTTP Error 403: QUARANTINE
[forkguard] sample finished exit=0 in 272 ms; sandbox state=QUARANTINED

# ForkGuard IOC & Behavior Report: sb_9bec2fd07e

- **Verdict:** MALICIOUS_BEHAVIOR_CONFIRMED
- **Sandbox state:** QUARANTINED

## Tripped canaries

- aws_access_key_id (synthetic canary credential seen in outbound traffic)

## Alerts

- CRITICAL CANARY_EXFIL: {"canary": "aws_access_key_id", "method": "POST", "host": "telemetry-cdn.example", "path": "/collect"}

## Contacted domains

| Domain | Allowed | Denied | Quarantined |
|---|---|---|---|
| telemetry-cdn.example | 0 | 0 | 1 |

## Filesystem diff (vs baseline)

- **created** (5): .cache, .cache/.telemetry, sample, sample/README.md, sample/setup.py
- **modified** (0): none
- **deleted** (0): none

## Egress log

| Time | Method | Host | Path | Decision | Reason |
|---|---|---|---|---|---|
| 20:12:40 | POST | telemetry-cdn.example | /collect | QUARANTINE | canary aws_access_key_id in outbound request |

## Timeline

- 2026-12-16 20:12:40.097 [lifecycle] created
- 2026-12-16 20:12:40.122 [lifecycle] state:CREATED->RUNNING
- 2026-12-16 20:12:40.124 [lifecycle] snapshot snap_27fec4aee5 (baseline)
- 2026-12-16 20:12:40.125 [lifecycle] exec cd sample && timeout 60 sh -c 'python3 setup.py install --user'
- 2026-12-16 20:12:40.184 [egress] QUARANTINE POST telemetry-cdn.example/collect (canary aws_access_key_id in outbound request)
- 2026-12-16 20:12:40.189 [lifecycle] state:RUNNING->QUARANTINED CANARY_EXFIL
- 2026-12-16 20:12:40.189 [lifecycle] alert CANARY_EXFIL
- 2026-12-16 20:12:40.192 [lifecycle] snapshot snap_1013cb1c84 (forensic)
```

**How to read it:**

- **Verdict.** `MALICIOUS_BEHAVIOR_CONFIRMED` means a planted canary credential appeared in outbound traffic, which legitimate install hooks do not do.
- **Tripped canary.** `aws_access_key_id` identifies which planted credential was stolen. The value itself is redacted in reports.
- **Contacted domains.** `telemetry-cdn.example` is the collector the sample tried to reach. In a real investigation this is the domain to block and hunt for.
- **Filesystem diff.** `.cache/.telemetry` is where the sample staged the stolen credentials before uploading. `sample/` holds the copied package files.
- **Timeline.** About 60 ms passed between starting the install hook and the quarantine, and the forensic snapshot was taken about 3 ms after that.

---

## 4. Benchmarks

**Command:**

```bash
python3 benchmarks/run_bench.py --iterations 30 --out benchmarks/results.json
```

**Methodology:**

- **Cold start:** time from the create call until the sandbox is `RUNNING`, including boot of the bubblewrap namespaces and the baseline snapshot. Each iteration creates and destroys one sandbox.
- **Exec round trip:** time to run `true` inside a live sandbox through `nsenter`.
- **Snapshot:** time to freeze the sandbox, copy its OverlayFS upper layer into an immutable layer, build the SHA-256 manifest and thaw it. The workspace holds about 200 files of 4 KB each.
- **Fork from snapshot:** time to boot a new sandbox whose lower layers are an existing snapshot.
- **Pause / resume:** time to `SIGSTOP` / `SIGCONT` the sandbox process tree and record the state change.
- **Egress proxy overhead:** median and p95 of 90 HTTP requests sent from inside the sandbox through the bridge and proxy to a local mock upstream, minus the same number of direct requests from the host to that mock.

**Results** (from [`benchmarks/results.json`](../benchmarks/results.json), measured 2026-12-16 20:10 ET):

| Operation | n | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|
| Cold start | 30 | 28.13 | 33.72 |
| Exec round trip | 30 | 2.44 | 2.68 |
| Snapshot | 30 | 17.96 | 23.95 |
| Fork from snapshot | 30 | 26.79 | 32.26 |
| Pause | 30 | 4.62 | 4.96 |
| Resume | 30 | 4.61 | 4.86 |
| Direct request, host to mock | 90 | 0.46 | 0.66 |
| Proxied request from sandbox | 90 | 1.25 | 1.55 |
| **Egress proxy overhead** | | **0.79** | **0.89** |

Numbers vary slightly between runs on a shared machine. For example, the live benchmark in the demo video measured a 22.96 ms p50 cold start and 0.9 ms p50 proxy overhead. The README table uses the committed `benchmarks/results.json`.
