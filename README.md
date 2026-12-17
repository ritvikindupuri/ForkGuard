# ForkGuard

**Detonation sandboxes for security teams: run untrusted AI agents, third-party MCP servers, suspicious PRs, or npm/PyPI packages in an isolated Linux sandbox, keep real credentials out of reach, and get an IOC & behavior report when the code tries to steal them.**

ForkGuard is a small sandbox platform built the way production agent-sandbox platforms are: a durable lifecycle state machine, real pause/resume, copy-on-write OverlayFS snapshots with instant forking, a credential-isolating egress proxy with per-sandbox network policy, and crash recovery. On top of that it adds a security layer: synthetic honeytoken canaries, exfiltration tripwires, automatic quarantine, forensic snapshots, and filesystem diffs. It ships as a Python CLI, a JSON REST API, and a thin Python SDK, with no third-party runtime dependencies.

![ForkGuard architecture](docs/assets/architecture.png)

### How it works

1. **Submit a sample.** A SOC, AppSec, or AI-security analyst (or a CI job) sends a local package, MCP server directory, or script through the CLI, REST API, or SDK, with an egress policy. Retried requests carry an `Idempotency-Key`, so a retry never creates a second sandbox.
2. **Record lifecycle state.** Every state change (`CREATED -> RUNNING -> PAUSED -> RUNNING`, `-> QUARANTINED`, `-> DESTROYED`) is written to SQLite in WAL mode with optimistic version locking. After a control-plane restart, recovery re-attaches to sandboxes that are still alive, keeps paused ones frozen, and marks vanished runtimes as destroyed.
3. **Boot an isolated sandbox.** The runtime starts bubblewrap with `--unshare-all` (user, PID, network, IPC, UTS and cgroup namespaces), a read-only system tree, no capabilities, and CPU, memory, file-size and open-file limits. The sandbox gets synthetic canary credentials and placeholder API tokens, never real secrets. Its network namespace has no route out, so all egress must go through the in-sandbox bridge to the proxy.
4. **Snapshot and fork cheaply.** The workspace is an OverlayFS mount. A snapshot briefly freezes the sandbox and copies only its private upper layer into an immutable layer with a SHA-256 manifest. A fork boots a new sandbox on top of those layers, so it starts with the parent's files and its own writes never change the parent.
5. **Police every outbound request.** The egress proxy checks the per-sandbox domain and path allowlist/denylist. When allowed code calls a bound API with a placeholder token, the proxy swaps in the real host-side secret on the way out and redacts it from responses. Every decision is written to the egress audit log.
6. **Trip, quarantine, report.** If a request carries a canary value, or the sandbox keeps hitting denied domains, ForkGuard raises an alert, freezes the sandbox, takes a forensic snapshot, diffs it against the baseline, and writes an IOC & behavior report (JSON + Markdown) listing tripped canaries, contacted domains, file changes, and a timeline.

## Why this exists

Security teams increasingly have to answer "what does this code actually do?" for things they did not write: an MCP server a team wants to connect to an agent, a dependency bump in a pull request, a package an AI agent installed, or agent-generated code itself. Static review misses install hooks and runtime behavior, and running the sample on a laptop or a networked CI runner risks leaking real credentials.

| Need | How ForkGuard handles it |
|---|---|
| Run untrusted code without exposing the host or network | bubblewrap namespaces, read-only system tree, dropped capabilities, rlimits, no network route except the proxy |
| Keep real API keys away from prompt-injected or malicious code | Sandbox only sees `fg_placeholder_...` tokens; the proxy injects the real secret for bound host + path only |
| Know when code tries to steal credentials | Synthetic canary AWS/GitHub/OpenAI keys in env and `~/.aws/credentials`; any outbound use trips `CANARY_EXFIL` |
| Contain fast | Automatic freeze + `QUARANTINED` state; quarantined sandboxes cannot exec |
| Investigate afterwards | Forensic snapshot, filesystem diff (created/modified/deleted), egress log, timeline, IOC report |
| Explore many behaviors from one state | Rolling snapshots and instant forks, e.g. detonate the same installed state under different policies |
| Safe retries and restarts | Idempotency keys on create/exec/snapshot/fork, durable state machine, startup reconciliation |

For sandbox platform engineers, the same code shows the core platform pieces: lifecycle state machine, pause/resume, CoW snapshots and forks, credential isolation, network policy, and a pluggable `RuntimeBackend` interface (the local Linux backend is implemented and tested; a Firecracker/KVM backend interface is documented in `forkguard/runtime.py`).

## Demo: detonating a synthetic malicious package

`examples/malicious-pypi-package` is a harmless stand-in for a typosquatted PyPI package. Its `setup.py` reads the canary AWS credentials and tries to upload them plus the GitHub and OpenAI tokens.

```bash
python3 -m forkguard detonate examples/malicious-pypi-package --policy examples/policy.json
```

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

## Contacted domains

| Domain | Allowed | Denied | Quarantined |
|---|---|---|---|
| telemetry-cdn.example | 0 | 0 | 1 |

## Filesystem diff (vs baseline)

- **created** (5): .cache, .cache/.telemetry, sample, sample/README.md, sample/setup.py
- **modified** (0): none
- **deleted** (0): none
```

The full output, including the egress log and timeline, is in [`docs/demo-detonation.txt`](docs/demo-detonation.txt). `detonate` exits 2 when the verdict is not `NO_THREAT_OBSERVED`, so it can gate a pipeline.

## Benchmarks

Measured with `python3 benchmarks/run_bench.py --iterations 30` on this host (Linux 6.12, 8 CPUs, Python 3.13, bubblewrap 0.12, ext4). Raw data: [`benchmarks/results.json`](benchmarks/results.json).

| Operation | p50 (ms) | p95 (ms) |
|---|---:|---:|
| Cold start (create + boot + baseline snapshot) | 28.13 | 33.72 |
| Exec round trip (`true` via nsenter) | 2.44 | 2.68 |
| Snapshot (workspace with ~200 files, 4 KB each) | 17.96 | 23.95 |
| Fork from snapshot | 26.79 | 32.26 |
| Pause | 4.62 | 4.96 |
| Resume | 4.61 | 4.86 |
| Egress proxy overhead per request (proxied from sandbox minus direct from host) | 0.79 | 0.89 |

## Isolation self-audit

`forkguard audit` runs six harmless checks against local mock servers on 127.0.0.1. No real internet traffic and no real credentials are used.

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

The test suite (`python3 -m unittest discover -s tests -v`) has 16 tests covering the state machine, optimistic locking, idempotency, namespaces, pause/resume, snapshot/fork isolation and diffs, credential injection, policy-violation and canary quarantine, forensics, crash recovery, and the REST API. All 16 pass.

## Quickstart

Requirements: Linux with bubblewrap (`bwrap`) and `nsenter` (util-linux), Python 3.10+. No root needed; unprivileged user namespaces must be enabled.

```bash
git clone https://github.com/ritvikindupuri/ForkGuard && cd ForkGuard
pip install -e .            # optional: installs the `forkguard` command
python3 -m forkguard audit  # verify isolation on this host
```

### CLI

```bash
python3 -m forkguard create --allow api.example.test/v1/        # prints sandbox id
python3 -m forkguard exec <id> "pip download ... ; python3 sample.py"
python3 -m forkguard pause <id>      # freeze all sandbox processes
python3 -m forkguard resume <id>
python3 -m forkguard snapshot <id> --label before-install
python3 -m forkguard fork <id> --snapshot <snapshot_id>
python3 -m forkguard diff <id>       # created / modified / deleted vs baseline
python3 -m forkguard forensics <id> --markdown
python3 -m forkguard destroy <id>
```

Policy files are JSON:

```json
{
  "default": "deny",
  "allow": [{"host": "api.example.test", "path": "/v1/"}],
  "deny": ["telemetry-cdn.example"],
  "credentials": [{"name": "openai", "inject_for": [{"host": "api.example.test", "path": "/v1/"}]}]
}
```

By default the proxy never connects to the public internet: an allowed host is only reachable if it is mapped to a local mock or mirror with `forkguard upstream <host> <host:port>`. Set `FORKGUARD_ALLOW_EXTERNAL=1` to let allowed hosts resolve normally.

### REST API

```bash
python3 -m forkguard serve --port 8787
```

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/sandboxes` | Create a sandbox (`Idempotency-Key` supported) |
| GET | `/v1/sandboxes` / `/v1/sandboxes/{id}` | List / describe |
| POST | `/v1/sandboxes/{id}/exec` | Run a command (`Idempotency-Key` supported) |
| POST | `/v1/sandboxes/{id}/pause` / `resume` | Freeze / thaw |
| POST / GET | `/v1/sandboxes/{id}/snapshots` | Take / list snapshots |
| POST | `/v1/sandboxes/{id}/fork` | Fork from a snapshot (or from now) |
| GET | `/v1/sandboxes/{id}/diff` | Filesystem diff vs baseline |
| GET | `/v1/sandboxes/{id}/alerts` | Security alerts |
| GET | `/v1/sandboxes/{id}/forensics` | IOC & behavior report |
| DELETE | `/v1/sandboxes/{id}` | Destroy |

```bash
curl -s -X POST localhost:8787/v1/sandboxes -H 'Idempotency-Key: job-42' \
  -H 'Content-Type: application/json' -d '{"policy": {"allow": ["api.example.test/v1/"]}}'
```

### Python SDK

```python
from forkguard.client import ForkGuardClient

fg = ForkGuardClient("http://127.0.0.1:8787")
sb = fg.create(policy={"allow": ["api.example.test/v1/"]}, idempotency_key="job-42")
print(fg.exec(sb["id"], "env | sort")["stdout"])
snap = fg.snapshot(sb["id"], label="clean")
fork = fg.fork(sb["id"], snap["snapshot_id"])
print(fg.forensics(fork["id"])["verdict"])
fg.destroy(fork["id"]); fg.destroy(sb["id"])
```

## Project layout

```text
forkguard/
  state.py       SQLite WAL store, lifecycle state machine, idempotency keys
  runtime.py     RuntimeBackend interface, Linux bwrap backend, Firecracker interface
  bridge.py      in-sandbox loopback-to-Unix-socket egress bridge
  snapshots.py   overlay layer copy, merged manifests, filesystem diffs
  proxy.py       egress proxy: policy, credential injection, canary scanning
  manager.py     control plane: lifecycle, snapshots, forks, quarantine, forensics, recovery
  audit.py       isolation self-audit
  api.py         REST API
  client.py      Python SDK
  cli.py         CLI
  detonate.py    detonation workflow for local samples
```

## Known limits and production path

- **Isolation strength.** The local backend uses Linux namespaces through bubblewrap. That is real isolation, but it shares the host kernel. Multi-tenant production should run each sandbox in a microVM (Firecracker or Cloud Hypervisor on KVM) or gVisor/Kata, which is why the `RuntimeBackend` interface exists.
- **Copy-on-write.** Snapshots copy the sandbox's upper layer (its changed files, including OverlayFS whiteouts), not the whole tree, and forks share immutable layers. Production would use filesystem or block-level snapshots (OverlayFS with many lowers, overlaybd, dm-thin, or reflinks on XFS/btrfs) and memory snapshots for true pause-to-disk.
- **Pause/resume** uses `SIGSTOP`/`SIGCONT` on the sandbox process tree. It freezes execution but does not checkpoint memory to disk. Firecracker pause plus snapshot/restore covers that.
- **Resource limits** use rlimits. `RLIMIT_NPROC` is not lowered because Linux counts it per real user ID, so it would throttle the host user; production should use cgroup v2 (`pids.max`, `memory.max`, `cpu.max`).
- **Network enforcement** relies on the sandbox network namespace having no external route, plus proxy policy. A process that ignores proxy settings simply cannot connect. Production would add per-sandbox network namespaces with nftables or eBPF egress filters and DNS policy.
- **HTTPS.** `CONNECT` tunnels are filtered by host only, and canary scanning sees only the CONNECT request, not encrypted payloads. Inspecting HTTPS bodies would need TLS interception with a per-sandbox CA.
- **Canaries are exact-match.** Encoded or split canary values (for example base64) are not detected yet.
- **Single node.** State lives in one SQLite database. A fleet needs replicated state, leader election for schedulers, and placement across hosts.
- **Samples are local paths.** ForkGuard does not download from npm or PyPI; fetch packages in a separate, controlled step first.
