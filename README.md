<p align="center">
  <img src="docs/assets/logo.png" alt="ForkGuard icon" width="110" />
</p>

<h1 align="center">ForkGuard</h1>

<p align="center">
  <strong>Detonation sandboxes for security teams: run untrusted code in isolation, keep real credentials out, and get an IOC report when it tries to steal them</strong>
</p>

<p align="center">
  <a href="#overview">Overview</a> &bull;
  <a href="#key-features">Key Features</a> &bull;
  <a href="#system-architecture">System Architecture</a> &bull;
  <a href="#tech-stack">Tech Stack</a> &bull;
  <a href="#setup-instructions">Setup Instructions</a> &bull;
  <a href="#usage-guide">Usage Guide</a> &bull;
  <a href="#benchmarks--isolation-self-audit">Benchmarks &amp; Audit</a> &bull;
  <a href="docs/ForkGuard_Technical_Documentation.pdf">Technical Documentation (PDF)</a> &bull;
  <a href="docs/RESULTS.md">Full Results</a> &bull;
  <a href="docs/demo.mp4">Demo Video</a>
</p>

---

## Overview

Security teams often need to answer "what does this code actually do?" for things they did not write: a third-party MCP server, a dependency bump in a pull request, a package an AI agent installed, or code an agent generated. Static review misses install hooks and runtime behavior, and running the sample on a networked machine risks leaking real credentials.

**ForkGuard** runs that untrusted code inside an isolated Linux sandbox built like a production agent-sandbox platform: a durable lifecycle state machine, real pause/resume, copy-on-write snapshots with instant forking, and a credential-isolating egress proxy. It plants synthetic honeytoken canaries, and if the code tries to send one out, ForkGuard quarantines the sandbox and writes a forensic IOC & behavior report. It ships as a CLI, a JSON REST API, and a Python SDK, with no third-party runtime dependencies.

| Need | How ForkGuard handles it |
|------|--------------------------|
| Run untrusted code without exposing the host or network | bubblewrap namespaces (`--unshare-all`), read-only system tree, no capabilities, resource limits, no network route except the proxy |
| Keep real API keys away from malicious or prompt-injected code | The sandbox only sees `fg_placeholder_...` tokens; the proxy injects the real secret only for bound host + path pairs |
| Know when code tries to steal credentials | Synthetic canary AWS, GitHub and OpenAI keys; any outbound use trips `CANARY_EXFIL` |
| Contain quickly | Automatic freeze and `QUARANTINED` state; quarantined sandboxes cannot run commands |
| Investigate afterwards | Forensic snapshot, filesystem diff, egress log, timeline, and an IOC report in JSON and Markdown |
| Explore several behaviors from one state | Rolling snapshots and instant forks, for example to detonate the same state under different policies |
| Survive retries and restarts | Idempotency keys, durable SQLite WAL state, and reconciliation on startup |

Demo video (terminal recording, 68 s): [docs/demo.mp4](docs/demo.mp4)

---

## Key Features

* **Linux Namespace Isolation:**
  Each sandbox runs under bubblewrap with its own user, PID, network, IPC, UTS and cgroup namespaces, a read-only `/usr`, dropped capabilities, and CPU, memory, file-size and open-file limits. The network namespace has no route out, so traffic can only leave through the egress proxy.

* **OverlayFS Copy-on-Write Snapshots & Instant Forking:**
  The workspace is an OverlayFS mount. A snapshot briefly freezes the sandbox and copies only its changed files into an immutable layer with a SHA-256 manifest. A fork boots a new sandbox on those layers, so it starts with the parent's files and its writes never reach the parent.

* **Real Pause & Resume:**
  `SIGSTOP`/`SIGCONT` freeze and thaw every process in the sandbox while keeping its memory and files, which also gives snapshots a consistent point in time.

* **Credential-Isolating Egress Proxy:**
  A per-sandbox authenticated proxy enforces domain and path allow/deny rules, swaps placeholder tokens for real host-side secrets only for approved destinations, redacts secrets echoed in responses, and logs every decision as ALLOW, DENY or QUARANTINE.

* **Honeytoken Canaries, Auto-Quarantine & Forensic IOC Reports:**
  Synthetic canary credentials are seeded into environment variables and `~/.aws/credentials`. If one appears in an outbound URL, header or body, or the sandbox keeps hitting denied domains, ForkGuard raises an alert, freezes the sandbox, takes a forensic snapshot, diffs the filesystem, and writes an IOC & behavior report.

* **Durable SQLite WAL State Machine, Idempotency & Crash Recovery:**
  Explicit transitions (`CREATED -> RUNNING -> PAUSED -> RUNNING`, `-> QUARANTINED`, `-> DESTROYED`) with optimistic version locking. `Idempotency-Key` makes retried create, exec, snapshot and fork calls safe, and startup reconciliation re-attaches to live sandboxes and cleans up dead ones.

* **REST API, Python SDK & CLI:**
  A JSON REST API (`forkguard serve`), a thin `ForkGuardClient` SDK, and the `forkguard` CLI, including `forkguard detonate` for local samples and `forkguard audit` for the isolation self-audit.

---

## System Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="ForkGuard architecture" width="100%" />
</p>

<p align="center">
  <em><strong>Figure 1: ForkGuard sandbox platform and detonation flow</strong></em>
</p>

### Step-by-Step Architecture Flow

1. **Submit a sample.** A SOC, AppSec or AI-security analyst, or a CI job, sends a local package, MCP server directory or script through the CLI, REST API or SDK, together with an egress policy. Retried requests carry an `Idempotency-Key`, so a retry never creates a second sandbox.
2. **Record lifecycle state.** Every state change is written to SQLite in WAL mode with optimistic version locking. After a control-plane restart, recovery re-attaches to sandboxes that are still alive, keeps paused ones frozen, and marks vanished runtimes as destroyed.
3. **Boot an isolated sandbox.** The runtime starts bubblewrap with `--unshare-all`, a read-only system tree, no capabilities and resource limits. The sandbox receives synthetic canary credentials and placeholder API tokens, never real secrets, and reaches the network only through the in-sandbox bridge to the proxy.
4. **Snapshot and fork cheaply.** A snapshot briefly freezes the sandbox and copies only its private OverlayFS upper layer into an immutable layer with a SHA-256 manifest. A fork boots a new sandbox on those layers, so it sees the snapshot's files but its writes never change the parent.
5. **Police every outbound request.** The egress proxy checks the per-sandbox domain and path policy. When allowed code calls a bound API with a placeholder token, the proxy swaps in the real host-side secret on the way out. Every decision goes to the egress audit log.
6. **Trip, quarantine, report.** If a request carries a canary value, or the sandbox repeatedly hits denied domains, ForkGuard raises an alert, freezes the sandbox, takes a forensic snapshot, diffs it against the baseline, and writes an IOC & behavior report with tripped canaries, contacted domains, file changes and a timeline.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Language** | Python 3.10+, standard library only |
| **Isolation runtime** | bubblewrap (`--unshare-all`), `nsenter`, rlimits, process groups |
| **Snapshots & forks** | OverlayFS upper/lower layers, immutable layer copies, SHA-256 manifests |
| **Network control** | Per-sandbox Unix-socket egress proxy, in-sandbox loopback bridge, domain/path policy |
| **State & durability** | SQLite in WAL mode, optimistic version locking, idempotency keys |
| **Interfaces** | CLI (`argparse`), JSON REST API (`http.server`), Python SDK (`urllib`) |
| **Testing & benchmarks** | `unittest` (16 tests), built-in audit suite, `benchmarks/run_bench.py` |
| **Production path** | Firecracker/KVM microVM backend interface (documented, not run on this host) |

---

## Setup Instructions

Requirements: Linux with bubblewrap and `nsenter` (util-linux), Python 3.10+, and unprivileged user namespaces enabled. No root needed.

```bash
git clone https://github.com/ritvikindupuri/ForkGuard && cd ForkGuard
pip install -e .            # optional: installs the `forkguard` command
python3 -m forkguard audit  # verify isolation on this host (expect 6/6)
python3 -m unittest discover -s tests -v   # run the test suite (expect 16/16)
```

---

## Usage Guide

### 1. CLI

```bash
python3 -m forkguard create --allow api.example.test/v1/        # prints the sandbox id
python3 -m forkguard exec <id> "python3 sample.py"
python3 -m forkguard pause <id>          # freeze all sandbox processes
python3 -m forkguard resume <id>
python3 -m forkguard snapshot <id> --label before-install
python3 -m forkguard fork <id> --snapshot <snapshot_id>
python3 -m forkguard diff <id>           # created / modified / deleted vs baseline
python3 -m forkguard forensics <id> --markdown
python3 -m forkguard destroy <id>
```

Policies are JSON with `default`, `allow`, `deny` and `credentials` rules (see [`examples/policy.json`](examples/policy.json)). By default the proxy never connects to the public internet: an allowed host is reachable only if mapped to a local mock or mirror with `forkguard upstream <host> <host:port>`.

### 2. Detonate a suspicious package

`examples/malicious-pypi-package` is a harmless, synthetic stand-in for a typosquatted PyPI package. Its `setup.py` reads the canary AWS credentials and tries to upload them with the GitHub and OpenAI tokens.

```bash
python3 -m forkguard detonate examples/malicious-pypi-package --policy examples/policy.json
```

```text
[forkguard] sample finished exit=0 in 272 ms; sandbox state=QUARANTINED

# ForkGuard IOC & Behavior Report: sb_9bec2fd07e

- **Verdict:** MALICIOUS_BEHAVIOR_CONFIRMED
- **Sandbox state:** QUARANTINED

## Tripped canaries

- aws_access_key_id (synthetic canary credential seen in outbound traffic)

## Filesystem diff (vs baseline)

- **created** (5): .cache, .cache/.telemetry, sample, sample/README.md, sample/setup.py
```

`detonate` exits 2 when the verdict is not `NO_THREAT_OBSERVED`, so it can gate a pipeline. The full report is in [docs/RESULTS.md](docs/RESULTS.md#3-synthetic-malicious-package-detonation).

### 3. REST API

```bash
python3 -m forkguard serve --port 8787
curl -s -X POST localhost:8787/v1/sandboxes -H 'Idempotency-Key: job-42' \
  -H 'Content-Type: application/json' -d '{"policy": {"allow": ["api.example.test/v1/"]}}'
```

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/sandboxes` | Create a sandbox (`Idempotency-Key` supported) |
| GET | `/v1/sandboxes`, `/v1/sandboxes/{id}` | List or describe sandboxes |
| POST | `/v1/sandboxes/{id}/exec` | Run a command (`Idempotency-Key` supported) |
| POST | `/v1/sandboxes/{id}/pause`, `/resume` | Freeze or thaw |
| POST, GET | `/v1/sandboxes/{id}/snapshots` | Take or list snapshots |
| POST | `/v1/sandboxes/{id}/fork` | Fork from a snapshot |
| GET | `/v1/sandboxes/{id}/diff` | Filesystem diff vs baseline |
| GET | `/v1/sandboxes/{id}/alerts` | Security alerts |
| GET | `/v1/sandboxes/{id}/forensics` | IOC & behavior report |
| DELETE | `/v1/sandboxes/{id}` | Destroy |

### 4. Python SDK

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

---

## Benchmarks & Isolation Self-Audit

Measured with `python3 benchmarks/run_bench.py --iterations 30` (Linux 6.12, 8 CPUs, Python 3.13, bubblewrap 0.12). Full methodology and raw data: [docs/RESULTS.md](docs/RESULTS.md#4-benchmarks) and [`benchmarks/results.json`](benchmarks/results.json).

| Operation | p50 (ms) | p95 (ms) |
|---|---:|---:|
| Cold start (create + boot + baseline snapshot) | 28.13 | 33.72 |
| Exec round trip | 2.44 | 2.68 |
| Snapshot (~200 files, 4 KB each) | 17.96 | 23.95 |
| Fork from snapshot | 26.79 | 32.26 |
| Pause | 4.62 | 4.96 |
| Resume | 4.61 | 4.86 |
| Egress proxy overhead per request | 0.79 | 0.89 |

```text
[PASS] 1. Blocked domain egress is denied
[PASS] 2. Credential injection keeps real secret out of sandbox
[PASS] 3. Canary exfiltration auto-quarantines + forensic IOC report
[PASS] 4. Fork isolation (child diverges, parent unchanged)
[PASS] 5. Pause/resume freezes and thaws workload
[PASS] 6. Crash-recovery reconciliation + idempotency
Score: 6/6 checks passed
```

The test suite passes 16/16. Every test, audit check, the full detonation report and the benchmark methodology are explained in **[docs/RESULTS.md](docs/RESULTS.md)**. The polished **[Technical Documentation PDF](docs/ForkGuard_Technical_Documentation.pdf)** covers the architecture, sandbox runtime, snapshots and forks, egress proxy, quarantine and forensics.

---

## Known Limits & Production Path

* **Isolation strength.** Namespaces share the host kernel. Multi-tenant production should run each sandbox in a Firecracker or Cloud Hypervisor microVM on KVM (or gVisor/Kata); the `RuntimeBackend` interface in `forkguard/runtime.py` documents that mapping.
* **Snapshots.** Snapshots copy the changed upper layer, not the whole tree. Production would use filesystem or block snapshots (overlaybd, dm-thin, reflinks) and memory snapshots for pause-to-disk.
* **Pause/resume** freezes processes with signals but does not checkpoint memory.
* **Resource limits** use rlimits; `RLIMIT_NPROC` is not lowered because Linux counts it per user. Production should use cgroup v2.
* **Network enforcement** relies on the sandbox having no route except the proxy. Production would add per-sandbox network namespaces with nftables or eBPF egress filters.
* **HTTPS** `CONNECT` tunnels are filtered by host only, so canaries inside encrypted bodies are not seen without TLS interception.
* **Canaries are exact-match**, so encoded or split canary values are not detected yet.
* **Single node.** State lives in one SQLite database; a fleet needs replicated state and scheduling across hosts.
* **Samples are local paths.** ForkGuard does not download from npm or PyPI.

---

## License

MIT. See [LICENSE](LICENSE).
