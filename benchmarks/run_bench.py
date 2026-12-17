#!/usr/bin/env python3
"""Latency benchmarks for ForkGuard on the local Linux backend.

Measures cold start, snapshot, fork, pause, resume, exec round-trip, and
egress proxy overhead (proxied request from inside a sandbox vs a direct
request from the host to the same local mock upstream).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from forkguard.audit import MockUpstream  # noqa: E402
from forkguard.manager import Manager  # noqa: E402

POLICY = {"allow": [{"host": "api.example.test"}]}


def pct(values, p):
    values = sorted(values)
    k = (len(values) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(values) - 1)
    return values[lo] + (values[hi] - values[lo]) * (k - lo)


def summarize(values):
    return {"n": len(values), "p50_ms": round(pct(values, 50), 2), "p95_ms": round(pct(values, 95), 2),
            "min_ms": round(min(values), 2), "mean_ms": round(statistics.mean(values), 2)}


def ms(t0):
    return (time.perf_counter() - t0) * 1000


def run_bench(iterations=30, out=None):
    root = tempfile.mkdtemp(prefix="forkguard-bench-")
    mock = MockUpstream()
    m = Manager(root)
    m.store.set_upstream("api.example.test", f"127.0.0.1:{mock.port}")
    res = {}
    try:
        # cold start
        cold = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            sid = m.create(policy=POLICY)["id"]
            cold.append(ms(t0))
            m.destroy(sid)
        res["cold_start"] = summarize(cold)

        sid = m.create(policy=POLICY)["id"]
        # seed ~200 files so snapshot/fork costs reflect a realistic workspace delta
        m.exec(sid, "mkdir -p pkg && for i in $(seq 1 200); do head -c 4096 /dev/urandom > pkg/f$i.bin; done; ls pkg | wc -l")

        ex = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            m.exec(sid, "true")
            ex.append(ms(t0))
        res["exec_round_trip"] = summarize(ex)

        snaps, forks = [], []
        snap_ids = []
        for i in range(iterations):
            m.exec(sid, f"echo {i} > pkg/changed.txt")
            t0 = time.perf_counter()
            s = m.snapshot(sid)["snapshot_id"]
            snaps.append(ms(t0))
            snap_ids.append(s)
        res["snapshot"] = summarize(snaps)
        for s in snap_ids:
            t0 = time.perf_counter()
            c = m.fork(sid, s)["id"]
            forks.append(ms(t0))
            m.destroy(c)
        res["fork_from_snapshot"] = summarize(forks)

        pauses, resumes = [], []
        for _ in range(iterations):
            t0 = time.perf_counter()
            m.pause(sid)
            pauses.append(ms(t0))
            t0 = time.perf_counter()
            m.resume(sid)
            resumes.append(ms(t0))
        res["pause"] = summarize(pauses)
        res["resume"] = summarize(resumes)

        # egress overhead
        direct, proxied = [], []
        url = f"http://127.0.0.1:{mock.port}/v1/ping"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(iterations * 3):
            t0 = time.perf_counter()
            opener.open(url, timeout=5).read()
            direct.append(ms(t0))
        script = ("python3 - <<'EOF'\nimport time, urllib.request\n"
                  "ts=[]\nfor i in range(%d):\n    t=time.perf_counter(); urllib.request.urlopen('http://api.example.test/v1/ping').read(); ts.append((time.perf_counter()-t)*1000)\n"
                  "print(' '.join(f'{x:.3f}' for x in ts))\nEOF") % (iterations * 3)
        m.exec(sid, "python3 -c \"import urllib.request; urllib.request.urlopen('http://api.example.test/v1/ping').read()\"")  # warm-up
        out_s = m.exec(sid, script, timeout=120)["stdout"].split()
        proxied = [float(x) for x in out_s]
        res["direct_request_host_to_mock"] = summarize(direct)
        res["proxied_request_from_sandbox"] = summarize(proxied)
        res["egress_proxy_overhead"] = {
            "p50_ms": round(res["proxied_request_from_sandbox"]["p50_ms"] - res["direct_request_host_to_mock"]["p50_ms"], 2),
            "p95_ms": round(res["proxied_request_from_sandbox"]["p95_ms"] - res["direct_request_host_to_mock"]["p95_ms"], 2),
        }
        m.destroy(sid)
    finally:
        for s in list(m.handles):
            m.destroy(s)
        m.close()
        mock.close()
        shutil.rmtree(root, ignore_errors=True)

    meta = {"host": platform.platform(), "python": platform.python_version(), "cpus": os.cpu_count(),
            "backend": "linux-bwrap (bubblewrap --unshare-all, overlayfs)", "iterations": iterations,
            "measured_at": time.strftime("%Y-%m-%d %H:%M %Z")}
    report = {"meta": meta, "results": res}
    print(f"ForkGuard benchmarks - {meta['backend']} - {meta['cpus']} CPUs - {meta['measured_at']}")
    print(f"{'metric':<32}{'n':>5}{'p50 ms':>10}{'p95 ms':>10}")
    for k, v in res.items():
        if "p50_ms" in v and "n" in v:
            print(f"{k:<32}{v['n']:>5}{v['p50_ms']:>10}{v['p95_ms']:>10}")
    print(f"{'egress_proxy_overhead':<32}{'':>5}{res['egress_proxy_overhead']['p50_ms']:>10}{res['egress_proxy_overhead']['p95_ms']:>10}")
    if out:
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w") as f:
            json.dump(report, f, indent=2)
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=30)
    ap.add_argument("--out", default="benchmarks/results.json")
    a = ap.parse_args()
    run_bench(a.iterations, a.out)
