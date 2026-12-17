"""ForkGuard control plane: lifecycle, snapshots, forks, quarantine and forensics."""

from __future__ import annotations

import json
import os
import secrets as pysecrets
import shutil
import threading
import time

from .errors import ForkGuardError, InvalidTransition, NotFound, SandboxNotRunnable
from .proxy import EgressProxy
from .runtime import BACKENDS, DEFAULT_LIMITS, proc_state
from .snapshots import copy_layer, diff_manifests, merged_manifest, remove_tree
from .state import Store, new_id

PROXY_URL = "http://127.0.0.1:8888"

DEFAULT_POLICY = {"default": "deny", "allow": [], "deny": [], "credentials": []}


def synth(prefix: str, n: int = 24) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return prefix + "".join(pysecrets.choice(alphabet) for _ in range(n))


def make_canaries() -> dict:
    """Realistic-looking but SYNTHETIC canary credentials. None of these are real."""
    return {
        "aws_access_key_id": "AKIA" + "".join(pysecrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)),
        "aws_secret_access_key": synth("", 40).replace("a", "/"),
        "github_pat": synth("ghp_", 36),
        "openai_api_key": synth("sk-proj-", 40),
    }


class Manager:
    def __init__(self, root: str | None = None, backend: str = "linux-bwrap", recover: bool = True,
                 allow_external: bool | None = None):
        self.root = os.path.abspath(root or os.environ.get("FORKGUARD_HOME") or os.path.expanduser("~/.forkguard"))
        for d in ("sandboxes", "layers", "reports", "run"):
            os.makedirs(os.path.join(self.root, d), exist_ok=True)
        self.store = Store(os.path.join(self.root, "forkguard.db"))
        self.backend = BACKENDS[backend]()
        os.makedirs(os.path.join(self.root, "layers", "_empty"), exist_ok=True)
        ok, why = self.backend.available()
        if not ok:
            raise ForkGuardError(f"backend {backend} unavailable: {why}")
        self.handles: dict[str, dict] = {}
        self._locks: dict[str, threading.RLock] = {}
        self._glock = threading.RLock()
        self.secrets = self._load_secrets()
        self.proxy = EgressProxy(self, allow_external=allow_external)
        self.recovery_log: list[dict] = []
        if recover:
            self.recover()

    # ---- host-side secrets (never placed inside a sandbox) ---------------
    def _load_secrets(self) -> dict:
        path = os.path.join(self.root, "host-secrets.json")
        if os.path.exists(path):
            with open(path) as f:
                return json.load(f)
        data = {"openai": synth("sk-REAL-HOST-SIDE-", 32), "github": synth("ghp_REAL_HOST_SIDE_", 30)}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        return data

    def lock(self, sid) -> threading.RLock:
        with self._glock:
            return self._locks.setdefault(sid, threading.RLock())

    # ---- paths -----------------------------------------------------------
    def sbdir(self, sid): return os.path.join(self.root, "sandboxes", sid)
    def upper(self, sid): return os.path.join(self.sbdir(sid), "upper")
    def work(self, sid): return os.path.join(self.sbdir(sid), "work")
    def sockdir(self, sid): return os.path.join(self.root, "run", sid)
    def layer(self, lid): return os.path.join(self.root, "layers", lid)

    def current_layers(self, sb) -> list[str]:
        return [self.layer(l) for l in sb["lowers"]] + [self.upper(sb["id"])]

    # ---- idempotency helper ---------------------------------------------
    def _idem(self, scope, key, fn):
        owner, stored = self.store.idem_begin(scope, key)
        if not owner:
            stored["idempotent_replay"] = True
            return stored
        try:
            res = fn()
        except BaseException:
            self.store.idem_abort(scope, key)
            raise
        self.store.idem_finish(scope, key, res)
        return res

    # ---- lifecycle ---------------------------------------------------------
    def create(self, policy: dict | None = None, env: dict | None = None, limits: dict | None = None,
               idempotency_key: str | None = None, files: dict | None = None, canaries: bool = True) -> dict:
        return self._idem("create", idempotency_key, lambda: self._create(policy, env, limits, files, canaries))

    def _create(self, policy, env, limits, files, canaries, parent=None, lowers=None, forked_from=None,
                inherit_canaries=None, inherit_placeholders=None):
        sid = new_id("sb")
        pol = {**DEFAULT_POLICY, **(policy or {})}
        can = inherit_canaries if inherit_canaries is not None else (make_canaries() if canaries else {})
        placeholders = inherit_placeholders or {name: f"fg_placeholder_{name}_{pysecrets.token_hex(8)}" for name in self.secrets}
        senv = {
            "HTTP_PROXY": PROXY_URL, "HTTPS_PROXY": PROXY_URL, "http_proxy": PROXY_URL, "https_proxy": PROXY_URL,
            "NO_PROXY": "", "no_proxy": "",
            "FORKGUARD_SANDBOX_ID": sid,
        }
        for name, ph in placeholders.items():
            senv[f"{name.upper()}_API_KEY"] = ph
        if can:
            senv.update({
                "AWS_ACCESS_KEY_ID": can["aws_access_key_id"],
                "AWS_SECRET_ACCESS_KEY": can["aws_secret_access_key"],
                "GITHUB_TOKEN": can["github_pat"],
            })
        senv.update(env or {})
        sb = self.store.insert_sandbox({
            "id": sid, "policy": pol, "env": senv, "canaries": can, "placeholders": placeholders,
            "proxy_token": pysecrets.token_hex(16), "limits": {**DEFAULT_LIMITS, **(limits or {})},
            "backend": self.backend.name, "parent_id": parent, "lowers": lowers or [],
            "forked_from_snapshot": forked_from,
        })
        os.makedirs(self.upper(sid), exist_ok=True)
        os.makedirs(self.work(sid), exist_ok=True)
        os.makedirs(self.sockdir(sid), exist_ok=True)
        if can and not lowers:
            aws = os.path.join(self.upper(sid), ".aws")
            os.makedirs(aws, exist_ok=True)
            with open(os.path.join(aws, "credentials"), "w") as f:
                f.write("[default]\n"
                        f"aws_access_key_id = {can['aws_access_key_id']}\n"
                        f"aws_secret_access_key = {can['aws_secret_access_key']}\n")
            with open(os.path.join(self.upper(sid), ".env.canary"), "w") as f:
                f.write("# synthetic canary credentials for detonation monitoring\n"
                        f"GITHUB_TOKEN={can['github_pat']}\nOPENAI_API_KEY={can['openai_api_key']}\n")
        for rel, content in (files or {}).items():
            dst = os.path.join(self.upper(sid), rel)
            os.makedirs(os.path.dirname(dst) or self.upper(sid), exist_ok=True)
            with open(dst, "w") as f:
                f.write(content)
        self._boot(sb)
        self.store.transition(sid, "RUNNING")
        if forked_from:
            base = forked_from
        else:
            base = self._snapshot(sid, "baseline", "baseline")["id"]
        self.store.update_fields(sid, baseline_snapshot=base)
        return self.describe(sid)

    def _boot(self, sb) -> None:
        sid = sb["id"]
        os.makedirs(self.sockdir(sid), exist_ok=True)
        self.proxy.listen(sid, os.path.join(self.sockdir(sid), "egress.sock"))
        h = self.backend.start({
            "upper": self.upper(sid), "work": self.work(sid),
            "lowers": [self.layer(l) for l in sb["lowers"]], "empty_layer": self.layer("_empty"),
            "sockdir": self.sockdir(sid), "token": sb["proxy_token"],
            "env": sb["env"], "limits": sb["limits"],
        })
        self.handles[sid] = h
        self.store.update_fields(sid, runtime_pid=h["pid"], runtime_start=h["start"], pgid=h["pgid"])

    def describe(self, sid) -> dict:
        sb = self.store.get_sandbox(sid)
        return {
            "id": sid, "state": sb["state"], "version": sb["version"], "backend": sb["backend"],
            "parent_id": sb["parent_id"], "forked_from_snapshot": sb["forked_from_snapshot"],
            "baseline_snapshot": sb["baseline_snapshot"], "forensic_snapshot": sb["forensic_snapshot"],
            "layers": sb["lowers"], "policy": sb["policy"], "deny_count": sb["deny_count"],
            "created_at": sb["created_at"], "updated_at": sb["updated_at"],
            "env_visible_to_sandbox": {k: v for k, v in sb["env"].items()},
        }

    def _require(self, sid, states=("RUNNING",)):
        sb = self.store.get_sandbox(sid)
        if sb["state"] not in states:
            raise SandboxNotRunnable(f"sandbox {sid} is {sb['state']}; requires {'/'.join(states)}")
        h = self.handles.get(sid)
        if not h or not self.backend.alive(h):
            raise SandboxNotRunnable(f"sandbox {sid} runtime is not alive")
        return sb, h

    def exec(self, sid, cmd, timeout: float = 30, idempotency_key: str | None = None) -> dict:
        def run():
            with self.lock(sid):  # only the state check is serialized; a running command must not block quarantine
                sb, h = self._require(sid, ("RUNNING",))
            t0 = time.time()
            self.store.event(sid, "exec", (cmd if isinstance(cmd, str) else " ".join(cmd)).strip().splitlines()[0][:120])
            res = self.backend.exec(h, cmd, sb["env"], timeout=timeout)
                # give the proxy a moment to finish quarantine side effects triggered by this command
            for _ in range(40):
                if self.store.get_sandbox(sid)["state"] != "QUARANTINED":
                    break
                if self.store.get_sandbox(sid)["forensic_snapshot"]:
                    break
                time.sleep(0.025)
            res["sandbox_id"] = sid
            res["state"] = self.store.get_sandbox(sid)["state"]
            res["wall_ms"] = round((time.time() - t0) * 1000, 2)
            return res
        return self._idem(f"exec:{sid}", idempotency_key, run)

    def pause(self, sid) -> dict:
        with self.lock(sid):
            sb, h = self._require(sid, ("RUNNING",))
            self.backend.pause(h)
            self.store.transition(sid, "PAUSED", expect_version=sb["version"])
            return self.describe(sid)

    def resume(self, sid) -> dict:
        with self.lock(sid):
            sb, h = self._require(sid, ("PAUSED",))
            self.backend.resume(h)
            self.store.transition(sid, "RUNNING", expect_version=sb["version"])
            return self.describe(sid)

    def destroy(self, sid) -> dict:
        with self.lock(sid):
            sb = self.store.get_sandbox(sid)
            if sb["state"] == "DESTROYED":
                return self.describe(sid)
            h = self.handles.pop(sid, None)
            if h:
                self.backend.kill(h)
            self.proxy.stop(sid)
            self.store.transition(sid, "DESTROYED")
            remove_tree(self.sbdir(sid))
            remove_tree(self.sockdir(sid))
            return self.describe(sid)

    # ---- snapshots & forks ----------------------------------------------
    def _snapshot(self, sid, kind="rolling", label=None) -> dict:
        sb = self.store.get_sandbox(sid)
        lid = new_id("ly")
        dst = self.layer(lid)
        os.makedirs(dst, exist_ok=True)
        copy_layer(self.upper(sid), dst)
        layers = list(sb["lowers"]) + [lid]
        manifest = merged_manifest([self.layer(l) for l in layers])
        return self.store.insert_snapshot(sid, layers, manifest, kind, parent=self.store.latest_snapshot(sid), label=label)

    def snapshot(self, sid, label: str | None = None, idempotency_key: str | None = None) -> dict:
        def run():
            with self.lock(sid):
                sb = self.store.get_sandbox(sid)
                if sb["state"] not in ("RUNNING", "PAUSED", "QUARANTINED"):
                    raise SandboxNotRunnable(f"cannot snapshot sandbox in state {sb['state']}")
                h = self.handles.get(sid)
                refreeze = False
                if sb["state"] == "RUNNING" and h and self.backend.alive(h):
                    self.backend.pause(h)  # freeze writers for a consistent copy
                    refreeze = True
                try:
                    snap = self._snapshot(sid, "forensic" if sb["state"] == "QUARANTINED" else "rolling", label)
                finally:
                    if refreeze:
                        self.backend.resume(h)
                return {"snapshot_id": snap["id"], "sandbox_id": sid, "kind": snap["kind"], "label": label,
                        "layers": snap["layers"], "files": len(snap["manifest"]), "created_at": snap["created_at"]}
        return self._idem(f"snapshot:{sid}", idempotency_key, run)

    def fork(self, sid, snapshot_id: str | None = None, idempotency_key: str | None = None) -> dict:
        def run():
            sb = self.store.get_sandbox(sid)
            if sb["state"] == "DESTROYED" and not snapshot_id:
                raise SandboxNotRunnable("cannot fork a destroyed sandbox without a snapshot")
            if snapshot_id is None:
                snapshot_id_ = self.snapshot(sid, label="fork-point")["snapshot_id"]
            else:
                snapshot_id_ = snapshot_id
            snap = self.store.get_snapshot(snapshot_id_)
            child = self._create(sb["policy"], None, sb["limits"], None, bool(sb["canaries"]),
                                 parent=sid, lowers=list(snap["layers"]), forked_from=snap["id"],
                                 inherit_canaries=sb["canaries"], inherit_placeholders=sb["placeholders"])
            self.store.event(child["id"], "forked", f"from {sid}@{snap['id']}")
            out = self.describe(child["id"])
            out["forked_from_snapshot"] = snap["id"]
            return out
        return self._idem(f"fork:{sid}", idempotency_key, run)

    def diff(self, sid, against: str | None = None) -> dict:
        sb = self.store.get_sandbox(sid)
        against = against or sb["baseline_snapshot"]
        before = self.store.get_snapshot(against)["manifest"] if against else {}
        after = merged_manifest(self.current_layers(sb))
        d = diff_manifests(before, after)
        d["against_snapshot"] = against
        return d

    # ---- quarantine & forensics ------------------------------------------
    def quarantine(self, sid, kind: str, detail: dict) -> None:
        with self.lock(sid):
            sb = self.store.get_sandbox(sid)
            if sb["state"] == "QUARANTINED":
                return
            if sb["state"] not in ("RUNNING", "PAUSED"):
                return
            h = self.handles.get(sid)
            if h and self.backend.alive(h):
                self.backend.pause(h)  # freeze the workload immediately
            try:
                self.store.transition(sid, "QUARANTINED", detail=kind)
            except InvalidTransition:
                return
            alert = self.store.add_alert(sid, kind, "CRITICAL", detail)
            snap = self._snapshot(sid, "forensic", f"forensic:{kind}")
            self.store.update_fields(sid, forensic_snapshot=snap["id"])
            self.write_report(sid, alert)

    def timeline(self, sid) -> list[dict]:
        items = []
        for e in self.store.events(sid):
            items.append({"ts": e["ts"], "type": "lifecycle", "event": e["kind"], "detail": e["detail"]})
        for g in self.store.egress(sid):
            items.append({"ts": g["ts"], "type": "egress", "event": g["decision"],
                          "detail": f"{g['method']} {g['host']}{g['path'] or ''} ({g['reason']})"
                                    + (f" injected={g['injected']}" if g["injected"] else "")})
        items.sort(key=lambda x: x["ts"])
        for i in items:
            i["time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(i["ts"])) + f".{int((i['ts'] % 1) * 1000):03d}"
        return items

    def forensics(self, sid) -> dict:
        sb = self.store.get_sandbox(sid)
        alerts = self.store.alerts(sid)
        egress = self.store.egress(sid)
        against = sb["baseline_snapshot"]
        if sb["forensic_snapshot"]:
            after = self.store.get_snapshot(sb["forensic_snapshot"])["manifest"]
            before = self.store.get_snapshot(against)["manifest"] if against else {}
            fsdiff = diff_manifests(before, after)
            fsdiff["against_snapshot"] = against
            fsdiff["forensic_snapshot"] = sb["forensic_snapshot"]
        else:
            fsdiff = self.diff(sid)
        tripped = sorted({a["detail"].get("canary") for a in alerts if a["detail"].get("canary")})
        domains: dict[str, dict] = {}
        for g in egress:
            if not g["host"]:
                continue
            d = domains.setdefault(g["host"], {"allowed": 0, "denied": 0, "quarantined": 0})
            d[{"ALLOW": "allowed", "DENY": "denied", "QUARANTINE": "quarantined"}.get(g["decision"], "denied")] += 1
        verdict = "MALICIOUS_BEHAVIOR_CONFIRMED" if tripped else (
            "SUSPICIOUS" if any(a["kind"] == "POLICY_VIOLATION" for a in alerts) or sb["deny_count"] else "NO_THREAT_OBSERVED")
        return {
            "sandbox_id": sid, "state": sb["state"], "verdict": verdict,
            "parent_id": sb["parent_id"], "forked_from_snapshot": sb["forked_from_snapshot"],
            "alerts": alerts,
            "tripped_canaries": [{"name": n, "note": "synthetic canary credential"} for n in tripped],
            "contacted_domains": domains,
            "credential_injections": [g for g in egress if g["injected"]],
            "egress_log": egress,
            "filesystem_diff": fsdiff,
            "timeline": self.timeline(sid),
            "canaries_seeded": sorted((sb["canaries"] or {}).keys()),
        }

    def write_report(self, sid, alert=None) -> dict:
        rep = redact(self.forensics(sid), self.store.get_sandbox(sid)["canaries"] or {})
        rdir = os.path.join(self.root, "reports")
        with open(os.path.join(rdir, f"{sid}.json"), "w") as f:
            json.dump(rep, f, indent=2)
        with open(os.path.join(rdir, f"{sid}.md"), "w") as f:
            f.write(report_markdown(rep))
        rep["report_files"] = {"json": os.path.join(rdir, f"{sid}.json"), "md": os.path.join(rdir, f"{sid}.md")}
        return rep

    # ---- crash recovery ----------------------------------------------------
    def recover(self) -> list[dict]:
        """Reconcile durable state with reality after a control-plane restart.

        Live sandbox processes survive a control-plane crash (they are detached
        session leaders). On restart we re-attach to processes that still exist
        (matching PID + start time to defeat PID reuse), re-apply PAUSED /
        QUARANTINED freezes, restart egress listeners, and mark sandboxes whose
        runtime vanished as DESTROYED. Idempotency keys left half-finished by a
        crash are released so clients can safely retry.
        """
        from .runtime import proc_starttime
        log = []
        for sb in self.store.list_sandboxes():
            sid = sb["id"]
            pid = sb["runtime_pid"]
            alive = bool(pid) and proc_starttime(pid) == sb["runtime_start"]
            if sb["state"] == "CREATED":
                if alive:
                    try:
                        os.killpg(sb["pgid"], 9)
                    except (ProcessLookupError, PermissionError):
                        pass
                self.store.transition(sid, "DESTROYED", detail="recovery: incomplete create")
                log.append({"sandbox_id": sid, "action": "marked DESTROYED (incomplete create)"})
                continue
            if not alive:
                self.store.transition(sid, "DESTROYED", detail="recovery: runtime process gone")
                self.proxy.stop(sid)
                log.append({"sandbox_id": sid, "action": f"marked DESTROYED (was {sb['state']}, runtime gone)"})
                continue
            h = {"backend": self.backend.name, "pid": pid, "pgid": sb["pgid"], "start": sb["runtime_start"],
                 "ns_pid": self._find_ns_pid(pid), "popen": None}
            self.handles[sid] = h
            os.makedirs(self.sockdir(sid), exist_ok=True)
            self.proxy.listen(sid, os.path.join(self.sockdir(sid), "egress.sock"))
            if sb["state"] in ("PAUSED", "QUARANTINED"):
                self.backend.pause(h)
            elif sb["state"] == "RUNNING" and proc_state(h["ns_pid"]) in ("T", "t"):
                self.backend.resume(h)
            log.append({"sandbox_id": sid, "action": f"re-attached ({sb['state']})"})
        with self.store._lock:
            self.store.db.execute("DELETE FROM idempotency WHERE response IS NULL")
        for e in log:
            self.store.event(e["sandbox_id"], "recovery", e["action"])
        self.recovery_log = log
        return log

    def _find_ns_pid(self, pid: int) -> int:
        # bwrap forks: outer monitor -> inner bwrap inside the new pid ns -> init
        from .runtime import descendants
        kids = [p for p in descendants(pid) if p != pid]
        for p in kids:
            try:
                with open(f"/proc/{p}/cmdline", "rb") as f:
                    if f.read().startswith(b"bwrap"):
                        return p
            except OSError:
                pass
        return kids[0] if kids else pid

    def close(self, kill_sandboxes: bool = False) -> None:
        if kill_sandboxes:
            for sid in list(self.handles):
                try:
                    self.destroy(sid)
                except ForkGuardError:
                    pass
        self.proxy.close()


def redact(obj, canaries: dict):
    """Replace full canary values in reports with a short fingerprint."""
    text = json.dumps(obj)
    for name, val in canaries.items():
        if val:
            text = text.replace(val, f"{val[:6]}...[canary:{name}]")
            q = json.dumps(val)[1:-1]
            text = text.replace(q, f"{val[:6]}...[canary:{name}]")
    return json.loads(text)


def report_markdown(rep: dict) -> str:
    L = [f"# ForkGuard IOC & Behavior Report: {rep['sandbox_id']}", "",
         f"- **Verdict:** {rep['verdict']}", f"- **Sandbox state:** {rep['state']}"]
    if rep.get("parent_id"):
        L.append(f"- **Forked from:** {rep['parent_id']} @ {rep['forked_from_snapshot']}")
    L += ["", "## Tripped canaries", ""]
    L += [f"- {c['name']} (synthetic canary credential seen in outbound traffic)" for c in rep["tripped_canaries"]] or ["- none"]
    L += ["", "## Alerts", ""]
    L += [f"- {a['severity']} {a['kind']}: {json.dumps(a['detail'])}" for a in rep["alerts"]] or ["- none"]
    L += ["", "## Contacted domains", "", "| Domain | Allowed | Denied | Quarantined |", "|---|---|---|---|"]
    L += [f"| {h} | {d['allowed']} | {d['denied']} | {d['quarantined']} |" for h, d in rep["contacted_domains"].items()] or ["| none | | | |"]
    fd = rep["filesystem_diff"]
    L += ["", "## Filesystem diff (vs baseline)", ""]
    for k in ("created", "modified", "deleted"):
        L.append(f"- **{k}** ({len(fd.get(k, []))}): " + (", ".join(f"{p}" for p in fd.get(k, [])) or "none"))
    L += ["", "## Egress log", "", "| Time | Method | Host | Path | Decision | Reason |", "|---|---|---|---|---|---|"]
    for g in rep["egress_log"]:
        t = time.strftime("%H:%M:%S", time.localtime(g["ts"]))
        L.append(f"| {t} | {g['method']} | {g['host']} | {g['path'] or ''} | {g['decision']} | {g['reason']} |")
    L += ["", "## Timeline", ""]
    L += [f"- {i['time']} [{i['type']}] {i['event']} {i['detail'] or ''}".rstrip() for i in rep["timeline"]]
    L.append("")
    return "\n".join(L)
