"""ForkGuard command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .errors import ForkGuardError


def _print(obj):
    print(json.dumps(obj, indent=2, default=str))


def _policy(args) -> dict | None:
    if getattr(args, "policy", None):
        with open(args.policy) as f:
            return json.load(f)
    if getattr(args, "allow", None):
        return {"default": "deny", "allow": args.allow}
    return None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="forkguard", description="ForkGuard: detonation sandboxes for untrusted code, with credential isolation and canary tripwires.")
    p.add_argument("--home", default=None, help="state directory (default $FORKGUARD_HOME or ~/.forkguard)")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("create", help="create and boot a sandbox")
    c.add_argument("--policy", help="JSON policy file: {default, allow:[{host,path}], deny:[...], credentials:[...]}")
    c.add_argument("--allow", action="append", help="allowlisted host or host/path prefix (repeatable)")
    c.add_argument("--file", action="append", default=[], help="seed file SRC[:DEST] copied into /workspace")
    c.add_argument("--idempotency-key")

    e = sub.add_parser("exec", help="run a shell command inside a sandbox")
    e.add_argument("id")
    e.add_argument("command")
    e.add_argument("--timeout", type=float, default=30)
    e.add_argument("--idempotency-key")

    for name in ("pause", "resume", "destroy", "alerts", "diff", "snapshots", "info"):
        sub.add_parser(name).add_argument("id")
    s = sub.add_parser("snapshot", help="copy-on-write snapshot of the workspace")
    s.add_argument("id")
    s.add_argument("--label")
    f = sub.add_parser("fork", help="fork a new sandbox from a snapshot (default: snapshot now)")
    f.add_argument("id")
    f.add_argument("--snapshot")
    fo = sub.add_parser("forensics", help="IOC & behavior report (JSON + Markdown)")
    fo.add_argument("id")
    fo.add_argument("--markdown", action="store_true")
    sub.add_parser("ls", help="list sandboxes")
    u = sub.add_parser("upstream", help="map a hostname to a local mock/mirror host:port")
    u.add_argument("host")
    u.add_argument("target")
    a = sub.add_parser("audit", help="run the isolation self-audit scorecard")
    a.add_argument("--json", action="store_true")
    b = sub.add_parser("bench", help="run latency benchmarks")
    b.add_argument("--iterations", type=int, default=30)
    b.add_argument("--out", default=None)
    sv = sub.add_parser("serve", help="run the REST API")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8787)
    d = sub.add_parser("detonate", help="detonate a local package/script/MCP server directory and print the IOC report")
    d.add_argument("path")
    d.add_argument("--policy")
    d.add_argument("--allow", action="append")
    d.add_argument("--entry", help="command to run (default: auto-detect setup.py / package.json / *.py)")
    d.add_argument("--timeout", type=float, default=60)
    d.add_argument("--keep", action="store_true", help="keep the sandbox (quarantined) for investigation")

    args = p.parse_args(argv)

    if args.cmd == "audit":
        from .audit import format_scorecard, run_audit
        rep = run_audit()
        print(json.dumps(rep, indent=2) if args.json else format_scorecard(rep))
        return 0 if rep["passed"] == rep["total"] else 1
    if args.cmd == "bench":
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from benchmarks.run_bench import run_bench  # type: ignore
        run_bench(iterations=args.iterations, out=args.out)
        return 0

    from .manager import Manager
    try:
        m = Manager(args.home)
    except ForkGuardError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 3

    try:
        if args.cmd == "serve":
            from .api import serve
            srv = serve(m, args.host, args.port)
            print(f"ForkGuard API listening on http://{args.host}:{srv.server_address[1]} (state: {m.root})", flush=True)
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            return 0
        if args.cmd == "create":
            files = {}
            for spec in args.file:
                src, _, dst = spec.partition(":")
                with open(src) as fh:
                    files[dst or os.path.basename(src)] = fh.read()
            _print(m.create(policy=_policy(args), files=files, idempotency_key=args.idempotency_key))
        elif args.cmd == "exec":
            r = m.exec(args.id, args.command, timeout=args.timeout, idempotency_key=args.idempotency_key)
            sys.stdout.write(r["stdout"])
            sys.stderr.write(r["stderr"])
            print(f"[forkguard] exit={r['exit_code']} state={r['state']} {r['duration_ms']} ms", file=sys.stderr)
            return 0 if r["exit_code"] == 0 else 1
        elif args.cmd == "pause":
            _print(m.pause(args.id))
        elif args.cmd == "resume":
            _print(m.resume(args.id))
        elif args.cmd == "destroy":
            _print(m.destroy(args.id))
        elif args.cmd == "snapshot":
            _print(m.snapshot(args.id, label=args.label))
        elif args.cmd == "snapshots":
            _print(m.store.list_snapshots(args.id))
        elif args.cmd == "fork":
            _print(m.fork(args.id, snapshot_id=args.snapshot))
        elif args.cmd == "alerts":
            _print(m.store.alerts(args.id))
        elif args.cmd == "diff":
            _print(m.diff(args.id))
        elif args.cmd == "info":
            _print(m.describe(args.id))
        elif args.cmd == "ls":
            for sb in m.store.list_sandboxes():
                print(f"{sb['id']}  {sb['state']:<12} parent={sb['parent_id'] or '-'}")
        elif args.cmd == "upstream":
            m.store.set_upstream(args.host, args.target)
            _print(m.store.upstreams())
        elif args.cmd == "forensics":
            rep = m.write_report(args.id)
            if args.markdown:
                from .manager import report_markdown, redact
                print(report_markdown(redact(m.forensics(args.id), m.store.get_sandbox(args.id)["canaries"] or {})))
            else:
                _print(rep)
        elif args.cmd == "detonate":
            from .detonate import detonate
            return detonate(m, args)
        m.close()
        return 0
    except ForkGuardError as ex:
        print(f"error: {type(ex).__name__}: {ex}", file=sys.stderr)
        return 2
