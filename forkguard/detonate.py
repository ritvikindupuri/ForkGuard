"""Detonation workflow for security teams: run a local package, MCP server
directory, or suspicious script inside a ForkGuard sandbox and print the IOC
& behavior report.

Only local paths are accepted. ForkGuard never downloads packages itself.
"""

from __future__ import annotations

import json
import os
import shutil
import time

from .manager import report_markdown, redact

SKIP = {".git", "node_modules", "__pycache__", ".venv"}


def _copy_in(src: str, dst: str) -> int:
    n = 0
    if os.path.isfile(src):
        shutil.copy2(src, os.path.join(dst, os.path.basename(src)))
        return 1
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in SKIP]
        rel = os.path.relpath(root, src)
        for f in files:
            s = os.path.join(root, f)
            if os.path.islink(s):
                continue
            d = os.path.join(dst, rel, f) if rel != "." else os.path.join(dst, f)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(s, d)
            n += 1
    return n


def default_entry(sample_dir: str, single_file: str | None) -> str:
    if single_file:
        name = os.path.basename(single_file)
        if name.endswith(".py"):
            return f"python3 {name}"
        if name.endswith(".js"):
            return f"node {name}"
        return f"sh {name}"
    if os.path.exists(os.path.join(sample_dir, "setup.py")):
        return "python3 setup.py install --user"
    if os.path.exists(os.path.join(sample_dir, "package.json")):
        try:
            with open(os.path.join(sample_dir, "package.json")) as f:
                pkg = json.load(f)
            scripts = pkg.get("scripts", {})
            if "install" in scripts or "preinstall" in scripts or "postinstall" in scripts:
                return "npm install --ignore-registry 2>&1 || npm run postinstall"
            if "start" in scripts:
                return "npm start"
            if pkg.get("main"):
                return f"node {pkg['main']}"
        except (OSError, ValueError):
            pass
    for cand in ("server.py", "main.py", "index.js"):
        if os.path.exists(os.path.join(sample_dir, cand)):
            return ("python3 " if cand.endswith(".py") else "node ") + cand
    return "ls -la"


def detonate(m, args) -> int:
    path = os.path.abspath(args.path)
    if not os.path.exists(path):
        print(f"error: {path} not found")
        return 2
    policy = None
    if args.policy:
        with open(args.policy) as f:
            policy = json.load(f)
    elif args.allow:
        policy = {"default": "deny", "allow": args.allow}
    sb = m.create(policy=policy)
    sid = sb["id"]
    upper = m.upper(sid)
    sample = os.path.join(upper, "sample")
    os.makedirs(sample, exist_ok=True)
    n = _copy_in(path, sample)
    entry = args.entry or default_entry(sample, path if os.path.isfile(path) else None)
    print(f"[forkguard] sandbox {sid} booted ({m.backend.name}); seeded {len(sb['env_visible_to_sandbox'])} env vars incl. synthetic canaries")
    print(f"[forkguard] copied {n} sample file(s) into /workspace/sample")
    print(f"[forkguard] detonating: cd sample && {entry}")
    t0 = time.time()
    r = m.exec(sid, f"cd sample && timeout {int(args.timeout)} sh -c {_shq(entry)}", timeout=args.timeout + 5)
    if r["stdout"].strip():
        print("--- sample stdout ---\n" + r["stdout"].rstrip())
    if r["stderr"].strip():
        print("--- sample stderr ---\n" + r["stderr"].rstrip())
    time.sleep(0.2)
    state = m.store.get_sandbox(sid)["state"]
    rep = m.write_report(sid)
    print(f"[forkguard] sample finished exit={r['exit_code']} in {round((time.time() - t0) * 1000)} ms; sandbox state={state}")
    print()
    print(report_markdown(redact(m.forensics(sid), m.store.get_sandbox(sid)["canaries"] or {})))
    print(f"[forkguard] report: {rep['report_files']['md']}")
    if not args.keep:
        m.destroy(sid)
    m.close()
    return 2 if rep["verdict"] != "NO_THREAT_OBSERVED" else 0


def _shq(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"
