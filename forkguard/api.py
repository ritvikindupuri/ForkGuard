"""JSON REST API (stdlib http.server) in front of the ForkGuard manager."""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .errors import ForkGuardError

ROUTES = [
    ("POST", r"/v1/sandboxes", "create"),
    ("GET", r"/v1/sandboxes", "list"),
    ("GET", r"/v1/sandboxes/(?P<sid>[\w-]+)", "get"),
    ("DELETE", r"/v1/sandboxes/(?P<sid>[\w-]+)", "destroy"),
    ("POST", r"/v1/sandboxes/(?P<sid>[\w-]+)/exec", "exec"),
    ("POST", r"/v1/sandboxes/(?P<sid>[\w-]+)/pause", "pause"),
    ("POST", r"/v1/sandboxes/(?P<sid>[\w-]+)/resume", "resume"),
    ("POST", r"/v1/sandboxes/(?P<sid>[\w-]+)/snapshots", "snapshot"),
    ("GET", r"/v1/sandboxes/(?P<sid>[\w-]+)/snapshots", "snapshots"),
    ("POST", r"/v1/sandboxes/(?P<sid>[\w-]+)/fork", "fork"),
    ("GET", r"/v1/sandboxes/(?P<sid>[\w-]+)/diff", "diff"),
    ("GET", r"/v1/sandboxes/(?P<sid>[\w-]+)/alerts", "alerts"),
    ("GET", r"/v1/sandboxes/(?P<sid>[\w-]+)/forensics", "forensics"),
    ("POST", r"/v1/upstreams", "upstream"),
    ("GET", r"/v1/health", "health"),
]


def make_handler(manager):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ForkGuard/0.1"

        def log_message(self, *a):
            pass

        def _send(self, status, obj):
            body = json.dumps(obj, indent=2).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _dispatch(self, method):
            path = self.path.split("?")[0].rstrip("/") or "/"
            for m, pattern, action in ROUTES:
                match = re.fullmatch(pattern, path)
                if match and m == method:
                    n = int(self.headers.get("Content-Length") or 0)
                    try:
                        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                    except ValueError:
                        return self._send(400, {"error": "invalid JSON"})
                    idem = self.headers.get("Idempotency-Key")
                    try:
                        status, out = self._call(action, match.groupdict().get("sid"), body, idem)
                        return self._send(status, out)
                    except ForkGuardError as e:
                        return self._send(e.status, {"error": str(e), "type": type(e).__name__})
                    except Exception as e:  # noqa: BLE001
                        return self._send(500, {"error": str(e), "type": type(e).__name__})
            return self._send(404, {"error": f"no route for {method} {path}"})

        def _call(self, action, sid, body, idem):
            M = manager
            if action == "create":
                existed = bool(idem) and M.store._rows("SELECT 1 FROM idempotency WHERE scope='create' AND key=?", (idem,))
                out = M.create(policy=body.get("policy"), env=body.get("env"), limits=body.get("limits"),
                               files=body.get("files"), idempotency_key=idem)
                return (200 if existed or out.get("idempotent_replay") else 201), out
            if action == "list":
                return 200, {"sandboxes": [M.describe(s["id"]) for s in M.store.list_sandboxes()]}
            if action == "get":
                return 200, M.describe(sid)
            if action == "destroy":
                return 200, M.destroy(sid)
            if action == "exec":
                cmd = body.get("cmd")
                if cmd is None:
                    raise ForkGuardError("body must include 'cmd'")
                return 200, M.exec(sid, cmd, timeout=float(body.get("timeout", 30)), idempotency_key=idem)
            if action == "pause":
                return 200, M.pause(sid)
            if action == "resume":
                return 200, M.resume(sid)
            if action == "snapshot":
                return 201, M.snapshot(sid, label=body.get("label"), idempotency_key=idem)
            if action == "snapshots":
                M.store.get_sandbox(sid)
                return 200, {"snapshots": M.store.list_snapshots(sid)}
            if action == "fork":
                return 201, M.fork(sid, snapshot_id=body.get("snapshot_id"), idempotency_key=idem)
            if action == "diff":
                return 200, M.diff(sid)
            if action == "alerts":
                M.store.get_sandbox(sid)
                return 200, {"alerts": M.store.alerts(sid)}
            if action == "forensics":
                M.store.get_sandbox(sid)
                return 200, M.write_report(sid)
            if action == "upstream":
                M.store.set_upstream(body["host"], body["target"])
                return 200, {"upstreams": M.store.upstreams()}
            if action == "health":
                return 200, {"ok": True, "backend": M.backend.name}
            raise ForkGuardError("unhandled")

        def do_GET(self): self._dispatch("GET")
        def do_POST(self): self._dispatch("POST")
        def do_DELETE(self): self._dispatch("DELETE")

    return Handler


def serve(manager, host="127.0.0.1", port=8787) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), make_handler(manager))
    srv.daemon_threads = True
    return srv
