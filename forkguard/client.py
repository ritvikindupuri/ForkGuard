"""Thin Python SDK for the ForkGuard REST API (stdlib only)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request


class ForkGuardError(Exception):
    def __init__(self, status, payload):
        super().__init__(f"HTTP {status}: {payload}")
        self.status = status
        self.payload = payload


class ForkGuardClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8787", timeout: float = 60):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _req(self, method, path, body=None, idempotency_key=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if idempotency_key:
            req.add_header("Idempotency-Key", idempotency_key)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise ForkGuardError(e.code, json.loads(e.read() or b"{}")) from None

    def create(self, policy=None, env=None, files=None, limits=None, idempotency_key=None):
        body = {k: v for k, v in {"policy": policy, "env": env, "files": files, "limits": limits}.items() if v is not None}
        return self._req("POST", "/v1/sandboxes", body, idempotency_key)

    def list(self): return self._req("GET", "/v1/sandboxes")
    def get(self, sid): return self._req("GET", f"/v1/sandboxes/{sid}")
    def exec(self, sid, cmd, timeout=30, idempotency_key=None):
        return self._req("POST", f"/v1/sandboxes/{sid}/exec", {"cmd": cmd, "timeout": timeout}, idempotency_key)
    def pause(self, sid): return self._req("POST", f"/v1/sandboxes/{sid}/pause", {})
    def resume(self, sid): return self._req("POST", f"/v1/sandboxes/{sid}/resume", {})
    def snapshot(self, sid, label=None, idempotency_key=None):
        return self._req("POST", f"/v1/sandboxes/{sid}/snapshots", {"label": label}, idempotency_key)
    def snapshots(self, sid): return self._req("GET", f"/v1/sandboxes/{sid}/snapshots")
    def fork(self, sid, snapshot_id=None, idempotency_key=None):
        return self._req("POST", f"/v1/sandboxes/{sid}/fork", {"snapshot_id": snapshot_id}, idempotency_key)
    def diff(self, sid): return self._req("GET", f"/v1/sandboxes/{sid}/diff")
    def alerts(self, sid): return self._req("GET", f"/v1/sandboxes/{sid}/alerts")
    def forensics(self, sid): return self._req("GET", f"/v1/sandboxes/{sid}/forensics")
    def destroy(self, sid): return self._req("DELETE", f"/v1/sandboxes/{sid}")
    def set_upstream(self, host, target): return self._req("POST", "/v1/upstreams", {"host": host, "target": target})
