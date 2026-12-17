"""Credential-isolating, policy-enforcing egress proxy with canary tripwires.

One Unix-socket listener per sandbox. The sandbox can only reach it through
the bridge inside its own network namespace, and each connection must start
with the sandbox's token.

For every plain-HTTP proxy request the proxy:
  1. scans the request line, headers and body for this sandbox's synthetic
     canary values -> CANARY_EXFIL alert + automatic quarantine;
  2. enforces the per-sandbox domain/path allowlist and denylist
     -> DENY (HTTP 403); repeated denials -> POLICY_VIOLATION + quarantine;
  3. swaps opaque placeholder tokens for the real host-side secret, but only
     when the destination host+path is allowed for that credential;
  4. forwards to the upstream (a mapped local mock/mirror, or the real host
     if external egress is enabled) and redacts any real secret echoed back.

HTTPS CONNECT tunnels are filtered by host only (the payload is encrypted),
and canary scanning covers the CONNECT request itself. See README limits.
"""

from __future__ import annotations

import http.client
import os
import selectors
import socket
import socketserver
import threading
import time
import urllib.parse

HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailer", "transfer-encoding", "upgrade"}
MAX_BODY = 10 << 20


def host_matches(host: str, pattern: str) -> bool:
    host, pattern = host.lower().rstrip("."), pattern.lower()
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


def rule_matches(rule, host: str, path: str) -> bool:
    if isinstance(rule, str):
        h, _, p = rule.partition("/")
        p = "/" + p if p else ""
    else:
        h, p = rule.get("host", ""), rule.get("path", "")
    return host_matches(host, h) and (not p or path.startswith(p))


def evaluate_policy(policy: dict, host: str, path: str) -> tuple[bool, str]:
    for rule in policy.get("deny", []):
        if rule_matches(rule, host, path):
            return False, "denylist match"
    allow = policy.get("allow", [])
    for rule in allow:
        if rule_matches(rule, host, path):
            return True, "allowlist match"
    if policy.get("default", "deny") == "allow":
        return True, "default allow"
    return False, "not in allowlist"


class _UnixServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, proxy, sid):
        self.proxy = proxy
        self.sid = sid
        super().__init__(path, _Handler)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.proxy.handle_conn(self.request, self.server.sid)


class EgressProxy:
    def __init__(self, manager, allow_external: bool | None = None, deny_threshold: int = 3):
        self.m = manager
        self.allow_external = (os.environ.get("FORKGUARD_ALLOW_EXTERNAL", "0") == "1") if allow_external is None else allow_external
        self.deny_threshold = deny_threshold
        self.servers: dict[str, _UnixServer] = {}
        self._lock = threading.Lock()

    # ---- listeners -----------------------------------------------------
    def listen(self, sid: str, sock_path: str) -> None:
        with self._lock:
            if sid in self.servers:
                return
            if os.path.exists(sock_path):
                os.remove(sock_path)
            srv = _UnixServer(sock_path, self, sid)
            os.chmod(sock_path, 0o600)
            self.servers[sid] = srv
        threading.Thread(target=srv.serve_forever, daemon=True, name=f"egress-{sid}").start()

    def stop(self, sid: str) -> None:
        with self._lock:
            srv = self.servers.pop(sid, None)
        if srv:
            srv.shutdown()
            srv.server_close()

    def close(self) -> None:
        for sid in list(self.servers):
            self.stop(sid)

    # ---- protocol ------------------------------------------------------
    @staticmethod
    def _read_head(rfile):
        line = rfile.readline(65536)
        if not line:
            return None, []
        headers = []
        while True:
            h = rfile.readline(65536)
            if h in (b"\r\n", b"\n", b""):
                break
            headers.append(h)
        return line, headers

    @staticmethod
    def _read_body(rfile, headers: list[bytes]) -> bytes:
        hdr = {}
        for h in headers:
            k, _, v = h.decode("latin-1").partition(":")
            hdr[k.strip().lower()] = v.strip()
        if hdr.get("transfer-encoding", "").lower() == "chunked":
            body = b""
            while True:
                size = int(rfile.readline(64).split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while rfile.readline(65536) not in (b"\r\n", b"\n", b""):
                        pass
                    break
                body += rfile.read(size)
                rfile.read(2)
                if len(body) > MAX_BODY:
                    break
            return body
        n = int(hdr.get("content-length", "0") or 0)
        return rfile.read(min(n, MAX_BODY)) if n else b""

    @staticmethod
    def _reply(conn, status: int, reason: str, body: bytes, ctype="text/plain"):
        conn.sendall(f"HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                     f"Connection: close\r\nX-ForkGuard-Decision: {reason}\r\n\r\n".encode() + body)

    def handle_conn(self, conn: socket.socket, sid: str) -> None:
        conn.settimeout(30)
        rfile = conn.makefile("rb")
        try:
            preamble = rfile.readline(256).decode("latin-1").strip()
            sb = self.m.store.get_sandbox(sid)
            if preamble != f"FG1 {sb['proxy_token']}":
                self.m.store.log_egress(sid, None, None, None, "DENY", "bad proxy token")
                return
            while True:
                line, headers = self._read_head(rfile)
                if not line:
                    return
                try:
                    method, target, version = line.decode("latin-1").strip().split(" ", 2)
                except ValueError:
                    return
                if method.upper() == "CONNECT":
                    self._connect(conn, rfile, sid, target, headers)
                    return
                body = self._read_body(rfile, headers)
                keep = self._http(conn, sid, method, target, version, headers, body)
                if not keep:
                    return
        except (OSError, ValueError):
            return
        finally:
            try:
                rfile.close()
            except OSError:
                pass

    def _canary_hit(self, sb, blob: bytes):
        text = blob.decode("latin-1")
        unq = urllib.parse.unquote(text)
        for name, value in (sb.get("canaries") or {}).items():
            if value and (value in text or value in unq):
                return name
        return None

    def _http(self, conn, sid, method, target, version, headers, body) -> bool:
        sb = self.m.store.get_sandbox(sid)
        url = urllib.parse.urlsplit(target)
        host = (url.hostname or "").lower()
        port = url.port or 80
        path = url.path or "/"
        full_path = path + (("?" + url.query) if url.query else "")
        if url.scheme and url.scheme != "http":
            self.m.store.log_egress(sid, method, host, full_path, "DENY", f"unsupported scheme {url.scheme}")
            self._reply(conn, 403, "DENY", b"forkguard: unsupported scheme\n")
            return False
        if not host:
            for h in headers:
                if h.lower().startswith(b"host:"):
                    host = h.split(b":", 1)[1].decode().strip().split(":")[0].lower()

        hit = self._canary_hit(sb, target.encode("latin-1") + b"".join(headers) + body)
        if hit:
            self.m.store.log_egress(sid, method, host, full_path, "QUARANTINE", f"canary {hit} in outbound request", canary_hit=hit)
            self._reply(conn, 403, "QUARANTINE", b"forkguard: canary credential detected; sandbox quarantined\n")
            self.m.quarantine(sid, "CANARY_EXFIL", {"canary": hit, "method": method, "host": host, "path": full_path})
            return False

        allowed, why = evaluate_policy(sb["policy"], host, path)
        if sb["state"] == "QUARANTINED":
            allowed, why = False, "sandbox quarantined"
        if not allowed:
            self.m.store.log_egress(sid, method, host, full_path, "DENY", why)
            self._reply(conn, 403, "DENY", f"forkguard: egress denied ({why})\n".encode())
            if sb["state"] == "RUNNING" or sb["state"] == "PAUSED":
                if self.m.store.bump_deny(sid) >= self.deny_threshold:
                    self.m.quarantine(sid, "POLICY_VIOLATION", {"denials": self.deny_threshold, "host": host, "path": full_path})
            return False

        # credential injection: placeholder -> real secret, only for bound host+path
        injected = []
        new_headers = []
        for h in headers:
            k, _, v = h.decode("latin-1").partition(":")
            if k.strip().lower() in HOP:
                continue
            new_headers.append([k.strip(), v.strip()])
        for cred in sb["policy"].get("credentials", []):
            ph = (sb.get("placeholders") or {}).get(cred["name"])
            secret = self.m.secrets.get(cred["name"])
            if not ph or not secret:
                continue
            bound = any(rule_matches(r, host, path) for r in cred.get("inject_for", [{"host": cred.get("host", "")}]))
            for pair in new_headers:
                if ph in pair[1]:
                    if bound:
                        pair[1] = pair[1].replace(ph, secret)
                        injected.append(cred["name"])
            if ph in body.decode("latin-1") and bound:
                body = body.replace(ph.encode(), secret.encode())
                injected.append(cred["name"])

        upstream = self.m.store.upstreams().get(host)
        if upstream:
            uh, _, up = upstream.partition(":")
            dest = (uh, int(up or 80))
        elif self.allow_external:
            dest = (host, port)
        else:
            self.m.store.log_egress(sid, method, host, full_path, "ALLOW", "allowed but no upstream reachable (external egress disabled)",
                                    injected=",".join(injected) or None)
            self._reply(conn, 502, "NO_UPSTREAM", b"forkguard: allowed by policy, but external egress is disabled on this host\n")
            return False

        out_headers = {k: v for k, v in new_headers}
        out_headers["Host"] = host if port == 80 else f"{host}:{port}"
        out_headers["Connection"] = "close"
        if body:
            out_headers["Content-Length"] = str(len(body))
        try:
            c = http.client.HTTPConnection(dest[0], dest[1], timeout=20)
            c.request(method, full_path, body=body or None, headers=out_headers)
            resp = c.getresponse()
            data = resp.read()
            status, reason = resp.status, resp.reason
            rh = resp.getheaders()
            c.close()
        except OSError as e:
            self.m.store.log_egress(sid, method, host, full_path, "ALLOW", f"upstream error: {e}", injected=",".join(injected) or None)
            self._reply(conn, 502, "UPSTREAM_ERROR", f"forkguard: upstream error {e}\n".encode())
            return False

        secrets = [self.m.secrets[n] for n in injected if n in self.m.secrets]
        for s in secrets:  # never let an upstream echo the real secret back into the sandbox
            data = data.replace(s.encode(), b"[forkguard:redacted-secret]")
        self.m.store.log_egress(sid, method, host, full_path, "ALLOW", why, injected=",".join(sorted(set(injected))) or None)
        head = f"HTTP/1.1 {status} {reason}\r\n"
        for k, v in rh:
            if k.lower() in HOP or k.lower() == "content-length":
                continue
            head += f"{k}: {v}\r\n"
        head += f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n"
        conn.sendall(head.encode("latin-1") + data)
        return False

    def _connect(self, conn, rfile, sid, target, headers) -> None:
        sb = self.m.store.get_sandbox(sid)
        host, _, p = target.rpartition(":")
        host = (host or target).strip("[]").lower()
        port = int(p) if p.isdigit() else 443
        hit = self._canary_hit(sb, target.encode() + b"".join(headers))
        if hit:
            self.m.store.log_egress(sid, "CONNECT", host, "", "QUARANTINE", f"canary {hit} in CONNECT", canary_hit=hit)
            self.m.quarantine(sid, "CANARY_EXFIL", {"canary": hit, "method": "CONNECT", "host": host})
            self._reply(conn, 403, "QUARANTINE", b"")
            self.m.quarantine(sid, "CANARY_EXFIL", {"canary": hit, "method": "CONNECT", "host": host})
            return
        allowed, why = evaluate_policy(sb["policy"], host, "/")
        if sb["state"] == "QUARANTINED":
            allowed, why = False, "sandbox quarantined"
        if not allowed:
            self.m.store.log_egress(sid, "CONNECT", host, "", "DENY", why)
            self._reply(conn, 403, "DENY", b"")
            if sb["state"] in ("RUNNING", "PAUSED") and self.m.store.bump_deny(sid) >= self.deny_threshold:
                self.m.quarantine(sid, "POLICY_VIOLATION", {"denials": self.deny_threshold, "host": host})
            return
        upstream = self.m.store.upstreams().get(host)
        if upstream:
            uh, _, up = upstream.partition(":")
            dest = (uh, int(up or 443))
        elif self.allow_external:
            dest = (host, port)
        else:
            self.m.store.log_egress(sid, "CONNECT", host, "", "ALLOW", "allowed but external egress disabled")
            self._reply(conn, 502, "NO_UPSTREAM", b"")
            return
        try:
            remote = socket.create_connection(dest, timeout=20)
        except OSError as e:
            self.m.store.log_egress(sid, "CONNECT", host, "", "ALLOW", f"upstream error: {e}")
            self._reply(conn, 502, "UPSTREAM_ERROR", b"")
            return
        self.m.store.log_egress(sid, "CONNECT", host, "", "ALLOW", why + " (tls tunnel, host-level policy only)")
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        sel = selectors.DefaultSelector()
        sel.register(conn, selectors.EVENT_READ, remote)
        sel.register(remote, selectors.EVENT_READ, conn)
        try:
            while True:
                events = sel.select(timeout=60)
                if not events:
                    break
                for key, _ in events:
                    data = key.fileobj.recv(65536)
                    if not data:
                        return
                    key.data.sendall(data)
        except OSError:
            return
        finally:
            remote.close()
