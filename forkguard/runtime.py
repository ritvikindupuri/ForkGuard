"""Pluggable runtime backends.

LinuxBwrapBackend (implemented, tested): bubblewrap with --unshare-all
(user, pid, net, ipc, uts, cgroup namespaces), a read-only host /usr, a
private /proc, /dev and /tmp, an OverlayFS workspace at /workspace, cleared
environment, rlimits, and a dedicated process group. The sandbox network
namespace has no external interface, so direct egress is impossible; the only
path out is the in-sandbox bridge to the host egress proxy.

FirecrackerBackend (interface only): documents how the same lifecycle maps
onto KVM microVMs in production. It refuses to start without /dev/kvm.
"""

from __future__ import annotations

import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import time
from abc import ABC, abstractmethod

from .errors import RuntimeUnavailable

HERE = os.path.dirname(os.path.abspath(__file__))

DEFAULT_LIMITS = {
    "cpu_seconds": 600,            # RLIMIT_CPU
    "address_space_mb": 2048,      # RLIMIT_AS
    "file_size_mb": 256,           # RLIMIT_FSIZE
    "open_files": 1024,            # RLIMIT_NOFILE
    # RLIMIT_NPROC is intentionally not lowered: Linux counts it per real UID,
    # so a small value would throttle every process of the host user. A PID
    # cgroup (pids.max) is the production control; see README "Known limits".
}


def proc_starttime(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/stat") as f:
            data = f.read()
        return data[data.rfind(")") + 2:].split()[19]
    except (OSError, IndexError):
        return None


def proc_state(pid: int) -> str | None:
    try:
        with open(f"/proc/{pid}/stat") as f:
            data = f.read()
        return data[data.rfind(")") + 2:].split()[0]
    except (OSError, IndexError):
        return None


def descendants(root: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat") as f:
                data = f.read()
            ppid = int(data[data.rfind(")") + 2:].split()[1])
        except (OSError, IndexError, ValueError):
            continue
        children.setdefault(ppid, []).append(int(name))
    out, stack = [], [root]
    while stack:
        p = stack.pop()
        out.append(p)
        stack.extend(children.get(p, []))
    return out


class RuntimeBackend(ABC):
    name = "abstract"

    @abstractmethod
    def available(self) -> tuple[bool, str]: ...

    @abstractmethod
    def start(self, spec: dict) -> dict: ...

    @abstractmethod
    def exec(self, handle: dict, argv: list[str], env: dict, timeout: float = 30) -> dict: ...

    @abstractmethod
    def pause(self, handle: dict) -> None: ...

    @abstractmethod
    def resume(self, handle: dict) -> None: ...

    @abstractmethod
    def kill(self, handle: dict) -> None: ...

    @abstractmethod
    def alive(self, handle: dict) -> bool: ...


class LinuxBwrapBackend(RuntimeBackend):
    name = "linux-bwrap"

    def available(self) -> tuple[bool, str]:
        if not shutil.which("bwrap") or not shutil.which("nsenter"):
            return False, "bubblewrap or nsenter not installed"
        r = subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin",
                            "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64", "--proc", "/proc",
                            "true"], capture_output=True, text=True)
        if r.returncode != 0:
            return False, f"bwrap --unshare-all failed: {r.stderr.strip()}"
        return True, "bubblewrap user/pid/net/ipc/uts namespaces + overlayfs"

    @staticmethod
    def _ro_binds() -> list[str]:
        args = []
        for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if os.path.exists(p):
                args += ["--ro-bind", p, p]
        for p in ("/etc/ssl", "/etc/alternatives", "/etc/ld.so.cache", "/etc/localtime"):
            if os.path.exists(p):
                args += ["--ro-bind", p, p]
        return args

    def start(self, spec: dict) -> dict:
        """spec: upper, work, lowers[], sockdir, token, env, limits."""
        limits = {**DEFAULT_LIMITS, **(spec.get("limits") or {})}

        def set_limits():
            resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu_seconds"], limits["cpu_seconds"] + 5))
            mem = int(limits["address_space_mb"]) << 20
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
            fs = int(limits["file_size_mb"]) << 20
            resource.setrlimit(resource.RLIMIT_FSIZE, (fs, fs))
            resource.setrlimit(resource.RLIMIT_NOFILE, (limits["open_files"], limits["open_files"]))
            os.setsid()

        os.makedirs(spec["work"], exist_ok=True)
        info_r, info_w = os.pipe()
        cmd = ["bwrap", "--unshare-all", "--cap-drop", "ALL", "--hostname", "sandbox"]
        cmd += self._ro_binds()
        cmd += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/run/fg"]
        cmd += ["--bind", spec["sockdir"], "/run/fg"]
        cmd += ["--ro-bind", os.path.join(HERE, "bridge.py"), "/run/fg/bridge.py"]
        for lower in (spec["lowers"] or [spec["empty_layer"]]):
            cmd += ["--overlay-src", lower]
        cmd += ["--overlay", spec["upper"], spec["work"], "/workspace", "--chdir", "/workspace"]
        cmd += ["--clearenv", "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin", "--setenv", "HOME", "/workspace"]
        cmd += ["--setenv", "FG_PROXY_TOKEN", spec["token"]]
        for k, v in (spec.get("env") or {}).items():
            cmd += ["--setenv", k, str(v)]
        cmd += ["--info-fd", str(info_w), "/usr/bin/python3", "-u", "/run/fg/bridge.py"]
        log = open(spec["upper"].rstrip("/") + ".log", "ab")
        proc = subprocess.Popen(cmd, pass_fds=(info_w,), preexec_fn=set_limits, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=log, close_fds=True)
        os.close(info_w)
        with os.fdopen(info_r) as f:
            info_raw = f.read()
        try:
            child = json.loads(info_raw)["child-pid"]
        except (ValueError, KeyError):
            proc.wait(timeout=5)
            raise RuntimeUnavailable(f"sandbox failed to start: {open(spec['upper'].rstrip('/') + '.log').read()[-500:]}")
        handle = {"backend": self.name, "pid": proc.pid, "ns_pid": child, "pgid": proc.pid,
                  "start": proc_starttime(proc.pid), "popen": proc}
        ready = os.path.join(spec["upper"], ".fg-bridge-ready")
        deadline = time.time() + 10
        while not os.path.exists(ready):
            if proc.poll() is not None:
                raise RuntimeUnavailable("sandbox bridge exited during startup")
            if time.time() > deadline:
                self.kill(handle)
                raise RuntimeUnavailable("sandbox bridge did not become ready")
            time.sleep(0.005)
        os.remove(ready)
        return handle

    def alive(self, handle: dict) -> bool:
        pid = handle.get("pid")
        if not pid:
            return False
        popen = handle.get("popen")
        if popen is not None and popen.poll() is not None:
            return False
        return proc_starttime(pid) == handle.get("start") and proc_starttime(pid) is not None

    def exec(self, handle: dict, argv: list[str], env: dict, timeout: float = 30) -> dict:
        cmd = ["nsenter", "-t", str(handle["ns_pid"]), "-U", "-p", "-n", "-m", "-i", "--preserve-credentials", "--wdns=/workspace", "--",
               "/usr/bin/env", "-i", f"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/workspace"]
        cmd += [f"{k}={v}" for k, v in env.items()]
        if isinstance(argv, str):
            cmd += ["/bin/sh", "-c", argv]
        else:
            cmd += list(argv)
        t0 = time.time()
        p = subprocess.Popen(cmd, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, start_new_session=True)
        try:
            out, err = p.communicate(timeout=timeout)
            code = p.returncode
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            out, err = p.communicate()
            code = 124
            err += "\n[forkguard] exec timed out"
        return {"exit_code": code, "stdout": out[-200_000:], "stderr": err[-200_000:],
                "duration_ms": round((time.time() - t0) * 1000, 2)}

    def _signal_tree(self, handle: dict, sig: int) -> None:
        try:
            os.killpg(handle["pgid"], sig)
        except ProcessLookupError:
            return
        for pid in descendants(handle["pid"]):  # catch children that changed process group
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass

    def pause(self, handle: dict) -> None:
        self._signal_tree(handle, signal.SIGSTOP)

    def resume(self, handle: dict) -> None:
        self._signal_tree(handle, signal.SIGCONT)

    def frozen(self, handle: dict) -> bool:
        return proc_state(handle["ns_pid"]) in ("T", "t")

    def kill(self, handle: dict) -> None:
        if not handle.get("pid"):
            return
        self._signal_tree(handle, signal.SIGCONT)
        self._signal_tree(handle, signal.SIGKILL)
        popen = handle.get("popen")
        if popen is not None:
            try:
                popen.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass


class FirecrackerBackend(RuntimeBackend):
    """Production VM backend interface (not implemented on this host: no /dev/kvm).

    Mapping of the ForkGuard lifecycle onto Firecracker microVMs:
      start     boot a microVM from a read-only rootfs + per-sandbox dm-thin/overlay data volume
      exec      vsock agent inside the guest runs commands
      pause     PATCH /vm {"state": "Paused"} (vCPUs stopped, memory preserved)
      resume    PATCH /vm {"state": "Resumed"}
      snapshot  pause + PUT /snapshot/create (memory + vmstate) and a volume snapshot
      fork      restore many microVMs from one snapshot (copy-on-write memory via MAP_PRIVATE)
      egress    TAP device per VM into a per-tenant network namespace, egress filtered by nftables/eBPF
    """

    name = "firecracker"

    def available(self) -> tuple[bool, str]:
        if not os.path.exists("/dev/kvm"):
            return False, "/dev/kvm not present on this host"
        if not shutil.which("firecracker"):
            return False, "firecracker binary not installed"
        return True, "kvm available"

    def _nope(self):
        raise RuntimeUnavailable("FirecrackerBackend is an interface placeholder; " + self.available()[1])

    def start(self, spec): self._nope()
    def exec(self, handle, argv, env, timeout=30): self._nope()
    def pause(self, handle): self._nope()
    def resume(self, handle): self._nope()
    def kill(self, handle): self._nope()
    def alive(self, handle): return False


BACKENDS = {"linux-bwrap": LinuxBwrapBackend, "firecracker": FirecrackerBackend}
