"""Copy-on-write snapshots, instant forks and filesystem diffing.

Each sandbox workspace is an OverlayFS mount created by bubblewrap:

    lower dirs  = immutable snapshot layers (oldest first)
    upper dir   = this sandbox's private writes (copy-ups, whiteouts)

A snapshot pauses nothing by itself; the manager freezes the sandbox first,
then copies the upper dir (including overlay whiteouts and opaque-dir markers)
into a new immutable layer. The snapshot is the ordered list of layers
[lower..., copied upper]. A fork starts a new sandbox whose lower dirs are
exactly that list and whose upper dir is empty, so it sees the snapshot's
files but its writes never touch the parent. Cost is proportional to the
bytes the sandbox changed, not the size of the tree.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess

OPAQUE = "user.overlay.opaque"


def is_whiteout(path: str) -> bool:
    st = os.lstat(path)
    return stat.S_ISCHR(st.st_mode) and st.st_rdev == 0


def is_opaque(path: str) -> bool:
    try:
        return os.getxattr(path, OPAQUE) == b"y"
    except OSError:
        return False


def copy_layer(src: str, dst: str) -> None:
    """Copy an overlay upper dir, preserving whiteouts, symlinks and xattrs."""
    subprocess.run(["cp", "-a", src + "/.", dst], check=True)


def _hash_entry(path: str) -> dict:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        target = os.readlink(path)
        return {"type": "symlink", "sha256": hashlib.sha256(target.encode()).hexdigest(), "target": target}
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return {"type": "file", "sha256": h.hexdigest(), "size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode))}


def merged_manifest(layers: list[str]) -> dict:
    """Return {relative_path: entry} for the merged view of overlay layers (lowest first)."""
    view: dict[str, dict] = {}

    def drop(rel: str):
        view.pop(rel, None)
        prefix = rel + "/"
        for k in [k for k in view if k.startswith(prefix)]:
            view.pop(k, None)

    def apply(layer: str, base: str, rel_base: str):
        try:
            names = sorted(os.listdir(base))
        except FileNotFoundError:
            return
        for name in names:
            full = os.path.join(base, name)
            rel = f"{rel_base}/{name}" if rel_base else name
            if is_whiteout(full):
                drop(rel)
                continue
            st = os.lstat(full)
            if stat.S_ISDIR(st.st_mode):
                if is_opaque(full) or (rel in view and view[rel]["type"] != "dir"):
                    drop(rel)
                view[rel] = {"type": "dir"}
                apply(layer, full, rel)
            else:
                if rel in view and view[rel]["type"] == "dir":
                    drop(rel)
                view[rel] = _hash_entry(full)

    for layer in layers:
        apply(layer, layer, "")
    return view


def diff_manifests(before: dict, after: dict) -> dict:
    created = sorted(p for p in after if p not in before)
    deleted = sorted(p for p in before if p not in after)
    modified = sorted(
        p for p in after
        if p in before and (before[p].get("sha256"), before[p]["type"]) != (after[p].get("sha256"), after[p]["type"])
    )
    return {"created": created, "modified": modified, "deleted": deleted}


def layer_stats(path: str) -> dict:
    files = 0
    size = 0
    for root, dirs, fs in os.walk(path):
        for f in fs:
            files += 1
            try:
                size += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return {"entries": files, "bytes": size}


def remove_tree(path: str) -> None:
    if not os.path.isdir(path):
        return
    subprocess.run(["chmod", "-R", "u+rwx", path], capture_output=True)  # overlay workdirs are mode 000
    for root, dirs, _ in os.walk(path):
        for d in dirs:
            try:
                os.chmod(os.path.join(root, d), 0o700)
            except OSError:
                pass
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)
