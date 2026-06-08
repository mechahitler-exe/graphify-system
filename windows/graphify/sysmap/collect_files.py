"""graphify.sysmap.collect_files — the *files / dirs* collector for `graphify system` (Windows).

Windows port of the macOS files/dirs collector. Same domain, same schema; only the
data source for directory *size* and the *curated catalog* of "interesting" locations
swap from macOS commands/paths to Windows equivalents.

Domain: filesystem. Emits ``dir`` / ``file`` nodes and ``contains`` edges that
reconstruct the directory tree, plus a top-level ``host -contains-> <root>`` edge
for every catalog/deep root so the whole subtree hangs off the machine root.

Two indexing modes (both read-only, both capped):

  * CURATED catalog (always on): ``os.stat`` + a PowerShell recursive size sum for
    a fixed list of important Windows locations (the user profile, Desktop,
    Documents, Downloads, projects, C:\\Program Files, C:\\Program Files (x86),
    C:\\ProgramData). One node each, tagged ``index_mode='curated'``. Missing
    paths are skipped silently.
  * DEEP walk (only when ``opts['deep_roots']`` is non-empty): ``os.walk`` each
    requested root with HARD caps — ``max_files`` (total file/dir node budget for
    this collector), ``max_depth`` (recursion depth), and the shared
    ``helpers.NOISE_DIRS`` skiplist (node_modules / .git / Windows/WinSxS /
    $Recycle.Bin / AppData caches …). Nodes tagged ``index_mode='deep'``.

Contract (see ``helpers`` COLLECTOR CONTRACT): NEVER raise — every filesystem and
subprocess access is wrapped and partial results are returned on any failure.
Reads NAMES + sizes/mtimes ONLY, never file contents. All ids via
``helpers._make_id``; all nodes/edges via ``helpers.build_node`` /
``helpers.build_edge``. An edge is emitted only when BOTH endpoints are in this
collector's own node set (so build never silently drops it).

File-system nodes are host-scoped by construction: their ids embed the absolute
path (``_make_id('fs', <abspath>)``), which already differs across machines, so
no extra host part is needed for uniqueness.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from graphify.sysmap import helpers
from graphify.sysmap.helpers import (
    NOISE_DIRS,  # noqa: F401  (documented part of the contract; used via is_noise_dir)
    _make_id,
    _run_ps,
    build_edge,
    build_node,
    is_noise_dir,
)

# --------------------------------------------------------------------------- #
# Tunables / defaults
# --------------------------------------------------------------------------- #

DEFAULT_MAX_FILES: int = 20000
DEFAULT_MAX_DEPTH: int = 6

# Fixed catalog of "interesting" locations to stat even without a deep walk.
# Windows port of the macOS catalog: per-user dirs (relative to the home/profile
# dir) plus literal absolute system locations. Order matters only for which
# curated node wins if two normalize to the same id (they won't here).
_CURATED_RELATIVE: tuple[str, ...] = (
    "",            # the user profile (home) directory itself
    "Desktop",
    "Documents",
    "Downloads",
    "projects",
)
_CURATED_ABSOLUTE: tuple[str, ...] = (
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
)

# Project markers: presence of any of these in a directory flags is_project=True.
_PROJECT_MARKERS: tuple[str, ...] = (
    ".git",
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    ".hg",
    ".svn",
)

# Per-directory fan-out cap during the deep walk: never emit more than this many
# children of a single directory (protects against pathological flat dirs while
# the global max_files budget protects the total).
_MAX_ENTRIES_PER_DIR: int = 2000


# --------------------------------------------------------------------------- #
# Small, never-raising helpers
# --------------------------------------------------------------------------- #

def _coerce_int(value: Any, default: int) -> int:
    """Best-effort positive-int coercion for an opts value; never raises."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return n if n > 0 else default


def _fs_id(abspath: str) -> str:
    """Stable node id for a filesystem path: ``_make_id('fs', <abspath>)``."""
    return _make_id("fs", abspath)


def _iso_mtime(mtime: float) -> Optional[str]:
    """Convert an epoch mtime to an ISO-8601 UTC string; None on failure."""
    try:
        return datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _du_size_bytes(path: str) -> Optional[int]:
    """Total size of *path* in bytes (whole subtree), guarded. None on failure.

    Windows port of the macOS ``du -sk``: there is no ``du`` on a stock Windows
    box, so sum file lengths recursively via PowerShell. Used for the curated
    catalog so a directory's reported size reflects its whole subtree (os.stat on
    a dir only gives the directory entry size, not its contents). Names/sizes
    only — never file contents. Returns None on any failure (slow/huge trees just
    omit the size rather than crash or hang).
    """
    # -LiteralPath so paths with brackets/spaces are taken verbatim; single-quote
    # and escape any embedded quote for PowerShell. ErrorAction SilentlyContinue
    # so a few unreadable entries don't fail the whole sum.
    safe = path.replace("'", "''")
    cmd = (
        "$s=(Get-ChildItem -LiteralPath '" + safe + "' -Recurse -File "
        "-Force -ErrorAction SilentlyContinue | "
        "Measure-Object -Property Length -Sum).Sum; "
        "if ($null -eq $s) { 0 } else { [int64]$s }"
    )
    out = _run_ps(cmd, timeout=20)
    if not out:
        return None
    field = out.strip().split("\n", 1)[0].strip()
    try:
        # CIM/large numbers may arrive as a string; coerce defensively.
        return int(str(field))
    except (TypeError, ValueError):
        return None


def _stat_meta(path: str, *, is_dir: bool) -> dict[str, Any]:
    """Collect non-secret stat metadata (size, mtime, ext) for *path*.

    Never raises; returns whatever could be read. File contents are NEVER read.
    """
    meta: dict[str, Any] = {}
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        return meta
    if not is_dir:
        meta["size_bytes"] = int(st.st_size)
    iso = _iso_mtime(st.st_mtime)
    if iso:
        meta["mtime"] = iso
    if not is_dir:
        ext = Path(path).suffix
        if ext:
            meta["ext"] = ext
    return meta


def _looks_like_project(dirpath: str, child_names: Optional[list[str]] = None) -> bool:
    """True if *dirpath* contains a project marker (.git, package.json, …).

    Uses an already-listed *child_names* when available to avoid a second
    syscall; otherwise probes each marker path directly. Never raises.
    """
    if child_names is not None:
        names = set(child_names)
        return any(m in names for m in _PROJECT_MARKERS)
    for marker in _PROJECT_MARKERS:
        try:
            if (Path(dirpath) / marker).exists():
                return True
        except OSError:
            continue
    return False


def _is_reparse_point(path: str) -> bool:
    """True if *path* is a junction / symlink / other reparse point (Windows).

    Junctions are NOT symlinks (``os.path.islink`` returns False for a directory
    junction), so walking into them risks cycles and escaping the root. Detect
    the FILE_ATTRIBUTE_REPARSE_POINT flag via ``os.lstat``. Never raises.
    """
    try:
        attrs = os.lstat(path).st_file_attributes  # type: ignore[attr-defined]
    except (OSError, AttributeError, ValueError):
        return False
    FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


# --------------------------------------------------------------------------- #
# Node emission (with the global file-node budget)
# --------------------------------------------------------------------------- #

class _Emitter:
    """Accumulates fs nodes/edges, dedupes by id, and enforces ``max_files``.

    A node is only counted against the budget the first time its id is seen.
    Edges are buffered and only kept at the end if BOTH endpoints were emitted
    as nodes (the build-drops-dangling-edges guard), with the host root treated
    as an always-present external endpoint.
    """

    def __init__(self, host_id: str, max_files: int) -> None:
        self.host_id = host_id
        self.max_files = max_files
        self.nodes: list[dict[str, Any]] = []
        self.edges: list[dict[str, Any]] = []
        self._node_ids: set[str] = set()
        self._edge_keys: set[tuple[str, str, str]] = set()

    @property
    def at_capacity(self) -> bool:
        return len(self._node_ids) >= self.max_files

    def has_node(self, nid: str) -> bool:
        return nid in self._node_ids

    def add_fs_node(
        self,
        abspath: str,
        *,
        is_dir: bool,
        index_mode: str,
        is_project: Optional[bool] = None,
        extra_meta: Optional[dict[str, Any]] = None,
    ) -> Optional[str]:
        """Emit one dir/file node for *abspath*; return its id (or None if dropped).

        Returns the existing id without re-counting if already emitted. Returns
        None only when the budget is exhausted and this is a *new* id.
        """
        nid = _fs_id(abspath)
        if nid in self._node_ids:
            return nid
        if len(self._node_ids) >= self.max_files:
            return None

        system_kind = "dir" if is_dir else "file"
        meta: dict[str, Any] = {"index_mode": index_mode}
        meta.update(_stat_meta(abspath, is_dir=is_dir))
        if is_dir:
            if is_project is None:
                is_project = _looks_like_project(abspath)
            meta["is_project"] = bool(is_project)
        if extra_meta:
            meta.update(extra_meta)

        # On Windows strip a trailing separator (back- or forward-slash) for the
        # label basename, and never strip a drive-root like "C:\".
        trimmed = abspath.rstrip("\\/") or abspath
        label = os.path.basename(trimmed) or abspath
        node = build_node(
            label=label,
            system_kind=system_kind,
            source_file=abspath,
            file_type="document",  # dirs+files: 'document' so tree groups them
            source_location="" if is_dir else "L1",
            metadata=meta,
            id=nid,
        )
        self.nodes.append(node)
        self._node_ids.add(nid)
        return nid

    def add_edge(self, source_id: str, target_id: str, source_file: str) -> None:
        """Buffer a ``contains`` edge (deduped). Endpoint resolution is deferred."""
        if not source_id or not target_id or source_id == target_id:
            return
        key = (source_id, target_id, "contains")
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append(
            build_edge(
                source_id,
                target_id,
                "contains",
                confidence="EXTRACTED",
                source_file=source_file,
                source_location="L1",
            )
        )

    def finalize(self) -> dict[str, list[dict[str, Any]]]:
        """Return nodes + only those edges whose endpoints both resolve."""
        valid_targets = self._node_ids | {self.host_id}
        kept = [
            e
            for e in self.edges
            if e["source"] in valid_targets and e["target"] in valid_targets
        ]
        return {"nodes": self.nodes, "edges": kept}


# --------------------------------------------------------------------------- #
# Curated catalog
# --------------------------------------------------------------------------- #

def _curated_paths() -> list[str]:
    """Resolve the fixed catalog to absolute paths that exist (no dupes)."""
    home = str(Path.home())
    candidates: list[str] = []
    for rel in _CURATED_RELATIVE:
        candidates.append(home if rel == "" else os.path.join(home, rel))
    candidates.extend(_CURATED_ABSOLUTE)

    seen: set[str] = set()
    out: list[str] = []
    for p in candidates:
        try:
            ap = os.path.abspath(p)
        except (OSError, ValueError):
            continue
        if ap in seen:
            continue
        try:
            exists = os.path.exists(ap)
        except OSError:
            exists = False
        if not exists:
            continue
        seen.add(ap)
        out.append(ap)
    return out


def _collect_curated(emit: _Emitter) -> None:
    """Stat + recursive-size each curated location and hang it off the host root."""
    home = str(Path.home())
    for ap in _curated_paths():
        if emit.at_capacity:
            return
        try:
            is_dir = os.path.isdir(ap)
        except OSError:
            is_dir = False

        extra: dict[str, Any] = {}
        if is_dir:
            size = _du_size_bytes(ap)
            if size is not None:
                extra["size_bytes"] = size

        nid = emit.add_fs_node(
            ap,
            is_dir=is_dir,
            index_mode="curated",
            extra_meta=extra or None,
        )
        if nid is None:
            return
        # Hang the curated root off the machine root.
        emit.add_edge(emit.host_id, nid, source_file=ap)
        # The home dir is the natural parent of the per-user curated subdirs;
        # add dir->subdir edges so <profile> -contains-> Desktop/Documents/...
        # reads. Case-insensitive prefix because Windows paths are.
        if ap.lower() != home.lower() and ap.lower().startswith(home.lower() + os.sep):
            parent = os.path.dirname(ap)
            if parent.lower() == home.lower():
                home_id = _fs_id(home)
                if emit.has_node(home_id):
                    emit.add_edge(home_id, nid, source_file=ap)


# --------------------------------------------------------------------------- #
# Deep walk
# --------------------------------------------------------------------------- #

def _normalize_deep_roots(raw: Any) -> list[str]:
    """Coerce opts['deep_roots'] into a list of existing absolute dir paths."""
    if not raw:
        return []
    if isinstance(raw, (str, Path)):
        raw = [raw]
    try:
        items = list(raw)
    except TypeError:
        return []

    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        try:
            ap = os.path.abspath(os.path.expanduser(str(item)))
        except (OSError, ValueError):
            continue
        # Dedupe case-insensitively (Windows filesystem semantics).
        key = ap.lower()
        if key in seen:
            continue
        try:
            if not os.path.isdir(ap):
                continue
        except OSError:
            continue
        if is_noise_dir(ap):
            continue
        seen.add(key)
        out.append(ap)
    return out


def _walk_root(emit: _Emitter, root: str, max_depth: int) -> None:
    """os.walk *root* with depth + noise + budget caps, emitting nodes/edges.

    The root itself is emitted and linked under the host. Each visited directory
    emits its (capped) children as nodes and a ``contains`` edge to each.
    """
    if emit.at_capacity:
        return

    root_id = emit.add_fs_node(root, is_dir=True, index_mode="deep")
    if root_id is None:
        return
    emit.add_edge(emit.host_id, root_id, source_file=root)

    root_depth = root.rstrip(os.sep).count(os.sep)

    # topdown=True so we can prune dirnames in place (noise + depth + budget).
    for dirpath, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=lambda _e: None
    ):
        if emit.at_capacity:
            dirnames[:] = []
            return

        depth = dirpath.rstrip(os.sep).count(os.sep) - root_depth

        # Prune noise directories regardless of depth (don't descend into them).
        dirnames[:] = [
            d for d in dirnames if not is_noise_dir(os.path.join(dirpath, d))
        ]

        # At max depth, do not descend further: clear dirnames so os.walk stops,
        # but still emit this directory's immediate children below.
        if depth >= max_depth:
            dirnames[:] = []

        parent_id = _fs_id(dirpath)
        if not emit.has_node(parent_id):
            # Parent wasn't emitted (e.g. budget hit between its discovery and
            # now). Without a parent node any child edge would dangle, so skip
            # emitting children here; still allow descent for already-listed dirs
            # only if we can emit the parent now.
            parent_id = emit.add_fs_node(dirpath, is_dir=True, index_mode="deep")
            if parent_id is None:
                dirnames[:] = []
                continue

        emitted_in_dir = 0

        # Emit child directories (these are the ones os.walk will descend into,
        # unless pruned). Use the child name list to detect projects without an
        # extra stat.
        child_names = list(dirnames) + list(filenames)
        for d in dirnames:
            if emit.at_capacity or emitted_in_dir >= _MAX_ENTRIES_PER_DIR:
                break
            child_path = os.path.join(dirpath, d)
            # Skip symlinked dirs AND junctions/reparse points to avoid cycles /
            # escaping the root (junctions are not islink on Windows).
            try:
                if os.path.islink(child_path) or _is_reparse_point(child_path):
                    continue
            except OSError:
                continue
            cid = emit.add_fs_node(
                child_path,
                is_dir=True,
                index_mode="deep",
                is_project=_looks_like_project(child_path),
            )
            if cid is None:
                break
            emit.add_edge(parent_id, cid, source_file=child_path)
            emitted_in_dir += 1

        # Emit child files.
        for f in filenames:
            if emit.at_capacity or emitted_in_dir >= _MAX_ENTRIES_PER_DIR:
                break
            child_path = os.path.join(dirpath, f)
            cid = emit.add_fs_node(child_path, is_dir=False, index_mode="deep")
            if cid is None:
                break
            emit.add_edge(parent_id, cid, source_file=child_path)
            emitted_in_dir += 1

        # Defensive use of child_names so the variable is meaningful even if the
        # per-dir loops above broke early (keeps is_project detection cheap if a
        # future change wants it); intentionally a no-op when not needed.
        del child_names

        if emit.at_capacity:
            dirnames[:] = []
            return


def _collect_deep(emit: _Emitter, deep_roots: list[str], max_depth: int) -> None:
    for root in deep_roots:
        if emit.at_capacity:
            return
        try:
            _walk_root(emit, root, max_depth)
        except Exception:
            # Per-root isolation: a failure in one root must not abort the rest.
            continue


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #

def collect(host_id: str, opts: dict) -> dict:
    """Collect filesystem (dir/file) nodes + ``contains`` edges for the host.

    Parameters
    ----------
    host_id : str
        Node id of the machine root (``_make_id('host', <hostname>)``). The host
        node is NOT re-emitted here; catalog/deep roots hang off it via
        ``host -contains-> <root>``.
    opts : dict
        Recognised keys (all optional): ``deep_roots`` (list of roots to fully
        index; empty/absent => curated catalog only), ``max_files`` (hard total
        node cap, default 20000), ``max_depth`` (walk recursion depth, default 6).

    Returns
    -------
    dict
        ``{"nodes": [...], "edges": [...]}``. Always returns a dict; on any
        internal error returns whatever was collected so far (possibly empty).
        NEVER raises.
    """
    # Resolve options defensively. A non-dict opts is tolerated.
    if not isinstance(opts, dict):
        opts = {}
    max_files = _coerce_int(opts.get("max_files"), DEFAULT_MAX_FILES)
    max_depth = _coerce_int(opts.get("max_depth"), DEFAULT_MAX_DEPTH)

    emit = _Emitter(host_id=host_id, max_files=max_files)

    try:
        # 1) Curated catalog (cheap, always). Bounded by the same node budget.
        _collect_curated(emit)

        # 2) Deep walk only when roots were requested.
        deep_roots = _normalize_deep_roots(opts.get("deep_roots"))
        if deep_roots and not emit.at_capacity:
            _collect_deep(emit, deep_roots, max_depth)
    except Exception:
        # Absolute backstop: return partial results rather than propagate.
        pass

    try:
        return emit.finalize()
    except Exception:
        # Even finalize must not raise; degrade to raw (possibly unfiltered) set
        # only if the resolution pass itself somehow failed.
        return {"nodes": list(emit.nodes), "edges": []}


__all__ = ["collect"]
