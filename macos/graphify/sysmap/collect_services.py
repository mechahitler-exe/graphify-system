"""graphify.sysmap.collect_services — launchd services / daemons collector.

Domain: ``services``. Read-only. Maps this Mac's launchd jobs (LaunchAgents and
LaunchDaemons) into graphify nodes/edges.

Data sources (all guarded, all read-only):
  * ``launchctl list``                       -> PID, last-exit code, label (running state)
  * plists under the standard launchd search paths, parsed with ``plistlib``:
      /Library/LaunchAgents, /Library/LaunchDaemons,
      /System/Library/LaunchAgents, /System/Library/LaunchDaemons,
      ~/Library/LaunchAgents
    Read NAME-like keys ONLY: Label, Program, ProgramArguments, RunAtLoad,
    KeepAlive. NEVER read EnvironmentVariables values or any secret value.

Emits:
  * 1 ``service`` node per launchd job (host-scoped id ``svc_<host>_<label>``).
  * host  -contains->     service                          (host_id always emitted by the orchestrator)
  * service -defined_by-> file (its .plist)                (plist node emitted here -> always resolves)
  * service -runs->       app  (when the program lives in a .app bundle, global app id)
                          OR file (the executable, emitted here -> always resolves)
  * app   -autostarts_via-> service                        (autostart job mapped to a .app)

Edge-guard rules (per the collector contract):
  * Edges whose non-host endpoint is a *file* (plist / executable) ALWAYS emit
    both endpoints here, so they resolve unconditionally.
  * Edges to an *app* use the GLOBAL app id ``_make_id("app", <bundle-name>)``
    shared with the apps collector. If the apps collector did not emit that app
    node, build silently drops the edge (documented, contract-safe) — we never
    emit a dangling node, only a best-effort cross-collector edge.

This module exposes exactly one public callable, ``collect(host_id, opts)``,
and NEVER raises: every external/filesystem access is wrapped and partial
results are returned on any failure.
"""
from __future__ import annotations

import os
import plistlib
from pathlib import Path
from typing import Any

from graphify.sysmap.helpers import (
    _make_id,
    _run,
    _which,
    build_edge,
    build_node,
)

# Hard cap on the number of service nodes, so a machine with thousands of jobs
# cannot blow up the graph. (typically a few hundred.)
_MAX_SERVICES = 5000

# Standard launchd plist search locations. Each tuple is (directory, scope).
# User agents are per-user; everything else is system-wide.
_LAUNCHD_DIRS: tuple[tuple[str, str], ...] = (
    ("/Library/LaunchAgents", "system"),
    ("/Library/LaunchDaemons", "system"),
    ("/System/Library/LaunchAgents", "system"),
    ("/System/Library/LaunchDaemons", "system"),
    (str(Path.home() / "Library" / "LaunchAgents"), "user"),
)


# ---------------------------------------------------------------------------
# small, never-raising helpers
# ---------------------------------------------------------------------------

def _to_int(value: Any) -> int | None:
    """Best-effort int() that never raises (returns None on failure/'-')."""
    try:
        if value is None:
            return None
        s = str(value).strip()
        if not s or s == "-":
            return None
        return int(s)
    except (TypeError, ValueError):
        return None


def _parse_launchctl_list(text: str | None) -> dict[str, dict[str, Any]]:
    """Parse ``launchctl list`` output into {label: {pid, last_exit, running}}.

    The output is a TSV table whose header is ``PID\tStatus\tLabel``. PID is an
    integer for running jobs and ``-`` otherwise. Status is the last exit code.
    Malformed lines are skipped; this never raises.
    """
    out: dict[str, dict[str, Any]] = {}
    if not text:
        return out
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line:
            continue
        cols = line.split("\t")
        if len(cols) < 3:
            # Fall back to generic whitespace split (label may contain no spaces).
            cols = line.split()
            if len(cols) < 3:
                continue
        pid_raw, status_raw = cols[0], cols[1]
        # The label is the remainder; rejoin in case it somehow contained tabs.
        label = "\t".join(cols[2:]).strip()
        if not label or label.lower() == "label":
            # Header row or empty label.
            continue
        pid = _to_int(pid_raw)
        out[label] = {
            "pid": pid,
            "last_exit": _to_int(status_raw),
            "running": pid is not None,
        }
    return out


def _read_plist(path: Path) -> dict[str, Any] | None:
    """Read a launchd plist, returning a dict of the NAME-like keys only.

    Reads Label / Program / ProgramArguments / RunAtLoad / KeepAlive. Explicitly
    does NOT read EnvironmentVariables or any other potentially-secret value.
    Returns None on any read/parse error or if the top level is not a mapping.
    """
    try:
        with open(path, "rb") as fh:
            data = plistlib.load(fh)
    except (OSError, ValueError, plistlib.InvalidFileException, Exception):
        # plistlib can raise a variety of types on malformed/binary input;
        # the contract is "never raise", so swallow everything.
        return None
    if not isinstance(data, dict):
        return None

    label = data.get("Label")
    label = str(label).strip() if isinstance(label, (str, bytes)) else ""

    program = data.get("Program")
    program = str(program) if isinstance(program, (str, bytes)) else ""

    prog_args = data.get("ProgramArguments")
    args_list: list[str] = []
    if isinstance(prog_args, (list, tuple)):
        for a in prog_args:
            if isinstance(a, (str, bytes)):
                args_list.append(str(a))

    run_at_load = bool(data.get("RunAtLoad", False))
    keep_alive_raw = data.get("KeepAlive", False)
    # KeepAlive can be a bool or a dict of conditions; treat any truthy as "true".
    keep_alive = bool(keep_alive_raw)

    return {
        "label": label,
        "program": program,
        "program_arguments": args_list,
        "run_at_load": run_at_load,
        "keep_alive": keep_alive,
    }


def _program_path(plist_info: dict[str, Any]) -> str:
    """Return the executable path for a launchd job, or '' if unknown.

    Prefers ``Program``; falls back to the first element of ``ProgramArguments``.
    """
    prog = (plist_info.get("program") or "").strip()
    if prog:
        return prog
    args = plist_info.get("program_arguments") or []
    if args and isinstance(args[0], str) and args[0].strip():
        return args[0].strip()
    return ""


def _app_from_path(path: str) -> str:
    """If *path* lives inside a ``Foo.app`` bundle, return the app's base name.

    e.g. ``/Applications/Tailscale.app/Contents/MacOS/Tailscale`` -> ``Tailscale``.
    Returns '' when the path is not inside an app bundle. The returned name is
    matched to the GLOBAL app id via ``_make_id("app", name)`` (or with the
    ``.app`` suffix), aligning with the apps collector's id scheme. Never raises.
    """
    if not path:
        return ""
    try:
        parts = Path(path).parts
    except (TypeError, ValueError):
        return ""
    for part in parts:
        if isinstance(part, str) and part.endswith(".app"):
            return part[: -len(".app")]
    return ""


# ---------------------------------------------------------------------------
# the contract entrypoint
# ---------------------------------------------------------------------------

def collect(host_id: str, opts: dict) -> dict:
    """Collect launchd services for this host.

    Returns ``{"nodes": [...], "edges": [...]}``. Never raises: on any failure
    the partial results gathered so far are returned.

    Parameters
    ----------
    host_id : str
        The host (machine-root) node id, ``_make_id("host", <hostname>)``. We do
        NOT re-emit the host node; we hang service nodes off it via
        ``host -contains-> service``.
    opts : dict
        Recognised options are read defensively with ``.get``. This collector
        does not deep-walk the filesystem, so ``deep_roots`` / ``max_depth`` are
        not used; ``max_files`` (default 20000) is treated as an upper bound on
        the file nodes (plists / executables) this collector may emit.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    # Track emitted ids so we only ever emit an edge whose file/service endpoints
    # we actually produced, and to de-duplicate nodes/edges.
    node_ids: set[str] = set()
    edge_keys: set[tuple[str, str, str]] = set()

    # Best-effort host string for synthetic source_file URIs (host_id is already
    # normalized/casefolded, which is fine for a stable URI).
    host_part = host_id or "host"

    try:
        opts = opts or {}
    except Exception:
        opts = {}

    # Upper bound on file nodes (plists + executables) we emit. Bounded by
    # max_files so this collector cannot dominate the file budget on its own.
    try:
        max_files = int(opts.get("max_files", 20000))
    except (TypeError, ValueError):
        max_files = 20000
    if max_files < 0:
        max_files = 0
    file_node_budget = max_files

    # ---- local emit helpers (close over the lists/sets above) -------------

    def add_node(node: dict[str, Any]) -> bool:
        """Append *node* unless its id was already emitted. Returns True if new."""
        nid = node.get("id")
        if not nid or nid in node_ids:
            return False
        node_ids.add(nid)
        nodes.append(node)
        return True

    def add_edge(source: str, target: str, relation: str, **kw: Any) -> None:
        """Append an edge only when BOTH endpoints are known-emitted nodes.

        ``host_id`` counts as emitted (the orchestrator always emits the host).
        De-duplicates on (source, target, relation) and drops self-loops.
        """
        if not source or not target or source == target:
            return
        src_ok = source == host_id or source in node_ids
        tgt_ok = target == host_id or target in node_ids
        if not (src_ok and tgt_ok):
            return
        key = (source, target, relation)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append(build_edge(source, target, relation, **kw))

    def emit_file_node(path: str, system_kind: str) -> str | None:
        """Emit an ``fs`` file node for a real on-disk path; return its id or None.

        Used for plists (defined_by) and executables (runs). The id matches the
        files collector's scheme ``fs_<normalized abspath>`` so the nodes are
        shared rather than duplicated. Respects the file-node budget. Returns the
        node id when the node exists (newly emitted OR already present), else None.
        """
        nonlocal file_node_budget
        if not path:
            return None
        try:
            p = Path(path)
            if not p.is_file():
                return None
            abspath = str(p)
            basename = p.name
        except (OSError, ValueError):
            return None

        fid = _make_id("fs", abspath)
        if fid in node_ids:
            return fid
        if file_node_budget <= 0:
            return None

        meta: dict[str, Any] = {"path": abspath, "ext": p.suffix}
        try:
            st = p.stat()
            meta["size_bytes"] = int(st.st_size)
        except OSError:
            pass

        node = build_node(
            label=basename,
            system_kind=system_kind,
            source_file=abspath,
            # 'document' so the file groups in the tree without crowding callflow
            # (label==basename + file_type 'code' would be hidden by tree_html).
            file_type="document",
            source_location="L1",
            metadata=meta,
            id=fid,
        )
        if add_node(node):
            file_node_budget -= 1
            return fid
        return None

    # ---- gather raw data (each step guarded) ------------------------------

    # launchctl list: running state per label. Absent binary / failure -> {}.
    launchctl_state: dict[str, dict[str, Any]] = {}
    try:
        lc_bin = _which("launchctl")
        if lc_bin:
            launchctl_state = _parse_launchctl_list(_run([lc_bin, "list"]))
    except Exception:
        launchctl_state = {}

    # Walk the plist directories (one level: launchd does not recurse). Record,
    # per label, the plist path + parsed name-keys + scope.
    plist_by_label: dict[str, dict[str, Any]] = {}
    for dir_path, scope in _LAUNCHD_DIRS:
        try:
            d = Path(dir_path)
            if not d.is_dir():
                continue
            for entry in sorted(d.iterdir()):
                try:
                    if not entry.is_file():
                        continue
                    if entry.suffix != ".plist":
                        continue
                except OSError:
                    continue
                info = _read_plist(entry)
                if not info:
                    continue
                label = info.get("label") or ""
                if not label:
                    # A plist without a Label is not addressable as a job; skip.
                    continue
                # First definition for a label wins; system dirs are listed
                # before the user dir so a user override does not clobber it.
                if label in plist_by_label:
                    continue
                plist_by_label[label] = {
                    "plist_path": str(entry),
                    "scope": scope,
                    "info": info,
                }
        except OSError:
            continue
        except Exception:
            # Defensive: never let one bad directory abort the whole collector.
            continue

    # Union of labels seen from launchctl and from plists.
    all_labels = set(launchctl_state.keys()) | set(plist_by_label.keys())

    # ---- emit service nodes + edges ---------------------------------------

    emitted = 0
    for label in sorted(all_labels):
        if emitted >= _MAX_SERVICES:
            break

        state = launchctl_state.get(label, {})
        plist_rec = plist_by_label.get(label)
        info: dict[str, Any] = plist_rec["info"] if plist_rec else {}
        plist_path = plist_rec["plist_path"] if plist_rec else ""
        scope = plist_rec["scope"] if plist_rec else "system"

        running = bool(state.get("running", False))
        pid = state.get("pid")
        last_exit = state.get("last_exit")
        autostart = bool(info.get("run_at_load", False))
        keep_alive = bool(info.get("keep_alive", False))

        svc_id = _make_id("svc", host_part, label)

        # Real plist path makes the node show its definition in the tree viz;
        # otherwise a synthetic, stable system:// URI.
        if plist_path:
            svc_source = plist_path
        else:
            svc_source = "system://%s/services/%s" % (host_part, label)

        meta: dict[str, Any] = {
            "launchd_label": label,
            "running": running,
            "autostart": autostart,
            "scope": scope,
        }
        if keep_alive:
            meta["keep_alive"] = True
        if pid is not None:
            meta["pid"] = pid
        if last_exit is not None:
            meta["last_exit"] = last_exit
        if plist_path:
            meta["plist_path"] = plist_path

        svc_node = build_node(
            label=label,
            system_kind="service",
            source_file=svc_source,
            file_type="concept",
            source_location="L1",
            metadata=meta,
            id=svc_id,
        )
        if not add_node(svc_node):
            continue
        emitted += 1

        # host -contains-> service (host always emitted by the orchestrator).
        add_edge(host_id, svc_id, "contains", source_file=svc_source)

        # service -defined_by-> plist-file (only when the plist is a real file we
        # emit; both endpoints emitted here -> always resolves).
        if plist_path:
            plist_fid = emit_file_node(plist_path, system_kind="file")
            if plist_fid:
                add_edge(
                    svc_id,
                    plist_fid,
                    "defined_by",
                    source_file=plist_path,
                    context="plist",
                )

        # Determine the program the job launches.
        prog_path = _program_path(info)
        app_name = _app_from_path(prog_path)

        if app_name:
            # service -runs-> app, using the GLOBAL app id shared with the apps
            # collector. Two candidate ids cover both label conventions the apps
            # collector may use ('Tailscale' vs 'Tailscale.app'); we add the edge
            # for whichever app node was actually emitted, else build drops it.
            for cand_label in (app_name + ".app", app_name):
                app_id = _make_id("app", cand_label)
                add_edge(
                    svc_id,
                    app_id,
                    "runs",
                    source_file=svc_source,
                    context="program",
                )
                # app -autostarts_via-> service (only for RunAtLoad jobs).
                if autostart:
                    add_edge(
                        app_id,
                        svc_id,
                        "autostarts_via",
                        source_file=svc_source,
                        context="launchd",
                    )
        elif prog_path:
            # Not an app bundle: emit the executable as a file node and link
            # service -runs-> file (both endpoints emitted here -> resolves).
            prog_fid = emit_file_node(prog_path, system_kind="file")
            if prog_fid:
                add_edge(
                    svc_id,
                    prog_fid,
                    "runs",
                    source_file=svc_source,
                    context="program",
                )

    return {"nodes": nodes, "edges": edges}
