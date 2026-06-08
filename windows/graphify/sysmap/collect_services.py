"""graphify.sysmap.collect_services — Windows services / autostart collector.

Domain: ``services``. Read-only. Maps this Windows machine's services (the
Service Control Manager database, ``Win32_Service``) and its startup/autostart
items (``Win32_StartupCommand`` — which already unions the HKLM/HKCU ``Run``
keys and the Startup folders — plus logon/boot ``ScheduledTask`` entries) into
graphify nodes/edges. This is the Windows port of the macOS launchd collector:
the node KINDS, the ``_make_id`` part-schemes, and the edge RELATIONS/direction
are mirrored exactly; only the DATA SOURCE changes (launchctl + plists ->
PowerShell/CIM).

Data sources (all guarded, all read-only — NAMES / non-secret scalars only):
  * ``Get-CimInstance Win32_Service``  -> Name, DisplayName, State, StartMode,
        PathName, StartName. StartName is the *account name* the service runs as
        (e.g. ``LocalSystem`` / ``NT AUTHORITY\\LocalService``) — an identity
        NAME, never a secret/password. The EXE is parsed out of PathName (a full
        command line, often quoted with args).
  * ``Get-CimInstance Win32_StartupCommand`` -> Name, Command, Location, User.
        This single CIM class already enumerates the HKLM/HKCU
        ``...\\CurrentVersion\\Run`` value names + their launch *commands* (which
        are programs to run, NOT secrets) and the Common/User Startup folders.
  * ``Get-ScheduledTask`` filtered to tasks whose triggers fire at
        logon/startup/boot (LogonTrigger / BootTrigger), reading TaskName,
        TaskPath, State and the first Action's Execute path (the launch target).

Emits (mirroring the macOS reference's kinds / ids / relations):
  * 1 ``service`` node per service          (host-scoped id ``svc_<host>_<name>``).
  * host    -contains->      service        (host_id always emitted by orchestrator)
  * service -runs->          file           (the service executable; file node emitted
                                             here -> always resolves)
  * 1 ``autostart`` node per startup item   (host-scoped id ``autostart_<host>_<entry>``).
  * host    -contains->      autostart
  * autostart -runs->        file           (the launch target exe; file node emitted here)
  * file    -autostarts_via-> autostart     (the launched program is auto-started by way
                                             of this entry — same subject/via direction as
                                             the reference's ``app -autostarts_via-> service``)

``running`` (State == Running) and ``autostart`` (StartMode == Auto) are recorded
in each service node's metadata, mirroring the reference's ``running`` /
``autostart`` flags.

Edge-guard rules (per the collector contract):
  * Every edge here has BOTH endpoints emitted by THIS collector (host counts as
    emitted) — file/service/autostart nodes are all produced before their edges,
    so no edge dangles.
  * ``file`` nodes use the GLOBAL files-collector id scheme ``_make_id("fs",
    <abspath>)`` so executables are shared rather than duplicated across domains.

This module exposes exactly one public callable, ``collect(host_id, opts)``, and
NEVER raises: every external/CIM access is wrapped and partial results are
returned on any failure.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from graphify.sysmap.helpers import (
    _as_list,
    _make_id,
    _ps_json,
    build_edge,
    build_node,
)

__all__ = ["collect"]

# Hard cap on service nodes so a machine with thousands of services cannot blow
# up the graph. (typically a few hundred.)
_MAX_SERVICES = 5000
# Hard cap on autostart nodes (startup folder + Run keys + logon/boot tasks).
_MAX_AUTOSTART = 1000


# ---------------------------------------------------------------------------
# small, never-raising helpers
# ---------------------------------------------------------------------------

def _coerce_str(value: Any) -> str:
    """str() that never raises and trims; '' for None."""
    try:
        if value is None:
            return ""
        return str(value).strip()
    except Exception:
        return ""


def _parse_exe_path(command: str) -> str:
    """Extract the executable path from a Windows command line.

    ``PathName`` / a Run command is a full command line, often quoted to protect
    spaces (``"C:\\Program Files\\...\\foo.exe" /arg``) and sometimes carrying
    svchost-style args (``C:\\Windows\\system32\\svchost.exe -k ...``) or
    rundll32 invocations. Returns the bare exe path with surrounding quotes and
    trailing arguments stripped, environment variables expanded, or '' if it
    cannot be parsed. Never raises.
    """
    s = _coerce_str(command)
    if not s:
        return ""
    try:
        # Expand %windir% / %SystemRoot% style references.
        s = os.path.expandvars(s)
    except Exception:
        pass

    s = s.strip()
    if not s:
        return ""

    if s[0] in ('"', "'"):
        # Quoted path: take everything up to the closing quote.
        quote = s[0]
        end = s.find(quote, 1)
        if end > 0:
            return s[1:end].strip()
        return s[1:].strip()

    # Unquoted: the path is everything up to the first space — BUT Windows paths
    # frequently contain spaces ("C:\Program Files\..."). Walk token by token and
    # accept the longest leading prefix that resolves to an existing .exe file.
    parts = s.split(" ")
    candidate = ""
    best = ""
    for tok in parts:
        candidate = (candidate + " " + tok).strip() if candidate else tok
        try:
            p = Path(candidate)
            if p.suffix.lower() == ".exe" and p.is_file():
                best = candidate
                break
            if p.is_file():
                best = candidate
        except (OSError, ValueError):
            continue
    if best:
        return best

    # Fallback: first whitespace-delimited token (handles paths with no spaces
    # and non-existent / relative targets — still a useful name).
    return parts[0].strip()


# ---------------------------------------------------------------------------
# the contract entrypoint
# ---------------------------------------------------------------------------

def collect(host_id: str, opts: dict) -> dict:
    """Collect Windows services + autostart items for this host.

    Returns ``{"nodes": [...], "edges": [...]}``. Never raises: on any failure
    the partial results gathered so far are returned.

    Parameters
    ----------
    host_id : str
        The host (machine-root) node id, ``_make_id("host", <hostname>)``. We do
        NOT re-emit the host node; we hang service/autostart nodes off it via
        ``host -contains-> ...``.
    opts : dict
        Read defensively with ``.get``. This collector does not deep-walk the
        filesystem, so ``deep_roots`` / ``max_depth`` are unused; ``max_files``
        (default 20000) bounds the executable ``file`` nodes emitted here.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    node_ids: set[str] = set()
    edge_keys: set[tuple[str, str, str]] = set()

    try:
        opts = opts or {}
    except Exception:
        opts = {}

    # host token for synthetic source URIs. The macOS reference used host_id (the
    # already-normalized machine-root id) in its system:// URIs, so we mirror that
    # exactly: host_part is host_id, NOT opts['host'].
    host_part = host_id or "host"

    try:
        max_files = int(opts.get("max_files", 20000))
    except (TypeError, ValueError):
        max_files = 20000
    if max_files < 0:
        max_files = 0
    file_node_budget = max_files

    # ---- local emit helpers (close over the lists/sets above) -------------

    def add_node(node: dict[str, Any]) -> bool:
        nid = node.get("id")
        if not nid or nid in node_ids:
            return False
        node_ids.add(nid)
        nodes.append(node)
        return True

    def add_edge(source: str, target: str, relation: str, **kw: Any) -> None:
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

    def emit_file_node(path: str) -> str | None:
        """Emit an ``fs`` file node for a real on-disk exe; return its id or None.

        The id matches the files collector's scheme ``fs_<abspath>`` so the node
        is shared rather than duplicated. Respects the file-node budget. Returns
        the id when the node exists (newly emitted OR already present), else None.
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
            system_kind="file",
            source_file=abspath,
            # 'document' so the file groups in the tree without crowding callflow,
            # mirroring the reference's choice for executable/definition files.
            file_type="document",
            source_location="L1",
            metadata=meta,
            id=fid,
        )
        if add_node(node):
            file_node_budget -= 1
            return fid
        return None

    # =====================================================================
    # SERVICES  (Win32_Service)
    # =====================================================================
    try:
        svc_rows = _as_list(_ps_json(
            "Get-CimInstance Win32_Service | "
            "Select-Object Name,DisplayName,State,StartMode,PathName,StartName | "
            "ConvertTo-Json -Depth 4",
            timeout=40,
        ))
    except Exception:
        svc_rows = []

    emitted_svc = 0
    for row in svc_rows:
        if emitted_svc >= _MAX_SERVICES:
            break
        if not isinstance(row, dict):
            continue
        try:
            name = _coerce_str(row.get("Name"))
            if not name:
                continue
            display = _coerce_str(row.get("DisplayName")) or name
            state = _coerce_str(row.get("State"))
            start_mode = _coerce_str(row.get("StartMode"))
            path_name = _coerce_str(row.get("PathName"))
            start_name = _coerce_str(row.get("StartName"))

            running = state.lower() == "running"
            autostart = start_mode.lower() == "auto"

            svc_id = _make_id("svc", host_part, name)
            svc_source = "system://%s/services/%s" % (host_part, name)

            meta: dict[str, Any] = {
                "service_name": name,
                "running": running,
                "autostart": autostart,
                "state": state,
                "start_mode": start_mode,
            }
            if start_name:
                # account NAME only (LocalSystem / NT AUTHORITY\... ) — not secret.
                meta["start_name"] = start_name
            if path_name:
                meta["path_name"] = path_name

            svc_node = build_node(
                label=display,
                system_kind="service",
                source_file=svc_source,
                file_type="concept",
                source_location="L1",
                metadata=meta,
                id=svc_id,
            )
            if not add_node(svc_node):
                continue
            emitted_svc += 1

            # host -contains-> service (host always emitted by the orchestrator).
            add_edge(host_id, svc_id, "contains", source_file=svc_source)

            # service -runs-> file (the service executable). Emit the file node
            # here so both endpoints resolve. svchost/rundll32-hosted services
            # still resolve to their real host binary, which is correct.
            exe = _parse_exe_path(path_name)
            if exe:
                fid = emit_file_node(exe)
                if fid:
                    add_edge(
                        svc_id,
                        fid,
                        "runs",
                        source_file=svc_source,
                        context="program",
                    )
        except Exception:
            # never let one bad row abort the collector.
            continue

    # =====================================================================
    # AUTOSTART  (startup folder + Run keys via Win32_StartupCommand,
    #             plus logon/boot scheduled tasks)
    # =====================================================================
    emitted_auto = 0

    def emit_autostart(entry_key: str, label: str, target_cmd: str,
                       meta: dict[str, Any]) -> None:
        """Emit one autostart node + its host/contains, runs, autostarts_via edges."""
        nonlocal emitted_auto
        if emitted_auto >= _MAX_AUTOSTART:
            return
        if not entry_key:
            return
        auto_id = _make_id("autostart", host_part, entry_key)
        auto_source = "system://%s/autostart/%s" % (host_part, entry_key)
        node = build_node(
            label=label or entry_key,
            system_kind="autostart",
            source_file=auto_source,
            file_type="concept",
            source_location="L1",
            metadata=meta,
            id=auto_id,
        )
        if not add_node(node):
            return
        emitted_auto += 1

        # host -contains-> autostart
        add_edge(host_id, auto_id, "contains", source_file=auto_source)

        # autostart -runs-> file, and file -autostarts_via-> autostart (the
        # launched program is auto-started by way of this entry — same subject/via
        # orientation as the reference's app -autostarts_via-> service).
        exe = _parse_exe_path(target_cmd)
        if exe:
            fid = emit_file_node(exe)
            if fid:
                add_edge(auto_id, fid, "runs",
                         source_file=auto_source, context="program")
                add_edge(fid, auto_id, "autostarts_via",
                         source_file=auto_source, context="autostart")

    # --- Win32_StartupCommand: Run keys (HKLM+HKCU) + Startup folders -------
    try:
        startup_rows = _as_list(_ps_json(
            "Get-CimInstance Win32_StartupCommand | "
            "Select-Object Name,Command,Location,User | "
            "ConvertTo-Json -Depth 4",
            timeout=30,
        ))
    except Exception:
        startup_rows = []

    for row in startup_rows:
        if not isinstance(row, dict):
            continue
        try:
            name = _coerce_str(row.get("Name"))
            command = _coerce_str(row.get("Command"))
            location = _coerce_str(row.get("Location"))
            user = _coerce_str(row.get("User"))
            if not name and not command:
                continue
            # entry_key must be stable + unique across (location, name) so two
            # different Run scopes with the same value name do not collide.
            entry_key = "%s/%s" % (location or "startup", name or command)
            meta: dict[str, Any] = {
                "autostart_name": name,
                "kind": "startup_command",
                "running": False,
                "autostart": True,
            }
            if location:
                meta["location"] = location
            if user:
                meta["user"] = user
            if command:
                meta["command"] = command
            emit_autostart(entry_key, name, command, meta)
        except Exception:
            continue

    # --- Scheduled tasks firing AtLogon / AtStartup / Boot -----------------
    try:
        task_rows = _as_list(_ps_json(
            "Get-ScheduledTask | "
            "Where-Object { $_.Triggers.CimClass.CimClassName -match "
            "'LogonTrigger|BootTrigger' } | "
            "ForEach-Object { "
            "$a = ($_.Actions | Where-Object { $_.Execute } | Select-Object -First 1); "
            "[pscustomobject]@{ "
            "Name = $_.TaskName; "
            "Path = $_.TaskPath; "
            "State = $_.State.ToString(); "
            "Execute = $a.Execute; "
            "Arguments = $a.Arguments } } | "
            "ConvertTo-Json -Depth 4",
            timeout=40,
        ))
    except Exception:
        task_rows = []

    for row in task_rows:
        if not isinstance(row, dict):
            continue
        try:
            name = _coerce_str(row.get("Name"))
            task_path = _coerce_str(row.get("Path"))
            state = _coerce_str(row.get("State"))
            execute = _coerce_str(row.get("Execute"))
            arguments = _coerce_str(row.get("Arguments"))
            if not name:
                continue
            # Stable key: full task path + name (tasks are unique by path\name).
            entry_key = "task:%s%s" % (task_path or "\\", name)
            running = state.lower() == "running"
            meta: dict[str, Any] = {
                "autostart_name": name,
                "kind": "scheduled_task",
                "trigger": "logon_or_boot",
                "running": running,
                "autostart": True,
                "state": state,
            }
            if task_path:
                meta["task_path"] = task_path
            if execute:
                meta["execute"] = execute
            if arguments:
                meta["arguments"] = arguments
            emit_autostart(entry_key, name, execute, meta)
        except Exception:
            continue

    return {"nodes": nodes, "edges": edges}
