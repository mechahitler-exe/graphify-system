"""graphify.system_extract — orchestrator for the ``graphify system`` feature (Windows).

This module is the single entry point the ``system`` CLI arm calls. It scans
THIS Windows machine (read-only) and returns graphify's canonical extraction-result
dict ``{"nodes": [...], "edges": [...]}`` — the same contract every extractor in
the codebase satisfies (mcp_ingest.extract_mcp_config, pg_introspect.introspect_postgres).
It is NOT routed through ``extract._get_extractor`` / ``collect_files`` (those are
file+suffix only); machine facts (CPU/RAM/GPU, services, winget, registry) have no
file to hash and would never be auto-discovered.

Mechanism
---------
``extract_system`` does three things, in order:

  1. Build the HOST node itself (the machine root) and derive ``host_id =
     _make_id("host", <hostname>)``. None of the ``graphify.sysmap.collect_*``
     collectors emit the host node — by contract they hang their domain nodes off
     the ``host_id`` the orchestrator passes in. So the orchestrator owns the host
     node. We call ``collect_host`` FIRST (immediately after emitting the host
     node) to obtain the CPU/RAM/GPU spec nodes that hang off ``host_id``, then
     every other collector with the same ``(host_id, opts)``.

  2. CONCATENATE every collector's ``nodes`` and ``edges``. Nodes are de-duplicated
     by ``id`` with FIRST-WINS semantics (the host node and earlier collectors take
     precedence over a later collector that re-emits the same global id, e.g. an
     app present via two package managers).

  3. DROP any edge whose ``source`` or ``target`` id is not in the final node-id
     set. ``build`` already drops dangling edges silently (build.py:230-231), but
     doing it here keeps the returned chunk self-consistent and prevents silent
     build-time drops from masking collector bugs.

Robustness
----------
``extract_system`` NEVER raises. Every collector is wrapped: a collector that
throws (it shouldn't — the contract forbids it) is skipped and the rest still run.
On total failure the function returns ``{"nodes": [], "edges": []}`` (a valid,
empty result). Every external command goes through ``helpers._run`` / ``_run_ps``
so a missing tool degrades to nothing rather than crashing.

Security
--------
SECRET VALUES ARE NEVER READ — names/curated-non-sensitive scalars only, mirroring
mcp_ingest's env-name-only rule. The host node carries only OS / model / chip /
core-count / RAM-size scalars. All labels/metadata flow through
``security.sanitize_label`` / ``security.sanitize_metadata`` via ``build_node``.
"""
from __future__ import annotations

import os
import socket
from pathlib import Path
from typing import Any

from graphify.sysmap.helpers import _make_id, _ps_json, build_node

__all__ = ["extract_system", "system_source_files"]


# ---------------------------------------------------------------------------
# Host-node construction (the machine root). The collectors do NOT emit this;
# the orchestrator emits it once and passes host_id to every collector.
# ---------------------------------------------------------------------------

def _safe_int(value: Any) -> int | None:
    """Coerce *value* (incl. numeric strings from CIM uint64) to int, or None."""
    try:
        if value is None or isinstance(value, bool):
            return None
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _hostname_token() -> str:
    """Best-effort short hostname used in synthetic ``system://<host>/...`` URIs.

    Matches ``collect_host._hostname_token`` so the host node's ``source_file``
    and the collectors' ``system://<host>/...`` sources share the same host token.
    Prefers ``%COMPUTERNAME%``, then the OS hostname, finally the constant
    ``"host"``. Never raises.
    """
    name = os.environ.get("COMPUTERNAME")
    if name and name.strip():
        return name.strip()
    try:
        h = socket.gethostname()
        if h:
            return h.split(".")[0]
    except OSError:
        pass
    return "host"


def _human_bytes(n: int) -> str:
    """Render a byte count as a compact human string (e.g. 8589934592 -> '8 GB')."""
    try:
        size = float(n)
    except (TypeError, ValueError):
        return str(n)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if size < 1024.0 or unit == "PB":
            if unit == "B":
                return f"{int(size)} {unit}"
            if abs(size - round(size)) < 0.05:
                return f"{int(round(size))} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{n} B"


def _host_facts() -> dict[str, Any]:
    """Read scalar, non-secret host facts via a single PowerShell CIM query.

    Returns a dict of the raw fields (possibly empty / partial). Never raises —
    a missing PowerShell or CIM failure yields ``{}``.
    """
    cmd = (
        "$os = Get-CimInstance -ClassName Win32_OperatingSystem;"
        "$cs = Get-CimInstance -ClassName Win32_ComputerSystem;"
        "$cpu = Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1;"
        "[pscustomobject]@{"
        "  Caption = $os.Caption;"
        "  Version = $os.Version;"
        "  BuildNumber = $os.BuildNumber;"
        "  Manufacturer = $cs.Manufacturer;"
        "  Model = $cs.Model;"
        "  TotalPhysicalMemory = [string]$cs.TotalPhysicalMemory;"
        "  CpuName = $cpu.Name;"
        "  Cores = $cpu.NumberOfCores;"
        "  Logical = $cpu.NumberOfLogicalProcessors;"
        "  ComputerName = $env:COMPUTERNAME;"
        "  Domain = $cs.Domain"
        "} | ConvertTo-Json -Depth 3"
    )
    data = _ps_json(cmd, timeout=30)
    return data if isinstance(data, dict) else {}


def _build_host(host_tok: str) -> tuple[str, dict[str, Any]]:
    """Build the host (machine root) node and return ``(host_id, node)``.

    ``host_id`` is ``_make_id("host", <ComputerName>)`` — the id every collector
    hangs its top-level domain nodes off. The chosen name for the id is the most
    human-meaningful name available (``%COMPUTERNAME%``), so the id is stable
    across runs. Reads only scalar, non-secret machine facts.
    """
    facts = _host_facts()

    computer_name = (facts.get("ComputerName") or "").strip() or host_tok
    id_basis = computer_name or host_tok
    host_id = _make_id("host", id_basis)

    os_name = (facts.get("Caption") or "Windows").strip()
    os_version = (facts.get("Version") or "").strip() or None
    build_number = (facts.get("BuildNumber") or "").strip() or None
    manufacturer = (facts.get("Manufacturer") or "").strip() or None
    model_id = (facts.get("Model") or "").strip() or None
    chip = (facts.get("CpuName") or "").strip() or None
    cpu_cores = _safe_int(facts.get("Cores"))
    logical_cores = _safe_int(facts.get("Logical"))
    ram_bytes = _safe_int(facts.get("TotalPhysicalMemory"))

    # Label: "<ComputerName> (<Manufacturer> <Model>)" when both known, degrading gracefully.
    display_name = computer_name or host_tok
    if model_id:
        label = f"{display_name} ({model_id})"
    else:
        label = display_name

    meta: dict[str, Any] = {"os": os_name}
    if os_version:
        meta["os_version"] = os_version
    if build_number:
        meta["build"] = build_number
    if manufacturer:
        meta["manufacturer"] = manufacturer
    if model_id:
        meta["model_id"] = model_id
    if chip:
        meta["chip"] = chip
    if cpu_cores is not None:
        meta["cpu_cores"] = cpu_cores
    if logical_cores is not None:
        meta["logical_cores"] = logical_cores
    if ram_bytes is not None and ram_bytes > 0:
        meta["ram_bytes"] = ram_bytes
        meta["ram_human"] = _human_bytes(ram_bytes)
    meta["hostname"] = computer_name or host_tok

    node = build_node(
        label=label,
        system_kind="host",
        source_file=f"system://{host_tok}",
        file_type="concept",
        source_location="L1",
        metadata=meta,
        id=host_id,
    )
    return host_id, node


# ---------------------------------------------------------------------------
# Collector orchestration
# ---------------------------------------------------------------------------

def _collectors() -> list:
    """Return the list of collector ``collect`` callables (host/spec FIRST).

    Imported lazily so a failure to import one collector module does not prevent
    the rest (or the host node) from being produced. ``collect_host`` is first per
    the design ("call collect_host FIRST"); the remaining order is irrelevant
    because node ids are global/host-scoped and edges are reconciled at the end.
    """
    fns: list = []
    # collect_host MUST be first.
    _collector_modules = [
        "collect_host",
        "collect_disks",
        "collect_apps",
        "collect_services",
        "collect_settings",
        "collect_files",
        "collect_network",
    ]
    for mod_name in _collector_modules:
        try:
            mod = __import__(f"graphify.sysmap.{mod_name}", fromlist=["collect"])
            fn = getattr(mod, "collect", None)
            if callable(fn):
                fns.append(fn)
        except Exception:
            # A broken/absent collector module is skipped; the others still run.
            continue
    return fns


def extract_system(
    deep_roots: list | None = None,
    max_files: int = 20000,
    max_depth: int = 6,
    host: str | None = None,
) -> dict[str, Any]:
    """Scan THIS Windows machine and return a canonical extraction chunk.

    Builds the host (machine root) node, runs every ``graphify.sysmap.collect_*``
    collector, concatenates the results, de-duplicates nodes by id (first-wins),
    and drops edges whose endpoints are not in the final node set.

    Parameters
    ----------
    deep_roots : list[str | Path] | None
        Roots the filesystem collector fully indexes (e.g. the user home,
        ``C:\\Program Files``). ``None`` => curated catalog only (no deep walk).
        Passed verbatim to collectors via ``opts["deep_roots"]``.
    max_files : int, default 20000
        Hard cap on file/dir nodes (``opts["max_files"]``). Mandatory bound.
    max_depth : int, default 6
        Maximum directory recursion depth (``opts["max_depth"]``).
    host : str | None
        Optional override for the host token used in synthetic ``system://<host>``
        source URIs. ``None`` => auto-detect (``%COMPUTERNAME%``/hostname).

    Returns
    -------
    dict
        ``{"nodes": [...], "edges": [...]}`` — always a valid dict. On total
        failure both lists are empty. This function NEVER raises.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _absorb(result: Any) -> None:
        """Concatenate a collector result, deduping nodes by id (first-wins)."""
        if not isinstance(result, dict):
            return
        for n in result.get("nodes", []) or []:
            if not isinstance(n, dict):
                continue
            nid = n.get("id")
            if not nid or nid in seen_ids:
                continue  # first occurrence wins
            seen_ids.add(nid)
            nodes.append(n)
        for e in result.get("edges", []) or []:
            if isinstance(e, dict):
                edges.append(e)

    try:
        host_tok = host.strip() if isinstance(host, str) and host.strip() else _hostname_token()

        # 1) Emit the host node FIRST so its id is reserved (first-wins) and every
        #    collector can hang its domain nodes off host_id.
        try:
            host_id, host_node = _build_host(host_tok)
            _absorb({"nodes": [host_node], "edges": []})
        except Exception:
            # Even host-node construction must not abort the scan. Fall back to a
            # deterministic id so collector edges to host still resolve, and emit a
            # minimal host node so the graph has a root.
            host_id = _make_id("host", host_tok)
            try:
                _absorb({
                    "nodes": [build_node(
                        label=host_tok,
                        system_kind="host",
                        source_file=f"system://{host_tok}",
                        file_type="concept",
                        source_location="L1",
                        metadata={},
                        id=host_id,
                    )],
                    "edges": [],
                })
            except Exception:
                pass

        # 2) Build the opts dict every collector receives.
        opts: dict[str, Any] = {
            "deep_roots": deep_roots if deep_roots is not None else [],
            "max_files": max_files,
            "max_depth": max_depth,
            "host": host_tok,
        }

        # 3) Run each collector (collect_host first). A collector that raises is
        #    skipped — the contract says it never should, but we guard anyway.
        for collect in _collectors():
            try:
                _absorb(collect(host_id, opts))
            except Exception:
                continue
    except Exception:
        # Absolute backstop: return whatever was collected so far, never raise.
        pass

    # 4) Drop dangling edges: any edge whose source/target is not an emitted node.
    #    Prevents silent build-time drops (build.py:230-231) from hiding collector
    #    bugs and keeps the returned chunk self-consistent.
    final_node_ids = {n["id"] for n in nodes if isinstance(n, dict) and n.get("id")}
    clean_edges: list[dict[str, Any]] = []
    for e in edges:
        src = e.get("source")
        tgt = e.get("target")
        if src in final_node_ids and tgt in final_node_ids:
            clean_edges.append(e)

    return {"nodes": nodes, "edges": clean_edges}


# ---------------------------------------------------------------------------
# Source-file ownership — for `--remap` prune_sources.
# ---------------------------------------------------------------------------

def system_source_files(graph_path: str) -> list[str]:
    """Return the ``source_file`` prefixes/paths this feature OWNS in ``graph_path``.

    Used by the ``system --remap`` path as ``build_merge(..., prune_sources=...)``
    so a re-map prunes ONLY the system nodes (and refreshes them), leaving any
    co-resident code-graph nodes intact.

    ``build_merge`` prunes by EXACT ``source_file`` match (build.py:422-425), so we
    return the concrete ``source_file`` strings present on system nodes rather than
    bare prefixes. A node is "owned" when EITHER:

      * its ``source_file`` starts with ``system://`` (synthetic URIs for
        non-file entities: host, specs, disks, services, settings, network,
        peers); OR
      * it carries ``metadata['system_kind']`` (covers the real-path nodes this
        feature emits — apps under ``C:\\Program Files\\...``, deep-walked
        files/dirs — whose ``source_file`` is a real absolute path, not a
        ``system://`` URI).

    Returns a de-duplicated list. On any error (missing/unreadable/non-JSON file)
    returns ``[]`` so a re-map degrades to a non-pruning merge rather than crashing.
    """
    try:
        p = Path(graph_path)
        if not p.is_file():
            return []
        import json
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []

    owned: set[str] = set()
    try:
        for n in data.get("nodes", []) or []:
            if not isinstance(n, dict):
                continue
            sf = n.get("source_file")
            if not isinstance(sf, str) or not sf:
                continue
            if sf.startswith("system://"):
                owned.add(sf)
                continue
            meta = n.get("metadata")
            if isinstance(meta, dict) and meta.get("system_kind"):
                owned.add(sf)
    except Exception:
        return []

    return sorted(owned)
