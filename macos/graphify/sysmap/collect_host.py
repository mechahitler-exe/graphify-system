"""graphify.sysmap.collect_host — host hardware-spec collector for `graphify system`.

Domain: ``host`` / ``spec``.

Emits the CPU / RAM / GPU sub-spec nodes of THIS macOS machine and hangs them off
the host (machine root) node. It does **not** re-emit the host node itself — the
orchestrator emits the host node once and passes its id in as ``host_id`` (see the
COLLECTOR CONTRACT in ``graphify.sysmap.helpers``).

Nodes emitted (host-scoped ids, synthetic ``system://<host>/spec/<kind>`` sources):
    * spec / cpu  — ``machdep.cpu.brand_string`` + ``hw.ncpu`` / ``hw.physicalcpu``
    * spec / ram  — ``hw.memsize``
    * spec / gpu  — ``system_profiler -json SPDisplaysDataType`` (chipset, cores, Metal)

Edges emitted (only when the spec node was actually emitted):
    * host ``-contains->`` spec   (structural hierarchy)

We deliberately emit ONLY ``contains`` for the host->spec pair, not also
``has_spec``. ``build([...], directed=True)`` stores edges undirected with
direction in ``_src``/``_tgt`` and collapses *parallel relations between the same
node pair* to a single surviving relation (build.py:263-268). Empirically, when
both ``contains`` and ``has_spec`` are emitted between (host, spec) the build keeps
``has_spec`` and silently DROPS ``contains`` — and ``contains`` is the relation the
tree viz / callflow privilege and that unifies the whole graph hierarchy ("host is
the root; every top-level domain node hangs off host via contains"). Losing it
would break the structural view, so we keep ``contains`` exclusively. ``graphify
path host "Apple M3"`` still resolves: path traversal is relation-agnostic.

Read-only. NEVER raises (every external call is wrapped via ``helpers._run`` and the
whole body is guarded); reads NAMES/scalar hardware facts only — no display serial
numbers, no secrets. All nodes/edges are built with ``helpers.build_node`` /
``helpers.build_edge`` and all ids with ``helpers._make_id``.
"""
from __future__ import annotations

import json
import socket
from typing import Any

from graphify.sysmap.helpers import (
    _make_id,
    _run,
    build_edge,
    build_node,
)

__all__ = ["collect"]


# ---------------------------------------------------------------------------
# Small read-only helpers (all degrade to None / safe defaults, never raise)
# ---------------------------------------------------------------------------

def _sysctl(name: str) -> str | None:
    """Return the string value of a single ``sysctl -n`` key, or None on failure."""
    out = _run(["sysctl", "-n", name])
    if out is None:
        return None
    out = out.strip()
    return out or None


def _sysctl_int(name: str) -> int | None:
    """Return an integer ``sysctl -n`` value, or None if missing/non-numeric."""
    raw = _sysctl(name)
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _hostname_token() -> str:
    """Best-effort short hostname for the synthetic ``system://<host>/...`` source URIs.

    Purely cosmetic (used only inside ``source_file``); the authoritative identity
    is ``host_id``, which the orchestrator passes in. Never raises.
    """
    # Prefer the stable LocalHostName (no spaces); fall back through ComputerName
    # then the OS hostname, finally a constant. Strip any "Key: " prefix scutil
    # prints when a name is set.
    for key in ("LocalHostName", "ComputerName"):
        out = _run(["scutil", "--get", key])
        if out:
            val = out.strip()
            if val and not val.endswith("not set"):
                return val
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
            # Whole numbers render without a trailing ".0"; otherwise one decimal.
            if abs(size - round(size)) < 0.05:
                return f"{int(round(size))} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{n} B"


# ---------------------------------------------------------------------------
# Individual spec collectors. Each appends at most one node (+ its two edges)
# to the supplied lists and swallows its own errors so one failure cannot abort
# the others. Edges are only added when the corresponding node was emitted, so
# both endpoints always resolve (host_id is the orchestrator-emitted root).
# ---------------------------------------------------------------------------

def _emit_spec(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    host_id: str,
    host_tok: str,
    spec_kind: str,
    label: str,
    metadata: dict[str, Any],
) -> None:
    """Build one spec node and the structural host ``-contains->`` spec edge.

    Only ``contains`` is emitted (see the module docstring): emitting ``has_spec``
    as well between the same (host, spec) pair makes build collapse the pair and
    silently drop the privileged ``contains`` relation.
    """
    spec_id = _make_id("spec", host_id, spec_kind)
    source_file = f"system://{host_tok}/spec/{spec_kind}"
    meta = dict(metadata)
    meta["spec_kind"] = spec_kind
    nodes.append(
        build_node(
            label=label,
            system_kind="spec",
            source_file=source_file,
            file_type="concept",
            source_location="L1",
            metadata=meta,
            id=spec_id,
        )
    )
    # Both endpoints are emitted nodes (host_id by the orchestrator, spec_id above),
    # so this edge is guaranteed to resolve and will not be silently dropped.
    edges.append(
        build_edge(host_id, spec_id, "contains", confidence="EXTRACTED", source_file=source_file)
    )


def _collect_cpu(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    host_id: str,
    host_tok: str,
) -> None:
    try:
        brand = _sysctl("machdep.cpu.brand_string")
        logical = _sysctl_int("hw.ncpu")
        physical = _sysctl_int("hw.physicalcpu")
        if not brand and logical is None and physical is None:
            return  # nothing useful to describe a CPU with
        name = brand or "CPU"
        cores = physical if physical is not None else logical
        if cores is not None:
            label = f"{name} ({cores}-core CPU)"
        else:
            label = name
        meta: dict[str, Any] = {}
        if brand:
            meta["brand"] = brand
        if cores is not None:
            meta["cores"] = cores
        if logical is not None:
            meta["logical_cores"] = logical
        if physical is not None:
            meta["physical_cores"] = physical
        _emit_spec(nodes, edges, host_id, host_tok, "cpu", label, meta)
    except Exception:
        # Contract: never raise. Drop this spec on any unexpected error.
        return


def _collect_ram(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    host_id: str,
    host_tok: str,
) -> None:
    try:
        total = _sysctl_int("hw.memsize")
        if total is None or total <= 0:
            return
        label = f"RAM: {_human_bytes(total)}"
        meta: dict[str, Any] = {"total_bytes": total, "total_human": _human_bytes(total)}
        _emit_spec(nodes, edges, host_id, host_tok, "ram", label, meta)
    except Exception:
        return


def _parse_gpu(profiler_json: str) -> dict[str, Any] | None:
    """Parse the first GPU entry from ``system_profiler -json SPDisplaysDataType``.

    Returns a dict of scalar GPU facts (name, gpu_cores, metal, vendor) or None.
    Reads only chipset/core/Metal/vendor fields — never the nested display
    serial-number / product-id PII under ``spdisplays_ndrvs``.
    """
    try:
        data = json.loads(profiler_json)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    entries = data.get("SPDisplaysDataType")
    if not isinstance(entries, list) or not entries:
        return None
    gpu = entries[0]
    if not isinstance(gpu, dict):
        return None

    facts: dict[str, Any] = {}

    name = gpu.get("sppci_model") or gpu.get("_name")
    if isinstance(name, str) and name.strip():
        facts["name"] = name.strip()

    cores_raw = gpu.get("sppci_cores")
    if cores_raw is not None:
        try:
            facts["gpu_cores"] = int(str(cores_raw).strip())
        except (TypeError, ValueError):
            pass

    metal_raw = gpu.get("spdisplays_mtlgpufamilysupport")
    if isinstance(metal_raw, str) and metal_raw:
        # e.g. "spdisplays_metal4" -> "Metal 4"; "spdisplays_metal3" -> "Metal 3".
        if metal_raw.startswith("spdisplays_metal"):
            ver = metal_raw[len("spdisplays_metal"):]
            facts["metal"] = f"Metal {ver}" if ver else "Metal"
        else:
            facts["metal"] = metal_raw

    vendor_raw = gpu.get("spdisplays_vendor") or gpu.get("sppci_vendor")
    if isinstance(vendor_raw, str) and vendor_raw:
        # e.g. "sppci_vendor_Apple" -> "Apple".
        if vendor_raw.startswith("sppci_vendor_"):
            facts["vendor"] = vendor_raw[len("sppci_vendor_"):]
        else:
            facts["vendor"] = vendor_raw

    return facts or None


def _collect_gpu(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    host_id: str,
    host_tok: str,
) -> None:
    try:
        out = _run(["system_profiler", "-json", "SPDisplaysDataType"], timeout=30)
        if not out:
            return
        facts = _parse_gpu(out)
        if not facts:
            return
        name = facts.get("name") or "GPU"
        cores = facts.get("gpu_cores")
        metal = facts.get("metal")
        # Build a descriptive label: "GPU: Apple M3 (10-core, Metal 4)".
        detail_parts: list[str] = []
        if cores is not None:
            detail_parts.append(f"{cores}-core")
        if metal:
            detail_parts.append(str(metal))
        if detail_parts:
            label = f"GPU: {name} ({', '.join(detail_parts)})"
        else:
            label = f"GPU: {name}"
        _emit_spec(nodes, edges, host_id, host_tok, "gpu", label, facts)
    except Exception:
        return


# ---------------------------------------------------------------------------
# Public entry point — the collector contract.
# ---------------------------------------------------------------------------

def collect(host_id: str, opts: dict) -> dict:
    """Collect CPU / RAM / GPU spec nodes for the host and edges back to it.

    Parameters
    ----------
    host_id : str
        Node id of the machine root (``_make_id("host", <hostname>)``), emitted by
        the orchestrator. We hang spec nodes off it; we do NOT re-emit the host node.
    opts : dict
        Plain options dict. This collector has no walk/cap behaviour of its own, so
        ``deep_roots`` / ``max_files`` / ``max_depth`` are not consulted, but the
        signature and tolerance for missing keys are honoured per the contract.

    Returns
    -------
    dict
        ``{"nodes": [...], "edges": [...]}``. Always a valid (possibly empty) result;
        this function never raises — any failure yields whatever was collected so far.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    try:
        # Defensive: tolerate a non-dict opts without crashing the arm.
        if not isinstance(opts, dict):
            opts = {}
        if not host_id:
            # Without a host root we cannot attach spec edges meaningfully; the
            # orchestrator always supplies one, but degrade safely if it doesn't.
            return {"nodes": nodes, "edges": edges}

        host_tok = _hostname_token()

        _collect_cpu(nodes, edges, host_id, host_tok)
        _collect_ram(nodes, edges, host_id, host_tok)
        _collect_gpu(nodes, edges, host_id, host_tok)
    except Exception:
        # Absolute backstop — return partial results, never raise.
        return {"nodes": nodes, "edges": edges}

    return {"nodes": nodes, "edges": edges}
