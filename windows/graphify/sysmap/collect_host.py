"""graphify.sysmap.collect_host — host hardware-spec collector for `graphify system` (Windows).

Domain: ``host`` / ``spec``.

Emits the CPU / RAM / GPU sub-spec nodes of THIS Windows machine and hangs them off
the host (machine root) node. It does **not** re-emit the host node itself — the
orchestrator emits the host node once and passes its id in as ``host_id`` (see the
COLLECTOR CONTRACT in ``graphify.sysmap.helpers``).

Nodes emitted (host-scoped ids, synthetic ``system://<host>/spec/<kind>`` sources):
    * spec / cpu  — ``Win32_Processor`` (Name, NumberOfCores, NumberOfLogicalProcessors)
    * spec / ram  — ``Win32_ComputerSystem.TotalPhysicalMemory``
    * spec / gpu  — ``Win32_VideoController`` (Name, AdapterRAM, DriverVersion), ONE node
                    per video controller. For NVIDIA cards the true VRAM / driver are
                    pulled from ``nvidia-smi`` (AdapterRAM is a uint32 and overflows past
                    ~4GB, so it is unreliable for an 8 GB+ discrete GPU).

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
path host "<gpu name>"`` still resolves: path traversal is relation-agnostic.

Each GPU gets a UNIQUE host-scoped spec id — ``_make_id("spec", host_id, "gpu", name)``
— because a machine may carry more than one video controller (e.g. an integrated
GPU plus a discrete GPU) and a single ``("spec", host_id, "gpu")`` id would collide.

Read-only. NEVER raises (every external call is wrapped via ``helpers._run_ps`` /
``helpers._run`` and the whole body is guarded); reads NAMES/scalar hardware facts
only — no display serial numbers, no secrets. All nodes/edges are built with
``helpers.build_node`` / ``helpers.build_edge`` and all ids with ``helpers._make_id``.
"""
from __future__ import annotations

import socket
from typing import Any

from graphify.sysmap.helpers import (
    _as_list,
    _make_id,
    _ps_json,
    _run,
    _which,
    build_edge,
    build_node,
)

__all__ = ["collect"]


# ---------------------------------------------------------------------------
# Small read-only helpers (all degrade to None / safe defaults, never raise)
# ---------------------------------------------------------------------------

def _coerce_int(value: Any) -> int | None:
    """Coerce a (possibly stringified, possibly None) CIM value to int, else None.

    CIM uint64 fields (e.g. TotalPhysicalMemory) frequently serialize through
    ConvertTo-Json as a STRING; coerce defensively via ``int(str(x))``.
    """
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _hostname_token(opts: dict) -> str:
    """Best-effort short hostname for the synthetic ``system://<host>/...`` source URIs.

    Purely cosmetic (used only inside ``source_file``); the authoritative identity
    is ``host_id``, which the orchestrator passes in. Prefer the caller-supplied
    ``opts['host']`` (per the contract), then COMPUTERNAME / the OS hostname,
    finally a constant. Never raises.
    """
    try:
        if isinstance(opts, dict):
            h = opts.get("host")
            if isinstance(h, str) and h.strip():
                return h.strip()
    except Exception:
        pass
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
# Individual spec collectors. Each appends nodes (+ their contains edge) to the
# supplied lists and swallows its own errors so one failure cannot abort the
# others. Edges are only added when the corresponding node was emitted, so both
# endpoints always resolve (host_id is the orchestrator-emitted root).
# ---------------------------------------------------------------------------

def _emit_spec(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    host_id: str,
    host_tok: str,
    spec_kind: str,
    label: str,
    metadata: dict[str, Any],
    id_suffix: str | None = None,
) -> None:
    """Build one spec node and the structural host ``-contains->`` spec edge.

    Only ``contains`` is emitted (see the module docstring): emitting ``has_spec``
    as well between the same (host, spec) pair makes build collapse the pair and
    silently drop the privileged ``contains`` relation.

    ``id_suffix`` disambiguates multiple nodes of the same ``spec_kind`` (e.g. the
    two GPUs) so their host-scoped ids and source URIs do not collide.
    """
    if id_suffix:
        spec_id = _make_id("spec", host_id, spec_kind, id_suffix)
        source_file = f"system://{host_tok}/spec/{spec_kind}/{id_suffix}"
    else:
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
        rows = _as_list(
            _ps_json(
                "Get-CimInstance Win32_Processor | "
                "Select-Object Name,NumberOfCores,NumberOfLogicalProcessors | "
                "ConvertTo-Json -Depth 4"
            )
        )
        if not rows:
            return
        cpu = rows[0]
        if not isinstance(cpu, dict):
            return
        brand_raw = cpu.get("Name")
        brand = brand_raw.strip() if isinstance(brand_raw, str) and brand_raw.strip() else None
        physical = _coerce_int(cpu.get("NumberOfCores"))
        logical = _coerce_int(cpu.get("NumberOfLogicalProcessors"))
        if not brand and physical is None and logical is None:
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
        rows = _as_list(
            _ps_json(
                "Get-CimInstance Win32_ComputerSystem | "
                "Select-Object TotalPhysicalMemory | "
                "ConvertTo-Json -Depth 4"
            )
        )
        if not rows:
            return
        cs = rows[0]
        if not isinstance(cs, dict):
            return
        total = _coerce_int(cs.get("TotalPhysicalMemory"))
        if total is None or total <= 0:
            return
        label = f"RAM: {_human_bytes(total)}"
        meta: dict[str, Any] = {"total_bytes": total, "total_human": _human_bytes(total)}
        _emit_spec(nodes, edges, host_id, host_tok, "ram", label, meta)
    except Exception:
        return


def _nvidia_smi_index() -> dict[str, dict[str, Any]]:
    """Return true NVIDIA GPU facts keyed by lowercased name, or ``{}``.

    AdapterRAM (uint32) overflows past ~4GB, so for NVIDIA cards we prefer
    nvidia-smi's ``memory.total`` (real VRAM), ``driver_version``, and CUDA-capable
    name. Guarded by ``_which`` — nvidia-smi is NOT always on PATH (helpers probes
    System32, where modern drivers install it). Never raises; absent tool => {}.
    """
    index: dict[str, dict[str, Any]] = {}
    try:
        smi = _which("nvidia-smi")
        if not smi:
            return index
        out = _run(
            [smi, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"],
            timeout=20,
        )
        if not out:
            return index
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if not parts or not parts[0]:
                continue
            name = parts[0]
            facts: dict[str, Any] = {"name": name}
            # memory.total comes as e.g. "8192 MiB".
            if len(parts) > 1 and parts[1]:
                facts["vram"] = parts[1]
                mib = parts[1].split()[0] if parts[1].split() else None
                vbytes = _coerce_int(mib)
                if vbytes is not None:
                    facts["vram_bytes"] = vbytes * 1024 * 1024
            if len(parts) > 2 and parts[2]:
                facts["driver_version"] = parts[2]
            index[name.lower()] = facts
    except Exception:
        return index
    return index


def _collect_gpu(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    host_id: str,
    host_tok: str,
) -> None:
    try:
        rows = _as_list(
            _ps_json(
                "Get-CimInstance Win32_VideoController | "
                "Select-Object Name,AdapterRAM,DriverVersion | "
                "ConvertTo-Json -Depth 4"
            )
        )
        if not rows:
            return
        nv = _nvidia_smi_index()
        seen_suffixes: set[str] = set()
        for idx, gpu in enumerate(rows):
            if not isinstance(gpu, dict):
                continue
            name_raw = gpu.get("Name")
            name = (
                name_raw.strip() if isinstance(name_raw, str) and name_raw.strip() else "GPU"
            )
            meta: dict[str, Any] = {"name": name}

            driver = gpu.get("DriverVersion")
            if isinstance(driver, str) and driver.strip():
                meta["driver_version"] = driver.strip()

            # AdapterRAM is a uint32 and overflows past ~4GB; keep it only as a
            # raw hint, never as authoritative VRAM.
            adapter_ram = _coerce_int(gpu.get("AdapterRAM"))

            # Prefer nvidia-smi's true VRAM / driver for NVIDIA cards. Match by
            # exact lowercased name first, then a loose "nvidia" substring fall-back.
            nv_facts: dict[str, Any] | None = nv.get(name.lower())
            if nv_facts is None and "nvidia" in name.lower() and nv:
                # Single-NVIDIA-card case: take the sole nvidia-smi entry.
                if len(nv) == 1:
                    nv_facts = next(iter(nv.values()))

            vram_human: str | None = None
            if nv_facts:
                if nv_facts.get("vram"):
                    meta["vram"] = nv_facts["vram"]
                    vram_human = str(nv_facts["vram"])
                if nv_facts.get("vram_bytes") is not None:
                    meta["vram_bytes"] = nv_facts["vram_bytes"]
                # nvidia-smi's driver string (e.g. "580.00") is the user-facing
                # one; keep CIM's under a separate key so both are visible.
                if nv_facts.get("driver_version"):
                    if "driver_version" in meta:
                        meta["cim_driver_version"] = meta["driver_version"]
                    meta["driver_version"] = nv_facts["driver_version"]
            elif adapter_ram is not None and adapter_ram > 0:
                # Non-NVIDIA (or no smi): fall back to AdapterRAM as a best-effort
                # hint, flagged as possibly-truncated.
                meta["adapter_ram_bytes"] = adapter_ram
                vram_human = _human_bytes(adapter_ram)

            # Build a descriptive label: "GPU: NVIDIA GeForce RTX (8192 MiB)".
            if vram_human:
                label = f"GPU: {name} ({vram_human})"
            else:
                label = f"GPU: {name}"

            # Unique host-scoped id per controller (two GPUs on this machine).
            suffix = name
            if suffix in seen_suffixes:
                suffix = f"{name}_{idx}"
            seen_suffixes.add(suffix)

            _emit_spec(nodes, edges, host_id, host_tok, "gpu", label, meta, id_suffix=suffix)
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
        ``opts['host']`` (if present) is used as the cosmetic host token in the
        synthetic ``system://<host>/...`` source URIs.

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

        host_tok = _hostname_token(opts)

        _collect_cpu(nodes, edges, host_id, host_tok)
        _collect_ram(nodes, edges, host_id, host_tok)
        _collect_gpu(nodes, edges, host_id, host_tok)
    except Exception:
        # Absolute backstop — return partial results, never raise.
        return {"nodes": nodes, "edges": edges}

    return {"nodes": nodes, "edges": edges}
