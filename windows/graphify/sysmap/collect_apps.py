"""graphify.sysmap.collect_apps — the *apps / programs* collector for `graphify system` (Windows).

Domain: ``apps``.

Emits, for THIS Windows machine (read-only):

  * **app** nodes — one per distinct program, GLOBAL id (``_make_id("app", <name>)``)
    so the same tool present via two install sources collapses to a single node
    with two ``installed_by`` edges (the mcp global-id pattern). ``file_type='code'``
    so apps stay prominent in callflow/tree views.
  * **package_manager** nodes — one per recognised manager/install source that is
    PRESENT on this machine, GLOBAL id (``_make_id("pm", <manager>)``),
    ``file_type='concept'``.

Edges (mirror the macOS reference exactly):

  * ``app -installed_by-> package_manager``  (install provenance; EXTRACTED)
  * ``package_manager -contains-> app``       (structural ownership; EXTRACTED)
  * ``host -contains-> package_manager``      (hang the manager off the host root)
  * ``host -contains-> app``                  (so GUI / registry apps with no manager
                                               are still reachable from the host root)

Sources (each external tool guarded by ``_which`` / ``_run`` / ``_run_ps`` so a
MISSING binary or absent registry hive degrades to nothing — never crashes):

  * Registry uninstall keys (PRIMARY) — the three standard Uninstall hives
    (HKLM 64-bit, HKLM WOW6432Node 32-bit, HKCU per-user). Read DisplayName,
    DisplayVersion, Publisher, InstallLocation, WindowsInstaller (provenance
    "msi" when WindowsInstaller=1, else "registry"). NAMES / version only.
  * winget — ``winget list`` (provenance "winget"); ``_which("winget")`` guard;
    timeout 60. Output is a fixed-width TEXT TABLE (no JSON in most versions) with
    a progress-bar preamble, so we strip carriage returns, anchor on the "Name"
    header, parse fixed-width columns, and skip gracefully if unparseable.
  * Get-AppxPackage (Store apps, provenance "store") — Name, PackageFullName,
    Publisher; timeout 60.
  * uv — ``uv tool list`` (provenance "uv"); ``_which`` guard.
  * pip — ``pip list`` (provenance "pip"); ``_which`` guard.
  * npm -g — ``npm ls -g --depth=0 --json`` (provenance "npm"); ``_which`` guard.

These map onto the macOS reference's manager part-scheme (``_make_id("pm", <key>)``)
with Windows-native keys: registry / msi / winget / store / uv / pip / npm.

HARD RULES honoured (see graphify.sysmap.helpers COLLECTOR CONTRACT):
  * NEVER raises — every subprocess / registry / PowerShell access is wrapped; on
    any failure we return whatever was collected so far. ``collect`` returns at
    minimum ``{"nodes": [], "edges": []}``.
  * READ-ONLY, NAMES ONLY — we read application display names, publishers and
    version strings; never any secret value, never a whole hive.
  * Every node/edge is built via ``helpers.build_node`` / ``helpers.build_edge``;
    every id via ``helpers._make_id``. Apps and package_managers use GLOBAL ids
    (no host_id part) so cross-collector provenance edges resolve.
  * An edge is only emitted when BOTH endpoints are emitted as nodes (we track an
    emitted-id set and guard every edge). The host node is emitted by the
    orchestrator, so ``host_id`` is treated as always-present.
"""
from __future__ import annotations

import json
from typing import Any, Optional

from graphify.sysmap.helpers import (
    _as_list,
    _make_id,
    _ps_json,
    _run,
    _run_ps,
    _which,
    build_edge,
    build_node,
)

__all__ = ["collect"]

# Default hard cap on the number of app nodes, per the extract-cap gotcha (a
# runaway scan must never make the graph unusable). Package-manager nodes are
# tiny and not counted against this. A caller may override per-call via
# ``opts["max_apps"]`` (see ``collect``); this constant is never mutated.
_DEFAULT_MAX_APPS = 5000

# Package managers / install sources we know how to interrogate. Each maps to a
# human label used for the package_manager node. Keys are the GLOBAL ``pm`` id
# parts (Windows-native, mirroring the reference's per-source key scheme).
_PM_LABELS: dict[str, str] = {
    "registry": "Windows Programs (registry)",
    "msi": "Windows Installer (MSI)",
    "winget": "winget",
    "store": "Microsoft Store (Appx)",
    "uv": "uv (tools)",
    "pip": "pip",
    "npm": "npm -g",
}


# ---------------------------------------------------------------------------
# Small emit helpers — all guard against duplicate ids and unresolved edges.
# ---------------------------------------------------------------------------

class _Acc:
    """Accumulator that de-dupes node ids and only keeps edges whose endpoints
    are both emitted nodes (the host id is pre-seeded as always-present).

    ``app_cap`` is a HARD cap on the number of *app* nodes (package_manager
    nodes are tiny and not counted), per the extract-cap gotcha.
    """

    def __init__(self, host_id: str, app_cap: int) -> None:
        self.nodes: list[dict[str, Any]] = []
        self.edges: list[dict[str, Any]] = []
        self._node_ids: set[str] = set()
        # The orchestrator emits the host node; treat it as present so
        # host -> X edges resolve.
        self._present: set[str] = {host_id}
        self._edge_keys: set[tuple[str, str, str]] = set()
        self.app_cap: int = app_cap
        self._app_count: int = 0

    def has_node(self, nid: str) -> bool:
        return nid in self._node_ids

    def note_app(self) -> None:
        self._app_count += 1

    def app_cap_reached(self) -> bool:
        return self._app_count >= self.app_cap

    def add_node(self, node: Optional[dict[str, Any]]) -> Optional[str]:
        if not node:
            return None
        nid = node.get("id")
        if not nid:
            return None
        if nid not in self._node_ids:
            self._node_ids.add(nid)
            self._present.add(nid)
            self.nodes.append(node)
        return nid

    def has(self, nid: Optional[str]) -> bool:
        return bool(nid) and nid in self._present

    def add_edge(
        self,
        source: Optional[str],
        target: Optional[str],
        relation: str,
        *,
        source_file: str = "",
        context: Optional[str] = None,
    ) -> None:
        # Only emit when BOTH endpoints are emitted nodes (build silently drops
        # edges to unknown ids). Skip self-loops.
        if not self.has(source) or not self.has(target):
            return
        if source == target:
            return
        key = (source, target, relation)  # type: ignore[assignment]
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append(
            build_edge(source, target, relation, source_file=source_file, context=context)  # type: ignore[arg-type]
        )


def _app_source_uri(name: str) -> str:
    """Synthetic, host-agnostic source path for an app discovered via a manager
    (no real install path). Apps are GLOBAL entities, so this URI is host-agnostic."""
    return "system://applications/" + name


def _emit_app(
    acc: _Acc,
    host_id: str,
    *,
    name: str,
    install_source: str,
    source_file: str,
    version: Optional[str] = None,
    bundle_id: Optional[str] = None,
    vendor: Optional[str] = None,
    pm_id: Optional[str] = None,
    pm_source_file: str = "",
) -> Optional[str]:
    """Emit (or reuse) a GLOBAL app node and wire its edges.

    Returns the app node id, or ``None`` if the app could not be emitted (e.g.
    the global app cap is reached and this is a brand-new app).
    """
    name = (name or "").strip()
    if not name:
        return None

    app_id = _make_id("app", name)

    # Respect the hard cap, but only for genuinely new app nodes. An app we have
    # already emitted (e.g. same tool from a second manager) is NOT a new node and
    # may still get an additional provenance edge below.
    is_new = not acc.has_node(app_id)
    if is_new and acc.app_cap_reached():
        # We cannot emit the node, so emitting any edge to it would dangle and be
        # dropped by build — skip entirely.
        return None
    if is_new:
        acc.note_app()

    meta: dict[str, Any] = {"install_source": install_source}
    if version:
        meta["version"] = version
    if bundle_id:
        meta["bundle_id"] = bundle_id
    if vendor:
        meta["vendor"] = vendor

    node = build_node(
        label=name,
        system_kind="app",
        source_file=source_file or _app_source_uri(name),
        file_type="code",
        metadata=meta,
        id=app_id,
    )
    acc.add_node(node)

    # Hang every app off the host so GUI / registry apps (no manager) stay reachable.
    acc.add_edge(host_id, app_id, "contains", source_file=source_file or _app_source_uri(name))

    # Install provenance, only when a present package-manager node exists.
    if pm_id and acc.has(pm_id):
        acc.add_edge(app_id, pm_id, "installed_by", source_file=source_file or pm_source_file, context=install_source)
        acc.add_edge(pm_id, app_id, "contains", source_file=pm_source_file)

    return app_id


def _emit_pm(acc: _Acc, host_id: str, manager: str, binary_path: Optional[str]) -> Optional[str]:
    """Emit a GLOBAL package_manager node (present=True) and hang it off the host.

    Returns the pm node id.
    """
    label = _PM_LABELS.get(manager, manager)
    pm_id = _make_id("pm", manager)
    src = "system://package-managers/" + manager
    meta: dict[str, Any] = {"manager": manager, "present": True}
    if binary_path:
        meta["binary_path"] = binary_path
    node = build_node(
        label=label,
        system_kind="package_manager",
        source_file=src,
        file_type="concept",
        metadata=meta,
        id=pm_id,
    )
    acc.add_node(node)
    acc.add_edge(host_id, pm_id, "contains", source_file=src)
    return pm_id


def _clean_str(v: Any) -> Optional[str]:
    """Coerce a JSON scalar to a non-empty trimmed str, else None."""
    if v is None:
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, (str, int, float)):
        s = str(v).strip()
        return s or None
    return None


# ---------------------------------------------------------------------------
# Registry uninstall keys (PRIMARY) — HKLM 64-bit, HKLM WOW6432Node, HKCU.
# ---------------------------------------------------------------------------

# (registry path, scope label) for the three standard Uninstall hives.
_UNINSTALL_KEYS: tuple[tuple[str, str], ...] = (
    (r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "machine"),
    (r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*", "machine_wow64"),
    (r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "user"),
)


def _collect_registry(acc: _Acc, host_id: str) -> None:
    """Enumerate installed programs from the three Uninstall registry hives.

    Provenance is "msi" when WindowsInstaller=1, else "registry"; both pm nodes
    are emitted lazily (only when at least one app uses them). NAMES / version
    only — we never read a whole hive, only the five named properties.
    """
    reg_pm: Optional[str] = None
    msi_pm: Optional[str] = None
    reg_src = "system://package-managers/registry"
    msi_src = "system://package-managers/msi"

    for key, scope in _UNINSTALL_KEYS:
        # Select only the named, non-sensitive properties. Get-ItemProperty on a
        # wildcard path enumerates every subkey; missing hive -> no output -> [].
        cmd = (
            "Get-ItemProperty '" + key + "' | "
            "Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation,WindowsInstaller | "
            "ConvertTo-Json -Depth 4"
        )
        rows = _as_list(_ps_json(cmd, timeout=30))
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = _clean_str(row.get("DisplayName"))
            if not name:
                continue  # skip nameless update/component entries
            version = _clean_str(row.get("DisplayVersion"))
            publisher = _clean_str(row.get("Publisher"))
            install_loc = _clean_str(row.get("InstallLocation"))
            is_msi = False
            wi = row.get("WindowsInstaller")
            try:
                is_msi = int(str(wi)) == 1 if wi is not None else False
            except (ValueError, TypeError):
                is_msi = False

            if is_msi:
                if msi_pm is None:
                    msi_pm = _emit_pm(acc, host_id, "msi", None)
                pm_id, pm_src, src_label = msi_pm, msi_src, "msi"
            else:
                if reg_pm is None:
                    reg_pm = _emit_pm(acc, host_id, "registry", None)
                pm_id, pm_src, src_label = reg_pm, reg_src, "registry"

            # Use the real install location as source_file when known, else the
            # synthetic app URI (mirrors the reference's real-path-when-available).
            src_file = install_loc if install_loc else _app_source_uri(name)
            _emit_app(
                acc,
                host_id,
                name=name,
                install_source=src_label,
                source_file=src_file,
                version=version,
                vendor=publisher,
                pm_id=pm_id,
                pm_source_file=pm_src,
            )
            if acc.app_cap_reached():
                return


# ---------------------------------------------------------------------------
# winget — fixed-width text table with a progress-bar preamble.
# ---------------------------------------------------------------------------

def _parse_winget_list(out: str) -> list[tuple[str, Optional[str]]]:
    """Parse `winget list` text-table output into [(name, version|None)].

    winget emits a carriage-return progress-bar preamble, then a fixed-width
    table: a header line containing ``Name  Id  Version  Available  Source`` and
    a dashes separator line, then one row per package. We strip ``\\r``, anchor on
    the literal ``Name`` token in the header, derive column start offsets from the
    header tokens, and slice each data row by those offsets. Robust to the
    spinner junk that shares the header's physical line; returns ``[]`` if the
    layout can't be recognised.
    """
    if not out:
        return []
    # Collapse the carriage-return progress spam: the final state of each
    # CR-overwritten line is what we want, so split on both \r and \n and drop
    # the spinner-only fragments by working line-by-line on the \n-split text
    # after removing \r entirely (the header/table use \n).
    text = out.replace("\r", "\n")
    lines = [ln for ln in text.split("\n")]

    # Find the dashes separator line (a run of '-' >= 10). The header is the
    # nearest preceding line that contains the literal 'Name'.
    sep_idx = -1
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if len(stripped) >= 10 and set(stripped) == {"-"}:
            sep_idx = i
            break
    if sep_idx <= 0:
        return []

    # The header may share its physical line with spinner junk; find 'Name' on
    # the separator's preceding lines, scanning back a few lines.
    header_line: Optional[str] = None
    for j in range(sep_idx - 1, max(-1, sep_idx - 4), -1):
        if "Name" in lines[j] and "Id" in lines[j]:
            header_line = lines[j]
            break
    if header_line is None:
        return []

    # Anchor on the real header start ('Name'); everything before is spinner junk.
    name_pos = header_line.find("Name")
    if name_pos < 0:
        return []
    header = header_line[name_pos:]

    # Column offsets (relative to name_pos) from the header tokens, in order.
    col_tokens = ("Name", "Id", "Version", "Available", "Source")
    offsets: list[int] = []
    for tok in col_tokens:
        p = header.find(tok)
        if p >= 0:
            offsets.append(p)
    if len(offsets) < 2:  # need at least Name + Id to delimit the name column
        return []
    name_start = offsets[0]
    name_end = offsets[1]
    ver_start = header.find("Version")
    ver_end = header.find("Available")
    if ver_end < 0:
        ver_end = header.find("Source")
    if ver_end < 0:
        ver_end = len(header) + 10000  # take rest of line

    pkgs: list[tuple[str, Optional[str]]] = []
    for ln in lines[sep_idx + 1:]:
        if not ln.strip():
            continue
        # Re-anchor each data row at the same absolute name_pos.
        if len(ln) <= name_pos:
            continue
        row = ln[name_pos:]
        name = row[name_start:name_end].strip()
        # Strip the unicode ellipsis winget uses to truncate long names.
        name = name.rstrip("…").strip()
        if not name or name == "Name":
            continue
        version: Optional[str] = None
        if ver_start >= 0 and len(row) > ver_start:
            version = row[ver_start:ver_end].strip() or None
            if version in ("", "Unknown"):
                version = None
        pkgs.append((name, version))
    return pkgs


def _collect_winget(acc: _Acc, host_id: str) -> None:
    winget = _which("winget")
    if not winget:
        return
    # --disable-interactivity + --accept-source-agreements so we never block.
    out = _run(
        [winget, "list", "--disable-interactivity", "--accept-source-agreements"],
        timeout=60,
    )
    if out is None:
        return
    pkgs = _parse_winget_list(out)
    if not pkgs:
        return
    pm_id = _emit_pm(acc, host_id, "winget", winget)
    src = "system://package-managers/winget"
    for name, version in pkgs:
        _emit_app(
            acc,
            host_id,
            name=name,
            install_source="winget",
            source_file=_app_source_uri(name),
            version=version,
            pm_id=pm_id,
            pm_source_file=src,
        )
        if acc.app_cap_reached():
            return


# ---------------------------------------------------------------------------
# Microsoft Store apps — Get-AppxPackage.
# ---------------------------------------------------------------------------

def _appx_version(full_name: Optional[str], name: Optional[str]) -> Optional[str]:
    """Extract the version token from a PackageFullName (Name_Version_arch__hash)."""
    if not full_name or not name:
        return None
    # PackageFullName looks like 'Name_1.2.3.0_x64__hash'; the version follows the
    # name and a single underscore.
    prefix = name + "_"
    if full_name.startswith(prefix):
        rest = full_name[len(prefix):]
        ver = rest.split("_", 1)[0].strip()
        return ver or None
    return None


def _collect_appx(acc: _Acc, host_id: str) -> None:
    cmd = (
        "Get-AppxPackage | Select-Object Name,PackageFullName,Publisher | "
        "ConvertTo-Json -Depth 4"
    )
    rows = _as_list(_ps_json(cmd, timeout=60))
    if not rows:
        return
    pm_id = _emit_pm(acc, host_id, "store", None)
    src = "system://package-managers/store"
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = _clean_str(row.get("Name"))
        if not name:
            continue
        full_name = _clean_str(row.get("PackageFullName"))
        publisher = _clean_str(row.get("Publisher"))
        version = _appx_version(full_name, name)
        _emit_app(
            acc,
            host_id,
            name=name,
            install_source="store",
            source_file=_app_source_uri(name),
            version=version,
            bundle_id=full_name,
            vendor=publisher,
            pm_id=pm_id,
            pm_source_file=src,
        )
        if acc.app_cap_reached():
            return


# ---------------------------------------------------------------------------
# uv — `uv tool list`.
# ---------------------------------------------------------------------------

def _parse_uv_tool_list(out: str) -> list[tuple[str, Optional[str]]]:
    """Parse `uv tool list` into [(name, version|None)].

    Format: top-level package lines have NO leading whitespace and a version
    token like ``graphifyy v0.8.35``; entry-point lines start with ``- `` and are
    ignored. Robust to extra columns from --show-* flags (we take the first token
    as the name and the first ``vX`` token as the version).
    """
    pkgs: list[tuple[str, Optional[str]]] = []
    for raw in out.splitlines():
        if not raw.strip():
            continue
        if raw[:1].isspace() or raw.lstrip().startswith("-"):
            # entry-point / continuation line
            continue
        toks = raw.split()
        if not toks:
            continue
        name = toks[0]
        version: Optional[str] = None
        for t in toks[1:]:
            if len(t) > 1 and t[0] == "v" and t[1].isdigit():
                version = t[1:]
                break
        pkgs.append((name, version))
    return pkgs


def _collect_uv(acc: _Acc, host_id: str) -> None:
    uv = _which("uv")
    if not uv:
        return
    out = _run([uv, "tool", "list"])
    if out is None:
        return
    pkgs = _parse_uv_tool_list(out)
    if not pkgs:
        return
    pm_id = _emit_pm(acc, host_id, "uv", uv)
    src = "system://package-managers/uv"
    for name, version in pkgs:
        _emit_app(
            acc,
            host_id,
            name=name,
            install_source="uv",
            source_file=_app_source_uri(name),
            version=version,
            pm_id=pm_id,
            pm_source_file=src,
        )
        if acc.app_cap_reached():
            return


# ---------------------------------------------------------------------------
# pip — `pip list`.
# ---------------------------------------------------------------------------

def _parse_pip_list(out: str) -> list[tuple[str, Optional[str]]]:
    """Parse `pip list` (column format) into [(name, version|None)].

    Skips the ``Package  Version`` header and the dashes separator line; each
    remaining line is ``name<spaces>version``.
    """
    pkgs: list[tuple[str, Optional[str]]] = []
    for raw in out.splitlines():
        ln = raw.rstrip()
        if not ln.strip():
            continue
        toks = ln.split()
        if not toks:
            continue
        first = toks[0]
        # Skip header and dashes separator.
        if first.lower() == "package":
            continue
        if set(first) == {"-"}:
            continue
        name = first
        version = toks[1].strip() if len(toks) > 1 else None
        if version is not None and set(version) == {"-"}:
            version = None
        pkgs.append((name, version))
    return pkgs


def _collect_pip(acc: _Acc, host_id: str) -> None:
    pip = _which("pip")
    if not pip:
        return
    out = _run([pip, "list"], timeout=40)
    if out is None:
        return
    pkgs = _parse_pip_list(out)
    if not pkgs:
        return
    pm_id = _emit_pm(acc, host_id, "pip", pip)
    src = "system://package-managers/pip"
    for name, version in pkgs:
        _emit_app(
            acc,
            host_id,
            name=name,
            install_source="pip",
            source_file=_app_source_uri(name),
            version=version,
            pm_id=pm_id,
            pm_source_file=src,
        )
        if acc.app_cap_reached():
            return


# ---------------------------------------------------------------------------
# npm -g.
# ---------------------------------------------------------------------------

def _parse_npm_json(out: str) -> list[tuple[str, Optional[str]]]:
    """Parse `npm ls -g --depth=0 --json` -> [(name, version|None)]."""
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        return []
    deps = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(deps, dict):
        return []
    pkgs: list[tuple[str, Optional[str]]] = []
    for name, info in deps.items():
        if not name:
            continue
        ver = None
        if isinstance(info, dict):
            v = info.get("version")
            ver = str(v) if v else None
        pkgs.append((str(name), ver))
    return pkgs


def _collect_npm(acc: _Acc, host_id: str) -> None:
    npm = _which("npm")
    if not npm:
        return
    out = _run([npm, "ls", "-g", "--depth=0", "--json"], timeout=40)
    pkgs: list[tuple[str, Optional[str]]] = []
    if out is not None:
        pkgs = _parse_npm_json(out)
    if not pkgs:
        # Fallback: plain listing (lines like `├── pkg@1.2.3`).
        plain = _run([npm, "ls", "-g", "--depth=0"], timeout=40)
        if plain:
            for ln in plain.splitlines():
                ln = ln.strip()
                # strip tree-drawing prefixes
                while ln and ln[0] in "│├└─ ":
                    ln = ln[1:]
                if not ln or ln.endswith(":") or "@" not in ln:
                    continue
                # handle scoped @scope/name@version
                at = ln.rfind("@")
                if at <= 0:
                    continue
                name = ln[:at]
                ver = ln[at + 1:] or None
                if name:
                    pkgs.append((name, ver))
    if not pkgs:
        return
    pm_id = _emit_pm(acc, host_id, "npm", npm)
    src = "system://package-managers/npm"
    for name, version in pkgs:
        _emit_app(
            acc,
            host_id,
            name=name,
            install_source="npm",
            source_file=_app_source_uri(name),
            version=version,
            pm_id=pm_id,
            pm_source_file=src,
        )
        if acc.app_cap_reached():
            return


# ---------------------------------------------------------------------------
# Public entry point.
# ---------------------------------------------------------------------------

def collect(host_id: str, opts: dict) -> dict:
    """Collect app + package_manager nodes/edges for THIS machine.

    See module docstring + the COLLECTOR CONTRACT in graphify.sysmap.helpers.
    NEVER raises: any failure inside a sub-collector is contained and we return
    whatever was gathered so far.
    """
    # ``opts`` is accepted for contract conformance; this domain has no file-walk,
    # so deep_roots / max_depth do not apply. We honour an explicit ``max_apps``
    # override, otherwise fall back to ``max_files`` (the contract's global node
    # cap) clamped to the default, so a tiny ``max_files`` still bounds us.
    app_cap = _DEFAULT_MAX_APPS
    try:
        if isinstance(opts, dict):
            override = opts.get("max_apps")
            if isinstance(override, int) and override > 0:
                app_cap = override
            else:
                mf = opts.get("max_files")
                if isinstance(mf, int) and mf > 0:
                    app_cap = min(mf, _DEFAULT_MAX_APPS)
    except Exception:
        app_cap = _DEFAULT_MAX_APPS

    acc = _Acc(host_id, app_cap)

    # Each collector is independently guarded so one failure never aborts the rest.
    # Registry first (PRIMARY / largest), then the package managers.
    for fn in (
        _collect_registry,
        _collect_winget,
        _collect_appx,
        _collect_uv,
        _collect_pip,
        _collect_npm,
    ):
        try:
            fn(acc, host_id)
        except Exception:
            # Contract: never raise — keep partial results from prior collectors.
            continue

    return {"nodes": acc.nodes, "edges": acc.edges}
