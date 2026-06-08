"""graphify.sysmap.collect_apps — the *apps / programs* collector for `graphify system`.

Domain: ``apps``.

Emits, for THIS macOS machine (read-only):

  * **app** nodes — one per distinct program, GLOBAL id (``_make_id("app", <name>)``)
    so the same tool present via two install sources collapses to a single node
    with two ``installed_by`` edges (the mcp global-id pattern). ``file_type='code'``
    so apps stay prominent in callflow/tree views.
  * **package_manager** nodes — one per recognised manager that is PRESENT on this
    machine, GLOBAL id (``_make_id("pm", <manager>)``), ``file_type='concept'``.

Edges:

  * ``app -installed_by-> package_manager``  (install provenance; EXTRACTED)
  * ``package_manager -contains-> app``       (structural ownership; EXTRACTED)
  * ``host -contains-> package_manager``      (hang the manager off the host root)
  * ``host -contains-> app``                  (so GUI / PATH apps with no manager are
                                               still reachable from the host root)

Sources (each external tool guarded by ``_which`` / ``_run`` so a MISSING binary
degrades to nothing — brew / npm / pipx / mas are absent on this Mac):

  * GUI: ``/Applications``, ``/System/Applications``, ``~/Applications`` ``.app``
    bundles, reading each ``Contents/Info.plist`` via ``plistlib`` for
    ``CFBundleIdentifier`` + ``CFBundleShortVersionString`` (NAMES/version only).
  * brew:  ``brew list --formula`` / ``brew list --cask``
  * uv:    ``uv tool list``
  * npm:   ``npm ls -g --depth=0 --json`` (fallback parse of plain ``npm ls -g``)
  * pipx:  ``pipx list --json``
  * mas:   ``mas list``

HARD RULES honoured (see graphify.sysmap.helpers COLLECTOR CONTRACT):
  * NEVER raises — every subprocess / filesystem access is wrapped; on any failure
    we return whatever was collected so far. ``collect`` returns at minimum
    ``{"nodes": [], "edges": []}``.
  * READ-ONLY, NAMES ONLY — we read application names, bundle ids and version
    strings; never any secret value.
  * Every node/edge is built via ``helpers.build_node`` / ``helpers.build_edge``;
    every id via ``helpers._make_id``.
  * An edge is only emitted when BOTH endpoints are emitted as nodes (we track an
    emitted-id set and guard every edge). The host node is emitted by the
    orchestrator, so ``host_id`` is treated as always-present.
"""
from __future__ import annotations

import json
import os
import plistlib
from pathlib import Path
from typing import Any, Optional

from graphify.sysmap.helpers import (
    _make_id,
    _run,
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

# GUI application directories to enumerate (only ``.app`` bundles are treated as
# apps; non-bundle entries like /Applications/Utilities are ignored).
_APP_DIRS: tuple[str, ...] = (
    "/Applications",
    "/System/Applications",
    str(Path.home() / "Applications"),
)

# Package managers we know how to interrogate. Each maps to a human label used
# for the package_manager node.
_PM_LABELS: dict[str, str] = {
    "brew_formula": "Homebrew (formula)",
    "brew_cask": "Homebrew (cask)",
    "uv": "uv (tools)",
    "npm": "npm -g",
    "pipx": "pipx",
    "mas": "Mac App Store (mas)",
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
    (no real bundle path). Apps are GLOBAL entities, so this URI is host-agnostic."""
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

    # Hang every app off the host so GUI / PATH apps (no manager) stay reachable.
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


# ---------------------------------------------------------------------------
# GUI apps (.app bundles) — read Info.plist for bundle id + version.
# ---------------------------------------------------------------------------

def _read_bundle_plist(app_path: str) -> tuple[Optional[str], Optional[str]]:
    """Return (CFBundleIdentifier, CFBundleShortVersionString) for an .app bundle.

    Reads NAMES/version only. Returns (None, None) on any error (missing/invalid
    plist). Never raises.
    """
    info = os.path.join(app_path, "Contents", "Info.plist")
    try:
        with open(info, "rb") as fh:
            data = plistlib.load(fh)
    except Exception:
        return None, None
    if not isinstance(data, dict):
        return None, None
    bid = data.get("CFBundleIdentifier")
    ver = data.get("CFBundleShortVersionString") or data.get("CFBundleVersion")
    bid = str(bid) if isinstance(bid, (str, int, float)) and bid != "" else None
    ver = str(ver) if isinstance(ver, (str, int, float)) and ver != "" else None
    return bid, ver


def _collect_gui_apps(acc: _Acc, host_id: str) -> None:
    """Enumerate .app bundles in the standard application directories."""
    for d in _APP_DIRS:
        try:
            entries = sorted(os.listdir(d))
        except OSError:
            continue
        for entry in entries:
            if not entry.endswith(".app"):
                continue
            app_path = os.path.join(d, entry)
            try:
                if not os.path.isdir(app_path):
                    continue
            except OSError:
                continue
            bundle_id, version = _read_bundle_plist(app_path)
            _emit_app(
                acc,
                host_id,
                name=entry,  # keep the ".app" suffix in the label per spec ('Tailscale.app')
                install_source="gui",
                source_file=app_path,  # real bundle path
                version=version,
                bundle_id=bundle_id,
            )
            if acc.app_cap_reached():
                return


# ---------------------------------------------------------------------------
# Homebrew — formula + cask.
# ---------------------------------------------------------------------------

def _collect_brew(acc: _Acc, host_id: str) -> None:
    brew = _which("brew")
    if not brew:
        return  # absent -> emit nothing for brew

    for kind, flag, manager in (
        ("formula", "--formula", "brew_formula"),
        ("cask", "--cask", "brew_cask"),
    ):
        out = _run([brew, "list", flag, "-1"])
        if out is None:
            # Some brew versions don't accept -1 with these flags; retry plain.
            out = _run([brew, "list", flag])
        if out is None:
            continue
        names = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if not names:
            continue
        pm_id = _emit_pm(acc, host_id, manager, brew)
        src = "system://package-managers/" + manager
        for name in names:
            _emit_app(
                acc,
                host_id,
                name=name,
                install_source=manager,
                source_file=_app_source_uri(name),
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
    out = _run([npm, "ls", "-g", "--depth=0", "--json"])
    pkgs: list[tuple[str, Optional[str]]] = []
    if out is not None:
        pkgs = _parse_npm_json(out)
    if not pkgs:
        # Fallback: plain listing (lines like `├── pkg@1.2.3`).
        plain = _run([npm, "ls", "-g", "--depth=0"])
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
# pipx.
# ---------------------------------------------------------------------------

def _parse_pipx_json(out: str) -> list[tuple[str, Optional[str]]]:
    """Parse `pipx list --json` -> [(name, version|None)]."""
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        return []
    venvs = data.get("venvs") if isinstance(data, dict) else None
    if not isinstance(venvs, dict):
        return []
    pkgs: list[tuple[str, Optional[str]]] = []
    for _key, info in venvs.items():
        try:
            main = info["metadata"]["main_package"]
        except (KeyError, TypeError):
            continue
        if not isinstance(main, dict):
            continue
        name = main.get("package") or main.get("name")
        ver = main.get("package_version") or main.get("version")
        if name:
            pkgs.append((str(name), str(ver) if ver else None))
    return pkgs


def _collect_pipx(acc: _Acc, host_id: str) -> None:
    pipx = _which("pipx")
    if not pipx:
        return
    out = _run([pipx, "list", "--json"])
    if out is None:
        return
    pkgs = _parse_pipx_json(out)
    if not pkgs:
        return
    pm_id = _emit_pm(acc, host_id, "pipx", pipx)
    src = "system://package-managers/pipx"
    for name, version in pkgs:
        _emit_app(
            acc,
            host_id,
            name=name,
            install_source="pipx",
            source_file=_app_source_uri(name),
            version=version,
            pm_id=pm_id,
            pm_source_file=src,
        )
        if acc.app_cap_reached():
            return


# ---------------------------------------------------------------------------
# mas (Mac App Store).
# ---------------------------------------------------------------------------

def _parse_mas_list(out: str) -> list[tuple[str, Optional[str]]]:
    """Parse `mas list` -> [(name, version|None)].

    Lines look like: ``497799835  Xcode  (15.0)`` — id, name, then a trailing
    ``(version)``. We take the middle as the name and the parenthesised tail as
    the version.
    """
    pkgs: list[tuple[str, Optional[str]]] = []
    for raw in out.splitlines():
        ln = raw.strip()
        if not ln:
            continue
        parts = ln.split(None, 1)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        rest = parts[1].strip()
        version: Optional[str] = None
        if rest.endswith(")") and "(" in rest:
            lp = rest.rfind("(")
            version = rest[lp + 1:-1].strip() or None
            rest = rest[:lp].strip()
        if rest:
            pkgs.append((rest, version))
    return pkgs


def _collect_mas(acc: _Acc, host_id: str) -> None:
    mas = _which("mas")
    if not mas:
        return
    out = _run([mas, "list"])
    if out is None:
        return
    pkgs = _parse_mas_list(out)
    if not pkgs:
        return
    pm_id = _emit_pm(acc, host_id, "mas", mas)
    src = "system://package-managers/mas"
    for name, version in pkgs:
        _emit_app(
            acc,
            host_id,
            name=name,
            install_source="mas",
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
    for fn in (
        _collect_gui_apps,
        _collect_brew,
        _collect_uv,
        _collect_npm,
        _collect_pipx,
        _collect_mas,
    ):
        try:
            fn(acc, host_id)
        except Exception:
            # Contract: never raise — keep partial results from prior collectors.
            continue

    return {"nodes": acc.nodes, "edges": acc.edges}
