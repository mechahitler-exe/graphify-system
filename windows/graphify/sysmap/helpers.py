"""graphify.sysmap.helpers — shared primitives for the `graphify system` collectors (Windows).

This module is the foundation every `graphify system` collector builds on. It
provides:

  * ``_make_id``  — node-ID hashing, BYTE-IDENTICAL to ``graphify.extract._make_id``
                    (and ``graphify.build._normalize_id``) so edges resolve to nodes.
  * ``build_node`` / ``build_edge`` — emit dicts in graphify's EXACT schema,
                    running label + metadata through graphify's security sanitizers.
  * ``_run`` / ``_which`` — graceful-degrade subprocess + binary-lookup primitives
                    (return ``None`` instead of raising when a tool is missing).
  * ``_run_ps`` / ``_ps_json`` / ``_as_list`` — PowerShell helpers: run a command
                    and (optionally) parse its ``ConvertTo-Json`` output to Python.
  * ``NOISE_DIRS`` — directory names / globs the filesystem walk must skip.

It also documents the collector contract (see "COLLECTOR CONTRACT" below).

SECURITY: collectors read NAMES only — never secret values (env values, tokens,
Wi-Fi PSK, Credential Manager, DPAPI). Every label flows through
``security.sanitize_label`` and every metadata mapping through
``security.sanitize_metadata`` (control chars stripped, HTML-escaped, lengths
capped). Mirrors mcp_ingest's env-name-only rule.

================================================================================
COLLECTOR CONTRACT
================================================================================
Each collector lives in its own module under ``graphify.sysmap`` and exposes a
single top-level callable with this EXACT signature:

    def collect(host_id: str, opts: dict) -> dict:
        '''Return {"nodes": [...], "edges": [...]} for this collector's domain.'''

Parameters
----------
host_id : str
    The node id of the host (machine root), as produced by
    ``_make_id("host", <hostname>)``. Collectors hang their top-level domain
    nodes off this id (e.g. ``host -contains-> disk``), and must NOT re-emit
    the host node themselves — the orchestrator emits it once.

opts : dict
    A plain dict of options. Collectors MUST tolerate missing keys (use
    ``opts.get(key, default)``). Recognised keys:

        deep_roots : list[str | pathlib.Path]
            Roots to fully index in the filesystem walk (e.g. the user home,
            C:\\Program Files). Empty/absent means "curated catalog only, no
            deep walk".
        max_files : int
            Hard cap on the total number of file/dir nodes a collector may emit
            (mandatory to keep the graph usable). Default 20000.
        max_depth : int
            Maximum directory recursion depth for the walk. Default 6.
        host : str
            Best-effort short hostname used inside synthetic
            ``system://<host>/...`` source URIs.

    Collectors may read additional opts they define, but must keep the three
    above authoritative for file-walk behaviour.

Return value
------------
A dict ``{"nodes": [<node dict>, ...], "edges": [<edge dict>, ...]}`` where each
node dict is the output of ``build_node`` (or schema-equivalent) and each edge
dict is the output of ``build_edge``. The orchestrator concatenates every
collector's nodes/edges, de-duplicates by node id (first occurrence wins), and
feeds the combined chunk to ``graphify.build.build([chunk], directed=True,
dedup=False)``.

Hard requirements for every collector
-------------------------------------
  1. NEVER raise. Wrap all subprocess / filesystem access; on any failure return
     whatever was collected so far (``{"nodes": [], "edges": []}`` is valid).
     Use ``_run`` / ``_run_ps`` / ``_ps_json`` / ``_which`` for external tools so
     a missing binary degrades to an empty result instead of crashing the arm.
  2. NEVER read secret values — names/curated-non-sensitive keys only.
  3. Build IDs with ``_make_id`` (or this module's ``build_node`` which calls it)
     so edge endpoints resolve against ``build._normalize_id``.
  4. Only emit an edge when BOTH endpoints are (or will be) emitted as nodes —
     build silently drops edges to unknown ids. Prefer global ids for shared
     entities (apps, package managers, peers) so cross-domain edges resolve;
     host-scope ids (include host_id as a part) for per-machine entities
     (services, settings, interfaces) to avoid collisions across hosts.
  5. Respect ``max_files`` / ``max_depth`` and skip ``NOISE_DIRS`` in any walk.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import unicodedata
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from graphify.security import sanitize_label, sanitize_metadata
from graphify.validate import (
    REQUIRED_EDGE_FIELDS,
    REQUIRED_NODE_FIELDS,
    VALID_CONFIDENCES,
    VALID_FILE_TYPES,
)

__all__ = [
    "_make_id",
    "_run",
    "_run_ps",
    "_ps_json",
    "_as_list",
    "_which",
    "build_node",
    "build_edge",
    "NOISE_DIRS",
    "is_noise_dir",
    "REQUIRED_NODE_FIELDS",
    "REQUIRED_EDGE_FIELDS",
    "VALID_FILE_TYPES",
    "VALID_CONFIDENCES",
]


# ---------------------------------------------------------------------------
# ID hashing — BYTE-IDENTICAL to graphify.extract._make_id (extract.py:65-78)
# and graphify.build._normalize_id (build.py:54-65). DO NOT diverge: edge
# endpoints are reconciled against build._normalize_id, so any difference here
# makes edges silently fail to resolve and get dropped (build.py:230-231).
# ---------------------------------------------------------------------------

def _make_id(*parts: str) -> str:
    r"""Build a stable node ID from one or more name parts.

    BYTE-IDENTICAL copy of ``graphify.extract._make_id``: join non-empty parts
    (each stripped of leading/trailing ``_`` and ``.``) with ``_``, NFKC-normalize,
    replace every run of non-word characters with ``_``, collapse repeated ``_``,
    strip edge ``_``, and casefold. Preserves Unicode letters/digits via
    ``re.UNICODE`` so non-ASCII names stay distinct. Must stay in sync with
    ``build._normalize_id`` or edges will not resolve.
    """
    combined = "_".join(p.strip("_.") for p in parts if p)
    combined = unicodedata.normalize("NFKC", combined)
    cleaned = re.sub(r"[^\w]+", "_", combined, flags=re.UNICODE)
    cleaned = re.sub(r"_+", "_", cleaned)
    return cleaned.strip("_").casefold()


# ---------------------------------------------------------------------------
# Subprocess + binary lookup — the graceful-degrade primitives (Windows)
# ---------------------------------------------------------------------------

# Extra directories to search for binaries beyond %PATH%. Covers winget links,
# NVIDIA's driver dir (nvidia-smi), Tailscale, uv/pip user installs, the user
# .local\bin (where graphify itself lives), and the system locations.
def _extra_bin_dirs() -> tuple[str, ...]:
    """Return Windows install dirs to probe for binaries not on a bare PATH."""
    home = Path.home()
    local_appdata = os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local"))
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    return (
        str(home / ".local" / "bin"),
        str(Path(local_appdata) / "Microsoft" / "WindowsApps"),  # winget app aliases
        str(Path(local_appdata) / "Programs" / "Python" / "Scripts"),
        str(Path(program_files) / "NVIDIA Corporation" / "NVSMI"),  # legacy nvidia-smi
        str(Path(system_root) / "System32"),  # nvidia-smi.exe lives here on modern drivers
        str(Path(program_files) / "Tailscale"),
        str(Path(program_files_x86) / "Tailscale IPN"),
        str(Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0"),
        str(Path(system_root)),
        str(Path(system_root) / "System32" / "wbem"),
    )


# Common executable extensions to try when a bare name was given (PATHEXT order).
_EXE_EXTS: tuple[str, ...] = (".exe", ".cmd", ".bat", ".com", ".ps1", "")


def _which(name: str, extra_paths: Iterable[str] = ()) -> Optional[str]:
    """Locate the binary *name* on ``%PATH%`` plus known Windows install dirs.

    Returns the absolute path to the executable, or ``None`` if it cannot be
    found. ``extra_paths`` is searched first, then ``%PATH%`` (via
    ``shutil.which``, which honours PATHEXT), then a fixed set of common Windows
    install dirs (winget aliases, NVIDIA, Tailscale, user installs). Never raises.
    """
    if not name:
        return None

    def _probe(directory: str) -> Optional[str]:
        try:
            base = Path(directory)
        except (TypeError, ValueError):
            return None
        # If the name already has an extension, test it directly; otherwise try
        # each known executable extension.
        cands = [name] if Path(name).suffix else [name + ext for ext in _EXE_EXTS]
        for cand_name in cands:
            try:
                cand = base / cand_name
                if cand.is_file():
                    return str(cand)
            except OSError:
                continue
        return None

    # Caller-supplied dirs take priority.
    for d in extra_paths:
        hit = _probe(d)
        if hit:
            return hit

    # Standard PATH lookup (shutil.which applies PATHEXT on Windows).
    try:
        found = shutil.which(name)
        if found:
            return found
    except OSError:
        pass

    # Fallback: known install locations not always on a non-interactive PATH.
    for d in _extra_bin_dirs():
        hit = _probe(d)
        if hit:
            return hit

    return None


def _run(args: list[str], timeout: int = 20) -> Optional[str]:
    """Run *args* and return its stdout as a ``str``, or ``None`` on ANY failure.

    The graceful-degrade primitive: a missing binary, non-zero exit, timeout,
    decode error, or any OS error all return ``None`` instead of raising, so a
    collector calling an absent tool (winget / nvidia-smi / tailscale are often
    absent) simply yields nothing rather than crashing the whole `system` arm.

    - ``args`` is an argv list (never a shell string); ``shell=False`` always,
      so there is no shell-injection surface.
    - stdin is closed; stderr is captured and discarded.
    - Output is decoded as UTF-8 with replacement (robust to odd console pages).
    - On timeout the child is killed and ``None`` is returned.
    """
    if not args:
        return None
    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            creationflags=_NO_WINDOW,
        )
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None
    except Exception:
        # Defensive: the contract is "never raises". Any unexpected error
        # degrades to None like a missing tool.
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


# Suppress a flashing console window when launched from a GUI context; harmless
# from a normal terminal. CREATE_NO_WINDOW is Windows-only (0x08000000).
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Resolved once: the PowerShell host. Prefer Windows PowerShell (always present);
# fall back to PowerShell 7 (pwsh) if that is all there is.
_PS_EXE: Optional[str] = None
_PS_RESOLVED = False


def _powershell() -> Optional[str]:
    """Return the path to a PowerShell host, or None. Resolved once and cached."""
    global _PS_EXE, _PS_RESOLVED
    if _PS_RESOLVED:
        return _PS_EXE
    _PS_RESOLVED = True
    _PS_EXE = _which("powershell") or _which("pwsh")
    return _PS_EXE


def _run_ps(command: str, timeout: int = 25) -> Optional[str]:
    """Run a PowerShell *command* string and return stdout, or ``None`` on failure.

    Forces UTF-8 console output so non-ASCII names round-trip cleanly, runs with
    ``-NoProfile -NonInteractive`` and a Bypass execution policy, and degrades to
    ``None`` on any error (missing PowerShell, non-zero exit, timeout). Pipe your
    query through ``ConvertTo-Json -Depth N`` and use ``_ps_json`` to get parsed
    Python objects.
    """
    if not command:
        return None
    ps = _powershell()
    if not ps:
        return None
    # Prepend an output-encoding shim so stdout is UTF-8 regardless of code page.
    wrapped = (
        "$ProgressPreference='SilentlyContinue';"
        "$ErrorActionPreference='SilentlyContinue';"
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
        + command
    )
    return _run(
        [
            ps,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            wrapped,
        ],
        timeout=timeout,
    )


def _ps_json(command: str, timeout: int = 25) -> Any:
    """Run a PowerShell *command* (which must emit JSON) and parse it. ``None`` on failure.

    Caller is responsible for appending ``| ConvertTo-Json -Depth N`` to the
    command. Returns the parsed object (usually a dict for a single result or a
    list for several); use ``_as_list`` to normalise. Returns ``None`` if the
    command failed, produced no output, or the output was not valid JSON.
    """
    out = _run_ps(command, timeout=timeout)
    if not out:
        return None
    out = out.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except (ValueError, TypeError):
        return None


def _as_list(obj: Any) -> list:
    """Normalise a ``_ps_json`` result to a list.

    ``ConvertTo-Json`` emits a bare object for a single row and an array for
    several, and nothing for zero rows. This collapses all three to a list so
    collectors can iterate uniformly: ``None`` -> ``[]``, a dict/scalar -> a
    one-element list, a list -> itself.
    """
    if obj is None:
        return []
    if isinstance(obj, list):
        return obj
    return [obj]


# ---------------------------------------------------------------------------
# Filesystem-walk noise filter (Windows)
# ---------------------------------------------------------------------------

# Directory names / globs / path-suffixes to skip during the file walk. Without
# this the walk explodes on caches, VCS internals, dependency trees, the Windows
# component store, and the recycle bin, making the graph unusable and risking OOM
# during build+cluster. Matching (see is_noise_dir):
#   * plain entries (no separator, no glob char)   -> exact basename match
#   * entries with a glob char and no separator     -> fnmatch against basename
#   * entries with a separator and no glob char     -> path-suffix match
#   * entries with both a separator and a glob char -> fnmatch against full path
NOISE_DIRS: frozenset[str] = frozenset({
    # caches / build / VCS internals
    "Caches",
    "Cache",
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".gradle",
    ".tox",
    ".next",
    ".turbo",
    "DerivedData",
    "target",        # rust/maven build output (kept conservative; see note)
    # Windows-specific noise
    "$Recycle.Bin",
    "System Volume Information",
    # path-suffix forms (Windows component store, installer cache, servicing)
    "Windows/WinSxS",
    "Windows/Installer",
    "Windows/servicing",
    "Windows/SoftwareDistribution",
    "Windows/Temp",
    # path-globs (separator + glob): AppData per-app caches
    "*/AppData/Local/*/Cache*",
    "*/AppData/Local/*/Code Cache",
    "*/AppData/Local/Temp",
    "*/AppData/Local/Microsoft/Windows/INetCache*",
})

# Pre-split for fast matching.
_NOISE_GLOBS: tuple[str, ...] = tuple(
    d for d in NOISE_DIRS if any(c in d for c in "*?[") and "/" not in d
)
_NOISE_NAMES: frozenset[str] = frozenset(
    d for d in NOISE_DIRS if not any(c in d for c in "*?[") and "/" not in d
)
# Path-suffix forms like "Windows/WinSxS" are matched against the full path tail.
_NOISE_PATH_SUFFIXES: tuple[str, ...] = tuple(
    d.replace("\\", "/") for d in NOISE_DIRS if "/" in d and not any(c in d for c in "*?[")
)
# Path-globs like "*/AppData/Local/*/Cache*" are fnmatched against the full path.
_NOISE_PATH_GLOBS: tuple[str, ...] = tuple(
    d.replace("\\", "/") for d in NOISE_DIRS if "/" in d and any(c in d for c in "*?[")
)


def is_noise_dir(path: str | Path) -> bool:
    """Return True if *path* should be skipped by the file walk (matches NOISE_DIRS).

    Checks: exact basename, glob basename (``node_modules`` etc.), path-suffix
    forms (``Windows/WinSxS``), and full-path globs (``*/AppData/Local/*/Cache*``).
    Case-insensitive on the basename (Windows paths are case-insensitive). Never
    raises.
    """
    try:
        p = Path(path)
        name = p.name
    except (TypeError, ValueError):
        return False
    if name in _NOISE_NAMES:
        return True
    # Case-insensitive basename match (Windows filesystem semantics).
    lname = name.lower()
    if any(lname == n.lower() for n in _NOISE_NAMES):
        return True
    for g in _NOISE_GLOBS:
        if fnmatch.fnmatch(lname, g.lower()):
            return True
    posix = str(p).replace("\\", "/")
    lposix = posix.lower()
    for suf in _NOISE_PATH_SUFFIXES:
        s = suf.lower()
        if lposix == s or lposix.endswith("/" + s):
            return True
    for g in _NOISE_PATH_GLOBS:
        if fnmatch.fnmatch(lposix, g.lower()):
            return True
    return False


# ---------------------------------------------------------------------------
# Node / edge construction — graphify's EXACT schema
# ---------------------------------------------------------------------------

# Local copy of the file_type synonym map from build.py:37-51, so build_node can
# coerce a caller's loose file_type to a valid enum value *before* emission,
# matching what build.py would do anyway (build.py:144-146) but without the
# stderr warning. Keep in sync with build._FILE_TYPE_SYNONYMS.
_FILE_TYPE_SYNONYMS: dict[str, str] = {
    "markdown": "document",
    "text": "document",
    "tool": "code",
    "library": "code",
    "pattern": "concept",
    "principle": "concept",
    "constraint": "concept",
    "tech": "concept",
    "technology": "concept",
    "data-source": "concept",
    "data_source": "concept",
    "gotcha": "concept",
    "framework": "concept",
}


def _coerce_file_type(file_type: str | None) -> str:
    """Map *file_type* to a valid VALID_FILE_TYPES value (default 'concept').

    Mirrors build.py's coercion (synonym map then fallback) so a node never
    triggers build's "invalid file_type" warning or silent rewrite.
    """
    if not file_type:
        return "concept"
    if file_type in VALID_FILE_TYPES:
        return file_type
    return _FILE_TYPE_SYNONYMS.get(file_type, "concept")


def build_node(
    label: str,
    system_kind: str,
    source_file: str,
    file_type: str = "concept",
    source_location: str = "L1",
    metadata: Mapping[str, Any] | None = None,
    id: str | None = None,
) -> dict[str, Any]:
    """Build one node dict in graphify's EXACT schema.

    Required fields emitted: ``id``, ``label``, ``file_type``, ``source_file``
    (validate.py:6). Also emits ``source_location`` and ``metadata`` to match the
    in-memory node shape used elsewhere (mcp_ingest._add_node:332-339).

    Parameters
    ----------
    label : str
        Human-searchable display text. Run through ``security.sanitize_label``
        (control chars stripped, capped at 256 chars) so it is safe to embed.
        Must carry real words so serve's ``_score_nodes`` / ``_find_node`` can
        resolve it from natural-language queries.
    system_kind : str
        The machine subtype (``host`` / ``spec`` / ``disk`` / ``volume`` / ``app``
        / ``package_manager`` / ``service`` / ``setting`` / ``dir`` / ``file`` /
        ``iface`` / ``peer`` …). Stored as ``metadata['system_kind']`` — the
        mcp_kind pattern (mcp_ingest.py:338) — because ``file_type`` is a closed
        6-value enum and custom values get silently coerced (build.py:144-146).
    source_file : str
        A real path (absolute Windows path) for real files, or a synthetic
        ``system://<host>/...`` URI for non-file entities. MUST be non-empty:
        the tree viz drops any node lacking ``source_file`` (tree_html.py:81-92).
    file_type : str, default 'concept'
        One of VALID_FILE_TYPES; loose values are coerced (synonyms→canonical,
        else 'concept') to match build's behaviour without the warning.
    source_location : str, default 'L1'
        Synthetic line ref (machine facts have no real line). Use ``''`` for dirs.
    metadata : Mapping | None
        Extra typed fields (vendor/version/sizes/etc.). Merged UNDER
        ``system_kind`` and run through ``security.sanitize_metadata`` (recursive,
        HTML-escaped, value len ≤512, list len ≤50, empty keys dropped). A caller
        key of ``system_kind`` in here is overridden by the ``system_kind`` arg.
    id : str | None
        Explicit node id. When ``None`` it is derived as
        ``_make_id(system_kind, label)`` — collectors should usually pass an
        explicit id built from stable parts (e.g. ``_make_id('app', name)``) so
        re-runs and cross-domain edges stay consistent.

    Returns
    -------
    dict
        ``{"id", "label", "file_type", "source_file", "source_location",
        "metadata"}`` ready to drop into an extraction chunk.
    """
    clean_label = sanitize_label(label)

    # Compose metadata with system_kind authoritative, then sanitize the whole
    # mapping so nested values/keys are also cleaned.
    raw_meta: dict[str, Any] = dict(metadata or {})
    raw_meta["system_kind"] = system_kind
    clean_meta = sanitize_metadata(raw_meta)

    node_id = id if id is not None else _make_id(system_kind, label)

    return {
        "id": node_id,
        "label": clean_label,
        "file_type": _coerce_file_type(file_type),
        "source_file": source_file,
        "source_location": source_location,
        "metadata": clean_meta,
    }


def build_edge(
    source_id: str,
    target_id: str,
    relation: str,
    confidence: str = "EXTRACTED",
    source_file: str = "",
    source_location: str = "L1",
    context: str | None = None,
) -> dict[str, Any]:
    """Build one edge dict in graphify's EXACT schema.

    Required fields emitted: ``source``, ``target``, ``relation``, ``confidence``,
    ``source_file`` (validate.py:7). Also emits ``confidence_score``, ``weight``,
    and ``source_location`` to match the in-memory edge shape elsewhere
    (mcp_ingest._add_edge:360-371), plus an optional ``context``.

    Parameters
    ----------
    source_id, target_id : str
        Node ids produced by ``_make_id`` / ``build_node``. BOTH must correspond
        to emitted nodes or build silently drops the edge (build.py:230-231).
    relation : str
        Free-form (validate.py constrains only ``confidence``). Prefer existing
        graph relations like ``contains`` (privileged by callflow) plus the
        system relations ``has_spec`` / ``installed_by`` / ``runs`` /
        ``defined_by`` / ``autostarts_via`` / ``configured_by`` / ``connects_to``
        / ``located_in`` / ``mounted_on``. Avoid ``calls`` for cross-host links:
        ``calls`` + ``INFERRED`` is filtered out cross-language (build.py:238-251).
    confidence : str, default 'EXTRACTED'
        One of VALID_CONFIDENCES ({EXTRACTED, INFERRED, AMBIGUOUS}). Invalid
        values would trip validation (warn-only) — pass a valid one.
    source_file : str, default ''
        The source_file to attribute the edge to (usually the source node's).
    source_location : str, default 'L1'
        Synthetic line ref.
    context : str | None
        Optional discriminator (e.g. ``'command'`` / ``'package'``) for parallel
        edges, mirroring mcp_ingest's edge ``context``.

    Returns
    -------
    dict
        ``{"source", "target", "relation", "confidence", "confidence_score",
        "source_file", "source_location", "weight"}`` (+ optional ``context``).
    """
    edge: dict[str, Any] = {
        "source": source_id,
        "target": target_id,
        "relation": relation,
        "confidence": confidence,
        "confidence_score": 1.0,
        "source_file": source_file,
        "source_location": source_location,
        "weight": 1.0,
    }
    if context:
        edge["context"] = context
    return edge
