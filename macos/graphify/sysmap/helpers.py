"""graphify.sysmap.helpers — shared primitives for the `graphify system` collectors.

This module is the foundation every `graphify system` collector builds on. It
provides:

  * ``_make_id``  — node-ID hashing, BYTE-IDENTICAL to ``graphify.extract._make_id``
                    (and ``graphify.build._normalize_id``) so edges resolve to nodes.
  * ``build_node`` / ``build_edge`` — emit dicts in graphify's EXACT schema,
                    running label + metadata through graphify's security sanitizers.
  * ``_run`` / ``_which`` — graceful-degrade subprocess + binary-lookup primitives
                    (return ``None`` instead of raising when a tool is missing).
  * ``NOISE_DIRS`` — directory names / globs the filesystem walk must skip.

It also documents the collector contract (see "COLLECTOR CONTRACT" below).

SECURITY: collectors read NAMES only — never secret values (env values, tokens,
wifi PSK, keychain). Every label flows through ``security.sanitize_label`` and
every metadata mapping through ``security.sanitize_metadata`` (control chars
stripped, HTML-escaped, lengths capped). Mirrors mcp_ingest's env-name-only rule.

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
            Roots to fully index in the filesystem walk (e.g. [~, /Applications,
            /opt]). Empty/absent means "curated catalog only, no deep walk".
        max_files : int
            Hard cap on the total number of file/dir nodes a collector may emit
            (mandatory to keep the graph usable). Default 20000.
        max_depth : int
            Maximum directory recursion depth for the walk. Default 6.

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
     Use ``_run`` / ``_which`` for external tools so a missing binary degrades
     to an empty result instead of crashing the whole `system` arm.
  2. NEVER read secret values — names/curated-non-sensitive keys only.
  3. Build IDs with ``_make_id`` (or this module's ``build_node`` which calls it)
     so edge endpoints resolve against ``build._normalize_id``.
  4. Only emit an edge when BOTH endpoints are (or will be) emitted as nodes —
     build silently drops edges to unknown ids. Prefer global ids for shared
     entities (apps, package managers, env vars, peers) so cross-domain edges
     resolve; host-scope ids (include host_id as a part) for per-machine
     entities (services, settings, interfaces) to avoid collisions across hosts.
  5. Respect ``max_files`` / ``max_depth`` and skip ``NOISE_DIRS`` in any walk.
"""
from __future__ import annotations

import fnmatch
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
    "_which",
    "build_node",
    "build_edge",
    "NOISE_DIRS",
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
# Subprocess + binary lookup — the graceful-degrade primitives
# ---------------------------------------------------------------------------

# Extra directories to search for binaries beyond $PATH. Covers Homebrew (Apple
# Silicon + Intel), MacPorts, pipx/uv user installs, and the system locations.
_EXTRA_BIN_DIRS: tuple[str, ...] = (
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/opt/local/bin",
    str(Path.home() / ".local" / "bin"),
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
)


def _which(name: str, extra_paths: Iterable[str] = ()) -> Optional[str]:
    """Locate the binary *name* on ``$PATH`` plus known macOS install dirs.

    Returns the absolute path to the executable, or ``None`` if it cannot be
    found. ``extra_paths`` is searched first, then ``$PATH`` (via
    ``shutil.which``), then a fixed set of common Homebrew / user-install dirs.
    Never raises.
    """
    if not name:
        return None

    # Caller-supplied dirs take priority.
    for d in extra_paths:
        try:
            cand = Path(d) / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        except OSError:
            continue

    # Standard PATH lookup.
    try:
        found = shutil.which(name)
        if found:
            return found
    except OSError:
        pass

    # Fallback: known install locations not always on a non-interactive PATH.
    for d in _EXTRA_BIN_DIRS:
        try:
            cand = Path(d) / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        except OSError:
            continue

    return None


def _run(args: list[str], timeout: int = 20) -> Optional[str]:
    """Run *args* and return its stdout as a ``str``, or ``None`` on ANY failure.

    The graceful-degrade primitive: a missing binary, non-zero exit, timeout,
    decode error, or any OS error all return ``None`` instead of raising, so a
    collector calling an absent tool (brew / mas / npm / pipx are often absent)
    simply yields nothing rather than crashing the whole `system` arm.

    - ``args`` is an argv list (never a shell string); ``shell=False`` always,
      so there is no shell-injection surface.
    - stdin is closed; stderr is captured and discarded.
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
            errors="replace",
            shell=False,
        )
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None
    except Exception:
        # Defensive: the contract is "never raises". Any unexpected error
        # (e.g. weird platform quirks) degrades to None like a missing tool.
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


# ---------------------------------------------------------------------------
# Filesystem-walk noise filter
# ---------------------------------------------------------------------------

# Directory names / globs to skip during the file walk. Without this the walk
# explodes on caches, VCS internals, dependency trees, trash, and media library
# bundles, making the graph unusable and risking OOM during build+cluster.
# Entries containing glob metacharacters (* ? [) are matched with fnmatch
# against the directory's basename; plain entries are matched by exact basename.
NOISE_DIRS: frozenset[str] = frozenset({
    # caches / build / VCS internals
    "Library/Caches",          # matched specially by suffix below
    "Caches",
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".gradle",
    ".tox",
    "DerivedData",
    # trash / temp
    ".Trash",
    ".Trashes",
    # media / app library bundles (globs)
    "*.photoslibrary",
    "*.app",                   # don't descend into app bundles during the FS walk
    "*.framework",
    "*.bundle",
    "*.photolibrary",
    "*.tvlibrary",
    "*.musiclibrary",
    "*.aplibrary",
})

# Pre-split for fast matching.
_NOISE_GLOBS: tuple[str, ...] = tuple(d for d in NOISE_DIRS if any(c in d for c in "*?["))
_NOISE_NAMES: frozenset[str] = frozenset(d for d in NOISE_DIRS if not any(c in d for c in "*?[") and "/" not in d)
# Path-suffix forms like "Library/Caches" are matched against the full path tail.
_NOISE_PATH_SUFFIXES: tuple[str, ...] = tuple(
    d.replace("\\", "/") for d in NOISE_DIRS if "/" in d
)


def is_noise_dir(path: str | Path) -> bool:
    """Return True if *path* should be skipped by the file walk (matches NOISE_DIRS).

    Checks: exact basename, glob basename (``*.app`` etc.), and path-suffix forms
    (``Library/Caches``). Hidden dotdirs that are not explicitly listed are left
    to the caller's discretion. Never raises.
    """
    try:
        p = Path(path)
        name = p.name
    except (TypeError, ValueError):
        return False
    if name in _NOISE_NAMES:
        return True
    for g in _NOISE_GLOBS:
        if fnmatch.fnmatch(name, g):
            return True
    posix = str(p).replace("\\", "/")
    for suf in _NOISE_PATH_SUFFIXES:
        if posix == suf or posix.endswith("/" + suf):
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
        A real path (absolute/scan-relative POSIX) for real files, or a synthetic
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
