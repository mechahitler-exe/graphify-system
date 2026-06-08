"""graphify.sysmap.collect_settings — the ``settings`` domain collector.

Read-only macOS configuration mapping for the ``graphify system`` feature.
Emits ``setting`` nodes (and a handful of dotfile ``file`` nodes) plus
``configured_by`` edges:

    host -configured_by-> setting          (defaults keys / network state /
                                            dotfiles — host is the one endpoint
                                            this collector can guarantee resolves)

We deliberately do NOT emit ``app -configured_by-> setting`` edges. The apps
collector is a separate, independently-ordered collector that may not run, and
the contract is explicit: only emit an edge when BOTH endpoints are emitted as
nodes. Linking a setting to an ``app_*`` node this collector neither owns nor can
guarantee exists would either produce a dangling edge (silently dropped by
build, and flagged by validate_extraction) or rely on guessing another
collector's id scheme. So every setting is attributed to the host, which the
orchestrator always emits. The setting metadata still records the owning
``domain`` (e.g. ``com.apple.dock``) so the app association is queryable even
without an explicit edge.

SECURITY (HARD RULES — see helpers.py "COLLECTOR CONTRACT"):
  * READ-ONLY. We only *read* system state, never modify it.
  * NEVER read secret VALUES. We use an explicit, curated KEY ALLOWLIST against a
    small curated set of ``defaults`` domains and read each key INDIVIDUALLY
    (``defaults read <domain> <key>``) — we NEVER dump a whole domain. We capture
    network facts (IPv4 / router / subnet / DNS resolver names) which are not
    secrets, but NEVER a Wi-Fi PSK, token, password, keychain entry, the contents
    of ~/.ssh/* (we record the *name* ~/.ssh/config only), env var VALUES, or any
    dotfile CONTENTS (paths / sizes / names only).
  * Every subprocess goes through ``helpers._run`` / ``helpers._which`` so a
    missing binary degrades to an empty result instead of raising.
  * NEVER raises: every collector step is wrapped; on any failure we return
    whatever was gathered so far.

All node/edge dicts come from ``helpers.build_node`` / ``helpers.build_edge`` so
the schema, id-hashing, and security sanitizers match the rest of graphify.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from graphify.sysmap.helpers import (
    _make_id,
    _run,
    _which,
    build_edge,
    build_node,
)

# ---------------------------------------------------------------------------
# Curated, NON-SENSITIVE configuration surface.
# ---------------------------------------------------------------------------
# Each entry: domain -> ordered list of (key, human_name). We read ONLY these
# keys, ONE AT A TIME, via ``defaults read <domain> <key>``. We NEVER read the
# whole domain. Every key here is a well-known UI / layout preference with no
# secret value. If a key is absent, ``defaults read`` exits non-zero and
# ``_run`` returns None, so the key is simply skipped.
#
# NOTE: keep this list curated and allowlisted — adding a domain/key here is the
# ONLY way a value gets read, which is exactly the security property we want.
_CURATED_DEFAULTS: dict[str, list[tuple[str, str]]] = {
    "com.apple.dock": [
        ("orientation", "Dock position"),
        ("autohide", "Dock auto-hide"),
        ("tilesize", "Dock tile size"),
        ("magnification", "Dock magnification"),
        ("largesize", "Dock magnified size"),
        ("mineffect", "Dock minimize effect"),
        ("show-recents", "Dock show recents"),
        ("minimize-to-application", "Dock minimize into app icon"),
        ("launchanim", "Dock launch animation"),
        ("mru-spaces", "Dock rearrange Spaces by use"),
    ],
    "com.apple.finder": [
        ("ShowPathbar", "Finder path bar"),
        ("ShowStatusBar", "Finder status bar"),
        ("AppleShowAllFiles", "Finder show hidden files"),
        ("FXPreferredViewStyle", "Finder default view"),
        ("FXDefaultSearchScope", "Finder default search scope"),
        ("_FXShowPosixPathInTitle", "Finder POSIX path in title"),
        ("ShowHardDrivesOnDesktop", "Finder show drives on desktop"),
        ("ShowExternalHardDrivesOnDesktop", "Finder show external drives on desktop"),
        ("ShowRemovableMediaOnDesktop", "Finder show removable media on desktop"),
        ("NewWindowTarget", "Finder new window target"),
        ("WarnOnEmptyTrash", "Finder warn on empty trash"),
        ("FXEnableExtensionChangeWarning", "Finder warn on extension change"),
    ],
    "NSGlobalDomain": [
        ("AppleInterfaceStyle", "Appearance (Light/Dark)"),
        ("AppleInterfaceStyleSwitchesAutomatically", "Appearance auto-switch"),
        ("AppleShowAllExtensions", "Show all file extensions"),
        ("AppleKeyboardUIMode", "Full keyboard access"),
        ("ApplePressAndHoldEnabled", "Press-and-hold for accents"),
        ("InitialKeyRepeat", "Initial key repeat delay"),
        ("KeyRepeat", "Key repeat rate"),
        ("AppleShowScrollBars", "Scroll bar visibility"),
        ("AppleScrollerPagingBehavior", "Scroll bar paging behaviour"),
        ("AppleMeasurementUnits", "Measurement units"),
        ("AppleMetricUnits", "Metric units"),
        ("AppleTemperatureUnit", "Temperature unit"),
        ("AppleICUForce24HourTime", "Force 24-hour time"),
        ("NSAutomaticCapitalizationEnabled", "Auto-capitalisation"),
        ("NSAutomaticSpellingCorrectionEnabled", "Auto spelling correction"),
        ("NSAutomaticDashSubstitutionEnabled", "Smart dashes"),
        ("NSAutomaticQuoteSubstitutionEnabled", "Smart quotes"),
        ("NSAutomaticPeriodSubstitutionEnabled", "Auto period on double-space"),
        ("NSNavPanelExpandedStateForSaveMode", "Expanded save panel"),
        ("NSDocumentSaveNewDocumentsToCloud", "Save new documents to iCloud"),
        ("com.apple.swipescrolldirection", "Natural scroll direction"),
        ("com.apple.sound.beep.volume", "Alert volume"),
        ("com.apple.springing.enabled", "Spring-loaded folders"),
    ],
    "com.apple.screensaver": [
        ("askForPassword", "Require password after sleep"),
        ("askForPasswordDelay", "Password-after-sleep delay"),
        ("idleTime", "Screen saver idle time"),
    ],
    "com.apple.menuextra.clock": [
        ("ShowSeconds", "Menu clock show seconds"),
        ("Show24Hour", "Menu clock 24-hour"),
        ("ShowDayOfWeek", "Menu clock show day of week"),
        ("ShowDate", "Menu clock show date"),
        ("ShowAMPM", "Menu clock show AM/PM"),
        ("IsAnalog", "Menu clock analog"),
        ("FlashDateSeparators", "Menu clock flashing separators"),
    ],
}

# Dotfiles to INVENTORY (path / name / size only — NEVER contents). ~/.ssh/config
# is included by NAME ONLY (we never read its body or any key material).
_DOTFILE_NAMES: tuple[str, ...] = (
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".gitconfig",
    ".gitignore_global",
    ".vimrc",
    ".tmux.conf",
    ".inputrc",
    ".editorconfig",
    ".curlrc",
    ".wgetrc",
    ".ssh/config",  # NAME ONLY — contents never read
)


# ---------------------------------------------------------------------------
# Small value-typing helper (no secrets — these are curated scalar prefs).
# ---------------------------------------------------------------------------

def _coerce_scalar(raw: str) -> Any:
    """Best-effort coerce a one-line ``defaults read`` value to a typed scalar.

    macOS ``defaults read`` prints booleans as ``0``/``1`` and numbers bare. We
    keep things conservative: strip, then map ``0/1`` and ``true/false/yes/no``
    to bool, integers/floats to numbers, else return the trimmed string. Multi
    -line / structured values (dicts/arrays) are returned as a trimmed string so
    we never explode them — the curated allowlist only targets scalar keys.
    """
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return ""
    # Only single-line values are treated as scalars; otherwise keep a short str.
    if "\n" in s:
        first = s.splitlines()[0].strip()
        return first[:200]
    low = s.casefold()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    # 0/1 from defaults bool keys read as ints; leave as int (still meaningful).
    try:
        if s.lstrip("-").isdigit():
            return int(s)
    except (ValueError, TypeError):
        pass
    try:
        f = float(s)
        # Avoid turning ids like "1e3" surprises into floats unintentionally;
        # only accept if it round-trips with a dot/exponent present.
        if any(c in s for c in ".eE"):
            return f
    except (ValueError, TypeError):
        pass
    return s[:200]


# ---------------------------------------------------------------------------
# Collector sub-steps. Each appends to nodes/edges and NEVER raises.
# ---------------------------------------------------------------------------

def _collect_defaults(
    host_id: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    node_ids: set[str],
) -> None:
    """Emit setting nodes for the curated (domain, key) allowlist.

    Reads each key INDIVIDUALLY via ``defaults read <domain> <key>``. Never dumps
    a whole domain. Missing keys (non-zero exit) are skipped by ``_run``.
    """
    defaults_bin = _which("defaults")
    if not defaults_bin:
        return

    for domain, keys in _CURATED_DEFAULTS.items():
        for key, human in keys:
            try:
                # Per-key read ONLY. A missing key -> exit 1 -> _run returns None.
                out = _run([defaults_bin, "read", domain, key])
                if out is None:
                    continue
                value = _coerce_scalar(out)
                nid = _make_id("cfg", host_id, "defaults", domain, key)
                if nid in node_ids:
                    continue
                src = "system://%s/defaults/%s" % (host_id, domain)
                label = "%s %s = %s" % (domain, key, value)
                node = build_node(
                    label=label,
                    system_kind="setting",
                    source_file=src,
                    file_type="concept",
                    metadata={
                        "kind": "defaults",
                        "domain": domain,
                        "key": key,
                        "name": human,
                        "value": value,
                    },
                    id=nid,
                )
                nodes.append(node)
                node_ids.add(nid)

                # host -configured_by-> setting (host always emitted by orchestrator).
                edges.append(
                    build_edge(
                        host_id,
                        nid,
                        "configured_by",
                        confidence="EXTRACTED",
                        source_file=src,
                        context="defaults",
                    )
                )
            except Exception:
                # Never let one key abort the whole domain / collector.
                continue


def _emit_network_setting(
    host_id: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    node_ids: set[str],
    *,
    key: str,
    label: str,
    metadata: dict[str, Any],
) -> None:
    """Helper to emit one host-scoped network setting + a host configured_by edge."""
    nid = _make_id("cfg", host_id, "network", key)
    if nid in node_ids:
        return
    src = "system://%s/network/%s" % (host_id, key)
    meta = {"kind": "network", "key": key}
    meta.update(metadata)
    node = build_node(
        label=label,
        system_kind="setting",
        source_file=src,
        file_type="concept",
        metadata=meta,
        id=nid,
    )
    nodes.append(node)
    node_ids.add(nid)
    edges.append(
        build_edge(
            host_id,
            nid,
            "configured_by",
            confidence="EXTRACTED",
            source_file=src,
            context="network",
        )
    )


def _collect_network(
    host_id: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    node_ids: set[str],
) -> None:
    """Emit non-secret network settings: per-service IPv4/router/subnet + DNS.

    Uses ``networksetup -listnetworkserviceorder`` to enumerate services, then
    ``networksetup -getinfo <service>`` for IPv4/router/subnet (NOT the Wi-Fi
    PSK), and ``scutil --dns`` for resolver IPs. Also records the computer name
    via ``networksetup -getcomputername``. All values here are non-secret
    addressing facts.
    """
    ns_bin = _which("networksetup")

    # Computer name (non-secret label).
    if ns_bin:
        try:
            name_out = _run([ns_bin, "-getcomputername"])
            if name_out and name_out.strip():
                cname = name_out.strip().splitlines()[0].strip()
                if cname:
                    _emit_network_setting(
                        host_id, nodes, edges, node_ids,
                        key="computername",
                        label="Computer name = %s" % cname,
                        metadata={"name": "Computer name", "value": cname},
                    )
        except Exception:
            pass

    # Per-service IPv4 / router / subnet.
    if ns_bin:
        try:
            order = _run([ns_bin, "-listnetworkserviceorder"])
            services = _parse_service_order(order) if order else []
            for svc in services:
                try:
                    info = _run([ns_bin, "-getinfo", svc])
                    if not info:
                        continue
                    fields = _parse_getinfo(info)
                    ipv4 = fields.get("ip address")
                    router = fields.get("router")
                    subnet = fields.get("subnet mask")
                    # Only emit if there is a real assigned address (skip "none").
                    if not ipv4 or ipv4.casefold() in ("none", "", "0.0.0.0"):
                        continue
                    key = "service_%s_ipv4" % svc
                    meta: dict[str, Any] = {
                        "name": "%s IPv4" % svc,
                        "service": svc,
                        "value": ipv4,
                    }
                    if router and router.casefold() not in ("none", ""):
                        meta["router"] = router
                    if subnet and subnet.casefold() not in ("none", ""):
                        meta["subnet"] = subnet
                    _emit_network_setting(
                        host_id, nodes, edges, node_ids,
                        key=key,
                        label="%s: %s" % (svc, ipv4),
                        metadata=meta,
                    )
                except Exception:
                    continue
        except Exception:
            pass

    # DNS resolver addresses (names of resolvers, not secrets).
    scutil_bin = _which("scutil")
    if scutil_bin:
        try:
            dns_out = _run([scutil_bin, "--dns"])
            resolvers = _parse_dns_nameservers(dns_out) if dns_out else []
            if resolvers:
                _emit_network_setting(
                    host_id, nodes, edges, node_ids,
                    key="dns_resolvers",
                    label="DNS resolvers: %s" % ", ".join(resolvers[:8]),
                    metadata={
                        "name": "DNS resolvers",
                        "value": ", ".join(resolvers[:8]),
                        "count": len(resolvers),
                    },
                )
        except Exception:
            pass


def _collect_dotfiles(
    host_id: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    node_ids: set[str],
    max_files: int,
) -> None:
    """Inventory dotfiles and one level of ~/.config (PATHS / NAMES / SIZES only).

    NEVER reads file contents (especially ~/.ssh/config — name only). Emits a
    ``file`` node per existing dotfile/.config entry and a ``host -configured_by->
    file`` edge so the config file is attributed to the machine.
    """
    try:
        home = Path.home()
    except (RuntimeError, OSError):
        return

    emitted = 0

    def _emit_file(path: Path, kind: str) -> None:
        nonlocal emitted
        if emitted >= max_files:
            return
        try:
            if not path.exists():
                return
            try:
                st = path.stat()
                size = int(st.st_size)
            except OSError:
                size = None
            abspath = str(path)
            nid = _make_id("fs", abspath)
            if nid in node_ids:
                return
            meta: dict[str, Any] = {
                "kind": "dotfile",
                "config_kind": kind,
                "name": path.name,
            }
            if size is not None:
                meta["size_bytes"] = size
            node = build_node(
                label=path.name,
                system_kind="file",
                source_file=abspath,
                file_type="document",
                metadata=meta,
                id=nid,
            )
            nodes.append(node)
            node_ids.add(nid)
            emitted += 1
            edges.append(
                build_edge(
                    host_id,
                    nid,
                    "configured_by",
                    confidence="EXTRACTED",
                    source_file=abspath,
                    context="dotfile",
                )
            )
        except Exception:
            return

    # Fixed dotfile inventory.
    for rel in _DOTFILE_NAMES:
        try:
            _emit_file(home / rel, "dotfile")
        except Exception:
            continue

    # One level of ~/.config — NAMES + SIZES only, never contents.
    cfg_dir = home / ".config"
    try:
        if cfg_dir.is_dir():
            try:
                entries = sorted(os.scandir(cfg_dir), key=lambda e: e.name)
            except OSError:
                entries = []
            for entry in entries:
                if emitted >= max_files:
                    break
                name = entry.name
                if name.startswith("."):
                    # skip dot-entries inside .config (e.g. .DS_Store, .git)
                    continue
                try:
                    abspath = entry.path
                    nid = _make_id("fs", abspath)
                    if nid in node_ids:
                        continue
                    is_dir = entry.is_dir(follow_symlinks=False)
                    meta: dict[str, Any] = {
                        "kind": "dotfile",
                        "config_kind": "xdg_config",
                        "name": name,
                    }
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if not is_dir:
                            meta["size_bytes"] = int(st.st_size)
                    except OSError:
                        pass
                    node = build_node(
                        label=name,
                        system_kind="dir" if is_dir else "file",
                        source_file=abspath,
                        file_type="document",
                        source_location="" if is_dir else "L1",
                        metadata=meta,
                        id=nid,
                    )
                    nodes.append(node)
                    node_ids.add(nid)
                    emitted += 1
                    edges.append(
                        build_edge(
                            host_id,
                            nid,
                            "configured_by",
                            confidence="EXTRACTED",
                            source_file=abspath,
                            context="dotfile",
                        )
                    )
                except Exception:
                    continue
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Output parsers (pure, tolerant, never raise).
# ---------------------------------------------------------------------------

def _parse_service_order(text: str) -> list[str]:
    """Parse ``networksetup -listnetworkserviceorder`` into service names.

    Lines look like ``(1) Wi-Fi`` followed by a ``(Hardware Port: ..., Device:
    ...)`` line. We extract the human service name from the numbered lines and
    skip disabled services (prefixed with ``*``).
    """
    services: list[str] = []
    if not text:
        return services
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("("):
            continue
        # Skip the "(Hardware Port: ...)" detail lines.
        if line.startswith("(Hardware Port"):
            continue
        # Expect "(N) Name" or "(*) Name" (disabled).
        rp = line.find(")")
        if rp == -1:
            continue
        marker = line[1:rp].strip()
        name = line[rp + 1:].strip()
        if not name:
            continue
        # Disabled services are marked with a leading '*' in the index slot.
        if marker.startswith("*"):
            continue
        if not (marker.isdigit() or marker.lstrip("*").isdigit()):
            continue
        services.append(name)
    return services


def _parse_getinfo(text: str) -> dict[str, str]:
    """Parse ``networksetup -getinfo <service>`` lines into a lowercase-key map.

    We intentionally keep only addressing fields downstream; this parser is
    generic but the caller reads ONLY ip/router/subnet (never a PSK — getinfo
    does not return one anyway).
    """
    out: dict[str, str] = {}
    if not text:
        return out
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        key = k.strip().casefold()
        val = v.strip()
        if key:
            out[key] = val
    return out


def _parse_dns_nameservers(text: str) -> list[str]:
    """Extract unique resolver addresses from ``scutil --dns`` output.

    Lines look like ``  nameserver[0] : 100.100.100.100``. We dedupe while
    preserving order. These are resolver IPs (non-secret network facts).
    """
    resolvers: list[str] = []
    seen: set[str] = set()
    if not text:
        return resolvers
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("nameserver["):
            continue
        if ":" not in stripped:
            continue
        _, _, val = stripped.partition(":")
        addr = val.strip()
        if addr and addr not in seen:
            seen.add(addr)
            resolvers.append(addr)
    return resolvers


# ---------------------------------------------------------------------------
# Public collector entry point (the required contract).
# ---------------------------------------------------------------------------

def collect(host_id: str, opts: dict) -> dict:
    """Collect macOS settings/config for ``host_id``; return {"nodes","edges"}.

    Contract (see helpers.py): NEVER raises (returns partial results on any
    failure); reads NAMES / curated non-secret values only; uses the shared
    builders/id-hasher; only emits edges whose endpoints are emitted nodes
    (host is emitted by the orchestrator, so ``host -configured_by-> setting`` is
    always safe; ``app -configured_by-> setting`` is best-effort and resolves
    only if the apps collector emitted that global app node).

    Recognised opts: ``max_files`` (HARD cap on file/dir nodes; default 20000).
    ``deep_roots`` / ``max_depth`` are accepted for contract uniformity but this
    collector does no deep walk (it only inventories a fixed set of dotfiles and
    one level of ~/.config).
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    node_ids: set[str] = set()

    # Tolerate a non-dict / missing opts.
    if not isinstance(opts, dict):
        opts = {}

    # HARD cap on file/dir nodes this collector may emit (dotfiles + ~/.config).
    try:
        max_files = int(opts.get("max_files", 20000))
    except (TypeError, ValueError):
        max_files = 20000
    if max_files < 0:
        max_files = 0

    # A falsy/empty host_id would make every edge dangle; guard defensively.
    if not host_id:
        return {"nodes": nodes, "edges": edges}

    # Each sub-step is independently wrapped so one failing area never aborts the
    # rest (defense in depth — the sub-steps already guard internally).
    try:
        _collect_defaults(host_id, nodes, edges, node_ids)
    except Exception:
        pass

    try:
        _collect_network(host_id, nodes, edges, node_ids)
    except Exception:
        pass

    try:
        _collect_dotfiles(host_id, nodes, edges, node_ids, max_files)
    except Exception:
        pass

    return {"nodes": nodes, "edges": edges}
