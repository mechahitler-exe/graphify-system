"""graphify.sysmap.collect_settings — the ``settings`` domain collector (Windows).

Read-only Windows configuration mapping for the ``graphify system`` feature.
Emits ``setting`` nodes plus ``configured_by`` edges:

    host -configured_by-> setting          (registry prefs / network state —
                                            host is the one endpoint this
                                            collector can guarantee resolves)

We deliberately do NOT emit ``app -configured_by-> setting`` edges. The apps
collector is a separate, independently-ordered collector that may not run, and
the contract is explicit: only emit an edge when BOTH endpoints are emitted as
nodes. Linking a setting to an ``app_*`` node this collector neither owns nor can
guarantee exists would either produce a dangling edge (silently dropped by
build, and flagged by validate_extraction) or rely on guessing another
collector's id scheme. So every setting is attributed to the host, which the
orchestrator always emits. The setting metadata still records the owning
``domain`` (the registry path or ``network``) so the association is queryable
without an explicit edge.

This is the Windows port of the macOS ``collect_settings``. Only the data source
changes; the node KIND (``setting``), the id PART-SCHEME
(``_make_id("cfg", host_id, <kind>, ...)``), the edge RELATION (``configured_by``,
host -> setting), and the synthetic ``system://<host_id>/...`` source URIs (which
use ``host_id``, mirroring the reference) are identical to the macOS reference.

macOS source           ->  Windows source
  defaults read <k>    ->  Get-ItemProperty HKCU:\... | Select <named values>
  networksetup/scutil  ->  Get-NetIPConfiguration (IPv4 / gateway / subnet / DNS)

SECURITY (HARD RULES — see helpers.py "COLLECTOR CONTRACT"):
  * READ-ONLY. We only *read* system state, never modify it.
  * NEVER read secret VALUES. We use an explicit, curated KEY ALLOWLIST against a
    small curated set of HKCU registry keys and read ONLY the named values via
    ``Get-ItemProperty <key> | Select-Object <Value1>,<Value2>`` — we NEVER dump a
    whole hive. We capture network facts (IPv4 / gateway / subnet / DNS resolver
    addresses) which are not secrets, but NEVER a Wi-Fi PSK, token, password,
    Credential Manager / DPAPI blob, env var VALUES, or any password/token/key
    -named value. If unsure whether a value is sensitive, we emit the KEY NAME
    only and omit the value.
  * Every subprocess goes through ``helpers._run_ps`` / ``helpers._ps_json`` so a
    missing host or failed query degrades to an empty result instead of raising.
  * NEVER raises: every collector step is wrapped; on any failure we return
    whatever was gathered so far.

All node/edge dicts come from ``helpers.build_node`` / ``helpers.build_edge`` so
the schema, id-hashing, and security sanitizers match the rest of graphify.
"""
from __future__ import annotations

from typing import Any

from graphify.sysmap.helpers import (
    _as_list,
    _make_id,
    _ps_json,
    build_edge,
    build_node,
)

# ---------------------------------------------------------------------------
# Curated, NON-SENSITIVE configuration surface (registry value allowlist).
# ---------------------------------------------------------------------------
# Each entry: a registry KEY PATH -> ordered list of (value_name, human_name).
# We read ONLY these named values via
#   Get-ItemProperty '<key>' | Select-Object <names...> | ConvertTo-Json
# We NEVER dump the whole key. Every value here is a well-known UI / desktop
# preference with no secret content. A missing value comes back as JSON null and
# is simply skipped. ``domain`` (a short label) groups them like a macOS defaults
# domain so the owning surface stays queryable.
#
# NOTE: keep this list curated and allowlisted — adding a key/value here is the
# ONLY way a value gets read, which is exactly the security property we want.
_CURATED_REGISTRY: list[tuple[str, str, list[tuple[str, str]]]] = [
    (
        # domain label
        "explorer.advanced",
        # registry key path (HKCU — current user, no machine-wide hive dump)
        r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        [
            ("Hidden", "Show hidden files"),
            ("HideFileExt", "Hide file extensions"),
            ("ShowTaskViewButton", "Show Task View button"),
            ("LaunchTo", "Open File Explorer to"),
            ("TaskbarAl", "Taskbar alignment"),
            ("TaskbarDa", "Taskbar widgets"),
            ("TaskbarMn", "Taskbar chat"),
            ("ShowSecondsInSystemClock", "Show seconds in clock"),
            ("NavPaneShowAllFolders", "Nav pane show all folders"),
        ],
    ),
    (
        "themes.personalize",
        r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        [
            ("AppsUseLightTheme", "Apps use light theme"),
            ("SystemUsesLightTheme", "System uses light theme"),
            ("EnableTransparency", "Transparency effects"),
            ("ColorPrevalence", "Accent color on title bars"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# Small value-typing helper (no secrets — these are curated scalar prefs).
# ---------------------------------------------------------------------------

def _coerce_scalar(raw: Any) -> Any:
    """Best-effort coerce a registry value (already JSON-typed) to a clean scalar.

    ``Get-ItemProperty | ConvertTo-Json`` yields ints/bools/strings directly. We
    keep ints/bools/floats as-is, trim strings, drop ``None``, and collapse any
    unexpected list/dict to a short string so we never explode a value (the
    curated allowlist only targets scalar values anyway).
    """
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        return s[:200]
    # Unexpected structured value — keep a short, safe representation only.
    try:
        return str(raw)[:200]
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Collector sub-steps. Each appends to nodes/edges and NEVER raises.
# ---------------------------------------------------------------------------

def _collect_registry(
    host_id: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    node_ids: set[str],
) -> None:
    """Emit setting nodes for the curated (registry-key, value) allowlist.

    Reads ONLY the named values per key via ``Get-ItemProperty <key> |
    Select-Object <names...>``. Never dumps a whole key. Absent values come back
    as JSON null and are skipped.
    """
    for domain, key_path, values in _CURATED_REGISTRY:
        try:
            if not values:
                continue
            select = ",".join(name for name, _ in values)
            # Read ONLY the allowlisted value names; never the whole key.
            cmd = (
                "Get-ItemProperty -LiteralPath '%s' -ErrorAction SilentlyContinue "
                "| Select-Object %s | ConvertTo-Json -Depth 4"
                % (key_path, select)
            )
            data = _ps_json(cmd)
            rows = _as_list(data)
            if not rows:
                continue
            row = rows[0] if isinstance(rows[0], dict) else {}
            for value_name, human in values:
                try:
                    if value_name not in row:
                        continue
                    value = _coerce_scalar(row.get(value_name))
                    if value is None:
                        # Absent / null value: skip (do not emit an empty setting).
                        continue
                    nid = _make_id("cfg", host_id, "registry", key_path, value_name)
                    if nid in node_ids:
                        continue
                    src = "system://%s/registry/%s" % (host_id, domain)
                    label = "%s %s = %s" % (domain, value_name, value)
                    node = build_node(
                        label=label,
                        system_kind="setting",
                        source_file=src,
                        file_type="concept",
                        metadata={
                            "kind": "registry",
                            "domain": domain,
                            "key_path": key_path,
                            "key": value_name,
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
                            context="registry",
                        )
                    )
                except Exception:
                    # Never let one value abort the whole key / collector.
                    continue
        except Exception:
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


def _is_real_ipv4(addr: str) -> bool:
    """True if *addr* is a usable assigned IPv4 (skip empty / 0.0.0.0 / link-local).

    APIPA link-local (169.254.0.0/16) addresses mean "no address assigned" — the
    Windows analogue of macOS ``getinfo`` returning ``none``, so we skip them just
    like the reference skips ``none`` / ``0.0.0.0``.
    """
    if not addr:
        return False
    a = addr.strip().casefold()
    if a in ("", "none", "0.0.0.0"):
        return False
    if a.startswith("169.254."):
        return False
    return True


def _collect_network(
    host_id: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    node_ids: set[str],
) -> None:
    """Emit non-secret network settings: per-interface IPv4/gateway/subnet + DNS.

    Uses ``Get-NetIPConfiguration`` projected to flat scalars: the per-interface
    IPv4 address, default gateway, prefix length (subnet), and IPv4 DNS resolver
    addresses. All values here are non-secret addressing facts (no Wi-Fi PSK,
    which this query does not expose anyway). Also records the computer name.
    """
    # Computer name (non-secret label).
    try:
        name_data = _ps_json("$env:COMPUTERNAME | ConvertTo-Json")
        cname = None
        if isinstance(name_data, str):
            cname = name_data.strip()
        elif isinstance(name_data, list) and name_data:
            cname = str(name_data[0]).strip()
        if cname:
            _emit_network_setting(
                host_id, nodes, edges, node_ids,
                key="computername",
                label="Computer name = %s" % cname,
                metadata={"name": "Computer name", "value": cname},
            )
    except Exception:
        pass

    # Per-interface IPv4 / gateway / subnet, flattened to scalars to avoid the
    # nested-CIM-object blowup ConvertTo-Json produces on the raw objects.
    all_resolvers: list[str] = []
    seen_resolvers: set[str] = set()
    try:
        cmd = (
            "Get-NetIPConfiguration | ForEach-Object { [PSCustomObject]@{ "
            "Alias=$_.InterfaceAlias; "
            "IPv4=($_.IPv4Address.IPAddress -join ','); "
            "Prefix=($_.IPv4Address.PrefixLength -join ','); "
            "Gateway=($_.IPv4DefaultGateway.NextHop -join ','); "
            "DNS=(($_.DNSServer | Where-Object {$_.AddressFamily -eq 2} "
            "| ForEach-Object {$_.ServerAddresses}) -join ',') } } "
            "| ConvertTo-Json -Depth 4"
        )
        data = _ps_json(cmd)
        for ifc in _as_list(data):
            try:
                if not isinstance(ifc, dict):
                    continue
                alias = str(ifc.get("Alias") or "").strip()
                if not alias:
                    continue
                # IPv4 may be a comma-joined list of addresses; take the first
                # usable one for this interface.
                raw_ipv4 = str(ifc.get("IPv4") or "")
                ipv4 = next(
                    (a.strip() for a in raw_ipv4.split(",") if _is_real_ipv4(a)),
                    None,
                )
                if not ipv4:
                    continue
                gateway = str(ifc.get("Gateway") or "").strip()
                prefix = str(ifc.get("Prefix") or "").strip()
                # Take the prefix aligned with the first address (first token).
                prefix0 = prefix.split(",")[0].strip() if prefix else ""

                key = "iface_%s_ipv4" % alias
                meta: dict[str, Any] = {
                    "name": "%s IPv4" % alias,
                    "interface": alias,
                    "value": ipv4,
                }
                if gateway and gateway.casefold() not in ("none", ""):
                    meta["gateway"] = gateway.split(",")[0].strip()
                if prefix0:
                    meta["subnet_prefix"] = prefix0

                _emit_network_setting(
                    host_id, nodes, edges, node_ids,
                    key=key,
                    label="%s: %s" % (alias, ipv4),
                    metadata=meta,
                )

                # Accumulate IPv4 DNS resolvers (dedup, order-preserving).
                dns_raw = str(ifc.get("DNS") or "")
                for addr in dns_raw.split(","):
                    addr = addr.strip()
                    if addr and addr not in seen_resolvers:
                        seen_resolvers.add(addr)
                        all_resolvers.append(addr)
            except Exception:
                continue
    except Exception:
        pass

    # DNS resolver addresses (non-secret network facts), aggregated across ifaces.
    try:
        if all_resolvers:
            _emit_network_setting(
                host_id, nodes, edges, node_ids,
                key="dns_resolvers",
                label="DNS resolvers: %s" % ", ".join(all_resolvers[:8]),
                metadata={
                    "name": "DNS resolvers",
                    "value": ", ".join(all_resolvers[:8]),
                    "count": len(all_resolvers),
                },
            )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Public collector entry point (the required contract).
# ---------------------------------------------------------------------------

def collect(host_id: str, opts: dict) -> dict:
    """Collect Windows settings/config for ``host_id``; return {"nodes","edges"}.

    Contract (see helpers.py): NEVER raises (returns partial results on any
    failure); reads NAMES / curated non-secret values only (a registry value
    allowlist + non-secret network addressing facts); uses the shared
    builders/id-hasher; only emits edges whose endpoints are emitted nodes (host
    is emitted by the orchestrator, so ``host -configured_by-> setting`` is always
    safe).

    Recognised opts: ``deep_roots`` / ``max_files`` / ``max_depth`` are accepted
    for contract uniformity but unused — this collector does no filesystem walk
    (it reads a fixed curated registry allowlist and live network config only).
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    node_ids: set[str] = set()

    # Tolerate a non-dict / missing opts.
    if not isinstance(opts, dict):
        opts = {}

    # A falsy/empty host_id would make every edge dangle; guard defensively.
    if not host_id:
        return {"nodes": nodes, "edges": edges}

    # Each sub-step is independently wrapped so one failing area never aborts the
    # rest (defense in depth — the sub-steps already guard internally).
    try:
        _collect_registry(host_id, nodes, edges, node_ids)
    except Exception:
        pass

    try:
        _collect_network(host_id, nodes, edges, node_ids)
    except Exception:
        pass

    return {"nodes": nodes, "edges": edges}


__all__ = ["collect"]
