"""graphify.sysmap.collect_network — network/interfaces + LAN/fleet collector (Windows).

Domain: ``iface`` / ``peer``.

Maps THIS Windows machine's *active* network interfaces and the LAN / Tailscale
fleet hosts it can reach, hanging them off the host (machine root) node. It does
**not** re-emit the host node — the orchestrator emits the host once and passes
its id in as ``host_id`` (see the COLLECTOR CONTRACT in
``graphify.sysmap.helpers``).

This is the Windows port of the macOS ``collect_network``. The node KINDS, the
``_make_id`` part-scheme, the synthetic ``source_file`` URIs, and the edge
RELATIONS/direction are BYTE-IDENTICAL to the macOS reference — ONLY the data
source changes (macOS ``ifconfig`` / ``networksetup`` / ``route`` / ``arp`` ->
Windows PowerShell ``Get-NetAdapter`` / ``Get-NetIPAddress`` / ``Get-NetRoute`` /
``Get-DnsClientServerAddress`` plus ``arp -a`` and ``tailscale status --json``).

Nodes emitted
-------------
  * iface  — one per active network interface (host-scoped id
             ``_make_id("iface", host_id, <name>)``; synthetic source
             ``system://<host>/network/<name>``). Built from ``Get-NetAdapter``
             (adapter name, live MAC, link speed, description, status), enriched
             with the IPv4 address from ``Get-NetIPAddress``, the IPv4 router
             from ``Get-NetRoute 0.0.0.0/0``, and DNS servers from
             ``Get-DnsClientServerAddress``. The interface "device" id-part is the
             Windows adapter Name (e.g. ``Wi-Fi``, ``Ethernet``, ``Tailscale``),
             which is the stable per-host interface identity Windows exposes.
  * peer   — one per reachable fleet/LAN host (GLOBAL id
             ``_make_id("peer", <name-or-ip>)`` so the same fleet host is ONE
             node across runs and across machines; synthetic source
             ``system://network/peers/<name>``). Built from
             ``tailscale status --json`` (guarded; EXTRACTED) and, best-effort,
             from ``arp -a`` LAN neighbours (INFERRED).

Edges emitted (only when BOTH endpoints are emitted nodes)
---------------------------------------------------------
  * host ``-contains->``    iface   (structural hierarchy; EXTRACTED)
  * host ``-connects_to->`` peer    (fleet/LAN reachability; EXTRACTED for
                                     tailscale-reported peers, INFERRED for
                                     arp-only LAN entries)

We deliberately emit ONLY ``contains`` for host->iface and ONLY ``connects_to``
for host->peer — one relation per node pair (build collapses parallel relations
between the same node pair to a single survivor). We also do not emit an
iface->peer edge: ifaces are host-scoped while peers are global, and the
authoritative fleet/LAN edge per the domain spec is ``host -connects_to-> peer``.

SECURITY: read-only; NAMES / non-secret scalar facts only. We capture IPv4
addresses, MACs, router IPs, DNS server IPs, adapter descriptions, link speeds,
peer hostnames and Tailscale IPs (LAN/fleet topology is in scope per the task) —
but NEVER the Wi-Fi PSK, the Tailscale node keys / auth URL, or any credential.
Every external call is wrapped via ``helpers._run`` / ``helpers._run_ps`` /
``helpers._ps_json`` / ``helpers._which`` so a missing binary degrades to an empty
result instead of crashing the `system` arm. Every node/edge is built with
``helpers.build_node`` / ``helpers.build_edge`` and every id with
``helpers._make_id``. This collector NEVER raises.
"""
from __future__ import annotations

import json
import re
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


# IPv4 octet pattern for validating addresses parsed out of text.
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Adapter statuses we treat as "up enough to surface" even without enumerating
# the address table. We additionally surface any adapter that has a non-loopback
# IPv4 (covers tunnels like Tailscale/NordLynx whose status is "Up" but whose
# address comes from the IP table).
_UP_STATUSES = frozenset({"up"})


# ---------------------------------------------------------------------------
# Small read-only helpers (all degrade to None / safe defaults, never raise)
# ---------------------------------------------------------------------------

def _hostname_token(opts: dict) -> str:
    """Best-effort short hostname for the synthetic ``system://<host>/...`` sources.

    Purely cosmetic (used only inside iface ``source_file`` URIs); the
    authoritative identity is ``host_id``, which the orchestrator passes in.
    Prefers an explicit ``opts['host']`` (the contract's host token), then
    %COMPUTERNAME%, then ``socket.gethostname()``. Never raises.
    """
    try:
        if isinstance(opts, dict):
            h = opts.get("host")
            if isinstance(h, str) and h.strip():
                return h.strip()
    except Exception:
        pass
    try:
        import os

        cn = os.environ.get("COMPUTERNAME")
        if cn and cn.strip():
            return cn.strip()
    except Exception:
        pass
    try:
        h = socket.gethostname()
        if h:
            return h.split(".")[0]
    except OSError:
        pass
    return "host"


def _is_ipv4(s: Any) -> bool:
    """True if *s* is a syntactically valid dotted-quad IPv4 address."""
    if not isinstance(s, str) or not _IPV4_RE.match(s):
        return False
    try:
        return all(0 <= int(o) <= 255 for o in s.split("."))
    except ValueError:
        return False


def _norm_mac(raw: Any) -> str | None:
    """Normalise a MAC address to colon-separated, zero-padded lowercase.

    Windows ``Get-NetAdapter`` prints dash-separated upper-case octets
    (``1A-2B-3C-4D-5E-6F``) and ``arp -a`` prints dash-separated lower-case
    octets without leading-zero stripping (``aa-bb-cc-dd-ee-ff``). Normalise both
    forms (and any colon form) to ``1a:2b:3c:4d:5e:6f`` so the same NIC compares
    equal regardless of source. Returns None if it does not look like a 6-octet
    MAC.
    """
    if not raw or not isinstance(raw, str):
        return None
    parts = re.split(r"[:-]", raw.strip().lower())
    if len(parts) != 6:
        return None
    out: list[str] = []
    for p in parts:
        if not p or len(p) > 2 or any(c not in "0123456789abcdef" for c in p):
            return None
        out.append(p.rjust(2, "0"))
    return ":".join(out)


def _coerce_int(x: Any) -> int | None:
    """Coerce a CIM/JSON scalar (possibly a string) to int, or None. Never raises."""
    if x is None:
        return None
    try:
        return int(str(x).strip())
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Parsers (pure; never raise)
# ---------------------------------------------------------------------------

def _parse_arp(text: str) -> list[dict[str, str]]:
    """Parse Windows ``arp -a`` into a list of ``{ip, mac}`` LAN neighbour entries.

    Output looks like::

        Interface: 192.168.1.74 --- 0x6
          Internet Address      Physical Address      Type
          192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic
          224.0.0.22            01-00-5e-00-00-16     static

    Rows without a valid MAC (incomplete tunnel neighbours print a blank Physical
    Address) and non-IPv4 rows are skipped here; multicast/broadcast filtering is
    done by the caller.
    """
    rows: list[dict[str, str]] = []
    pat = re.compile(
        r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b"
    )
    try:
        for line in text.splitlines():
            m = pat.match(line)
            if not m:
                continue
            ip = m.group(1)
            mac = _norm_mac(m.group(2))
            if not _is_ipv4(ip) or not mac:
                continue
            rows.append({"ip": ip, "mac": mac})
    except Exception:
        return rows
    return rows


# ---------------------------------------------------------------------------
# Windows network-table queries (each degrades to {} / [] on any failure)
# ---------------------------------------------------------------------------

def _get_adapters() -> list[dict[str, Any]]:
    """Return ``Get-NetAdapter`` rows (Name/Description/LinkSpeed/MAC/Status/Index)."""
    data = _ps_json(
        "Get-NetAdapter | Select-Object Name,InterfaceDescription,LinkSpeed,"
        "MacAddress,Status,ifIndex | ConvertTo-Json -Depth 4",
        timeout=25,
    )
    return [r for r in _as_list(data) if isinstance(r, dict)]


def _get_ipv4_by_index() -> dict[int, str]:
    """Map InterfaceIndex -> first non-loopback IPv4 from ``Get-NetIPAddress``."""
    out: dict[int, str] = {}
    data = _ps_json(
        "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Select-Object InterfaceIndex,IPAddress | ConvertTo-Json -Depth 4",
        timeout=20,
    )
    for row in _as_list(data):
        if not isinstance(row, dict):
            continue
        idx = _coerce_int(row.get("InterfaceIndex"))
        ip = row.get("IPAddress")
        if idx is None or not _is_ipv4(ip) or ip.startswith("127."):
            continue
        out.setdefault(idx, ip)
    return out


def _get_dns_by_index() -> dict[int, list[str]]:
    """Map InterfaceIndex -> list of configured IPv4 DNS server addresses."""
    out: dict[int, list[str]] = {}
    data = _ps_json(
        "Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction "
        "SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 } | "
        "ForEach-Object { [pscustomobject]@{ Index = $_.InterfaceIndex; "
        "Servers = ($_.ServerAddresses -join ',') } } | ConvertTo-Json -Depth 4",
        timeout=20,
    )
    for row in _as_list(data):
        if not isinstance(row, dict):
            continue
        idx = _coerce_int(row.get("Index"))
        servers = row.get("Servers")
        if idx is None or not isinstance(servers, str) or not servers:
            continue
        ips = [s for s in (p.strip() for p in servers.split(",")) if _is_ipv4(s)]
        if ips:
            out[idx] = ips
    return out


def _get_default_route() -> dict[str, Any]:
    """Return ``{gateway, index}`` for the lowest-metric IPv4 default route."""
    out: dict[str, Any] = {}
    data = _ps_json(
        "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction "
        "SilentlyContinue | Select-Object InterfaceIndex,NextHop,RouteMetric | "
        "ConvertTo-Json -Depth 4",
        timeout=20,
    )
    best_metric: int | None = None
    for row in _as_list(data):
        if not isinstance(row, dict):
            continue
        gw = row.get("NextHop")
        if not _is_ipv4(gw) or gw == "0.0.0.0":
            continue
        idx = _coerce_int(row.get("InterfaceIndex"))
        metric = _coerce_int(row.get("RouteMetric"))
        metric = metric if metric is not None else 10**9
        if best_metric is None or metric < best_metric:
            best_metric = metric
            out = {"gateway": gw, "index": idx}
    return out


# ---------------------------------------------------------------------------
# Tailscale (guarded; degrades to None when the CLI is absent)
# ---------------------------------------------------------------------------

def _tailscale_status() -> dict[str, Any] | None:
    """Return parsed ``tailscale status --json`` or None (binary absent / error).

    Reads ONLY topology (hostnames, Tailscale IPs, OS, online state) — never the
    node keys, auth URL, or any credential field, even though they appear in the
    JSON. Guarded by ``_which("tailscale")`` per the contract.
    """
    bin_path = _which("tailscale")
    if not bin_path:
        return None
    out = _run([bin_path, "status", "--json"], timeout=20)
    if not out:
        return None
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _peer_identity(entry: dict[str, Any]) -> tuple[str, str, str | None]:
    """Derive (id_part, label_name, ts_ipv4) for a tailscale Self/Peer entry.

    Prefers the MagicDNS short name, then HostName, then the first Tailscale IPv4.
    The id_part is what feeds ``_make_id("peer", id_part)`` so the same fleet host
    is one global node across runs. Byte-identical to the macOS reference.
    """
    ts_ips = entry.get("TailscaleIPs")
    ts_ipv4: str | None = None
    if isinstance(ts_ips, list):
        for ip in ts_ips:
            if isinstance(ip, str) and _is_ipv4(ip):
                ts_ipv4 = ip
                break

    dns = entry.get("DNSName")
    short_dns: str | None = None
    if isinstance(dns, str) and dns:
        # "examplehost.tailnetXXXX.ts.net." -> "examplehost"
        short_dns = dns.rstrip(".").split(".")[0] or None

    host_name = entry.get("HostName")
    host_name = host_name.strip() if isinstance(host_name, str) and host_name.strip() else None

    # Identity preference: stable MagicDNS short name > HostName > TS IPv4.
    # (HostName can be "localhost" for some clients, so DNSName is preferred.)
    id_part = short_dns or host_name or ts_ipv4 or ""
    label_name = host_name or short_dns or ts_ipv4 or "peer"
    return id_part, label_name, ts_ipv4


# ---------------------------------------------------------------------------
# Collectors for each sub-domain. Each appends to nodes/edges and swallows its
# own errors so one failure cannot abort the others. Edges are added only when
# both endpoints are emitted nodes (host_id is the orchestrator-emitted root).
# ---------------------------------------------------------------------------

def _collect_interfaces(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    seen_nodes: set[str],
    host_id: str,
    host_tok: str,
) -> None:
    """Emit one iface node per active interface + a host -contains-> iface edge."""
    try:
        adapters = _get_adapters()
        if not adapters:
            return

        ipv4_by_index = _get_ipv4_by_index()
        dns_by_index = _get_dns_by_index()
        default_route = _get_default_route()
        default_index = default_route.get("index")
        default_gw = default_route.get("gateway")

        for ad in adapters:
            try:
                name = ad.get("Name")
                if not isinstance(name, str) or not name.strip():
                    continue
                name = name.strip()

                idx = _coerce_int(ad.get("ifIndex"))
                status_raw = ad.get("Status")
                status = (status_raw or "").strip() if isinstance(status_raw, str) else ""
                ipv4 = ipv4_by_index.get(idx) if idx is not None else None

                # Surface an interface only if it is meaningfully "up": its status
                # is Up, OR it has a non-loopback IPv4 (covers adapters whose
                # address comes from the IP table). Skip the rest (disabled /
                # disconnected NICs with no address) to avoid noise — mirrors the
                # reference's "active OR has ipv4" rule.
                if status.casefold() not in _UP_STATUSES and not ipv4:
                    continue

                mac = _norm_mac(ad.get("MacAddress"))
                desc = ad.get("InterfaceDescription")
                desc = desc.strip() if isinstance(desc, str) and desc.strip() else None
                link_speed = ad.get("LinkSpeed")
                link_speed = (
                    link_speed.strip()
                    if isinstance(link_speed, str) and link_speed.strip()
                    else None
                )

                # Router: the default gateway, but only for the interface that
                # actually carries the default route (mirrors the reference).
                router = default_gw if (idx is not None and idx == default_index) else None
                dns_servers = dns_by_index.get(idx) if idx is not None else None

                # Build a human-searchable label:
                #   "Wi-Fi (<wireless adapter> 192.168.1.74)"
                #   "Ethernet (Realtek PCIe GbE Family Controller)"
                detail: list[str] = []
                if desc:
                    detail.append(desc)
                if ipv4:
                    detail.append(ipv4)
                label = "%s (%s)" % (name, " ".join(detail)) if detail else name

                iface_id = _make_id("iface", host_id, name)
                source_file = "system://%s/network/%s" % (host_tok, name)

                meta: dict[str, Any] = {"device": name}
                if ipv4:
                    meta["ipv4"] = ipv4
                if mac:
                    meta["mac"] = mac
                if desc:
                    meta["hardware_port"] = desc
                if link_speed:
                    meta["link_speed"] = link_speed
                if router:
                    meta["router"] = router
                if dns_servers:
                    meta["dns_servers"] = dns_servers
                if status:
                    meta["status"] = status.casefold()
                if idx is not None and idx == default_index:
                    meta["default_route"] = True

                if iface_id not in seen_nodes:
                    nodes.append(
                        build_node(
                            label=label,
                            system_kind="iface",
                            source_file=source_file,
                            file_type="concept",
                            source_location="L1",
                            metadata=meta,
                            id=iface_id,
                        )
                    )
                    seen_nodes.add(iface_id)
                    # Both endpoints emitted (host_id by orchestrator, iface here).
                    edges.append(
                        build_edge(
                            host_id,
                            iface_id,
                            "contains",
                            confidence="EXTRACTED",
                            source_file=source_file,
                        )
                    )
            except Exception:
                # Drop just this interface on any unexpected error.
                continue
    except Exception:
        return


def _emit_peer(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    seen_nodes: set[str],
    seen_peer_ids: set[str],
    host_id: str,
    *,
    id_part: str,
    label: str,
    confidence: str,
    metadata: dict[str, Any],
) -> None:
    """Emit one global peer node + a host -connects_to-> peer edge (deduped).

    ``seen_peer_ids`` guards against a host appearing in both tailscale and arp:
    the first (higher-confidence tailscale) source wins and arp does not
    overwrite or duplicate it.
    """
    if not id_part:
        return
    peer_id = _make_id("peer", id_part)
    if not peer_id or peer_id in seen_peer_ids:
        return
    seen_peer_ids.add(peer_id)
    source_file = "system://network/peers/%s" % id_part
    if peer_id not in seen_nodes:
        nodes.append(
            build_node(
                label=label,
                system_kind="peer",
                source_file=source_file,
                file_type="concept",
                source_location="L1",
                metadata=metadata,
                id=peer_id,
            )
        )
        seen_nodes.add(peer_id)
    # host_id is the orchestrator-emitted root; peer_id just emitted -> resolves.
    edges.append(
        build_edge(
            host_id,
            peer_id,
            "connects_to",
            confidence=confidence,
            source_file=source_file,
        )
    )


def _collect_tailscale_peers(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    seen_nodes: set[str],
    seen_peer_ids: set[str],
    host_id: str,
) -> set[str]:
    """Emit peer nodes for the Tailscale fleet (EXTRACTED).

    Returns the set of Tailscale IPv4s we emitted, so the arp pass can skip LAN
    neighbours that are really the same already-named fleet hosts (avoids a
    duplicate IP-only peer for a host we already have by name).
    """
    ts_ipv4s: set[str] = set()
    try:
        status = _tailscale_status()
        if not status:
            return ts_ipv4s
        peers = status.get("Peer")
        if not isinstance(peers, dict):
            return ts_ipv4s

        for entry in peers.values():
            try:
                if not isinstance(entry, dict):
                    continue
                id_part, name, ts_ipv4 = _peer_identity(entry)
                if not id_part:
                    continue
                if ts_ipv4:
                    ts_ipv4s.add(ts_ipv4)

                label = "%s (%s)" % (name, ts_ipv4) if ts_ipv4 else name
                meta: dict[str, Any] = {"source": "tailscale"}
                if ts_ipv4:
                    meta["tailscale_ip"] = ts_ipv4
                os_name = entry.get("OS")
                if isinstance(os_name, str) and os_name.strip():
                    meta["os"] = os_name.strip()
                online = entry.get("Online")
                if isinstance(online, bool):
                    meta["online"] = online
                dns = entry.get("DNSName")
                if isinstance(dns, str) and dns:
                    meta["dns_name"] = dns.rstrip(".")

                _emit_peer(
                    nodes,
                    edges,
                    seen_nodes,
                    seen_peer_ids,
                    host_id,
                    id_part=id_part,
                    label=label,
                    confidence="EXTRACTED",
                    metadata=meta,
                )
            except Exception:
                continue
    except Exception:
        return ts_ipv4s
    return ts_ipv4s


def _collect_arp_peers(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    seen_nodes: set[str],
    seen_peer_ids: set[str],
    host_id: str,
    skip_ipv4s: set[str],
) -> None:
    """Emit IP-only peer nodes for LAN neighbours from ``arp -a`` (INFERRED).

    arp is best-effort and shows the gateway and other devices; we dedupe by IP
    (a host appears twice when reachable via two interfaces) and skip any IP that
    Tailscale already gave us by name. Identity is the IPv4 itself (global), so
    the same LAN host is one node across runs. Broadcast/multicast/incomplete
    entries (224.*, 239.*, 255.*, *.255, ff-ff-ff-ff-ff-ff, 0.0.0.0) are skipped.
    """
    try:
        arp_out = _run(["arp", "-a"], timeout=15)
        if not arp_out:
            return
        rows = _parse_arp(arp_out)
        if not rows:
            return

        emitted_ips: set[str] = set()
        for row in rows:
            try:
                ip = row.get("ip")
                if not ip or ip in skip_ipv4s or ip in emitted_ips:
                    continue
                # Skip multicast / broadcast-ish ranges arp lists as "static".
                if ip == "0.0.0.0" or ip.startswith(("224.", "239.", "255.")) or ip.endswith(".255"):
                    continue
                mac = row.get("mac")
                # Skip the all-FF broadcast MAC (defensive; _parse_arp keeps it).
                if mac == "ff:ff:ff:ff:ff:ff":
                    continue
                emitted_ips.add(ip)
                meta: dict[str, Any] = {"source": "arp", "ipv4": ip}
                if mac:
                    meta["mac"] = mac
                _emit_peer(
                    nodes,
                    edges,
                    seen_nodes,
                    seen_peer_ids,
                    host_id,
                    id_part=ip,
                    label="LAN host %s" % ip,
                    confidence="INFERRED",
                    metadata=meta,
                )
            except Exception:
                continue
    except Exception:
        return


# ---------------------------------------------------------------------------
# Public entry point — the collector contract.
# ---------------------------------------------------------------------------

def collect(host_id: str, opts: dict) -> dict:
    """Collect network interface + LAN/fleet peer nodes and edges back to host.

    Parameters
    ----------
    host_id : str
        Node id of the machine root (``_make_id("host", <hostname>)``), emitted by
        the orchestrator. iface and peer nodes hang off it; the host node is NOT
        re-emitted here.
    opts : dict
        Plain options dict. This collector does no filesystem walking, so
        ``deep_roots`` / ``max_files`` / ``max_depth`` are not consulted, but the
        signature and tolerance for missing keys are honoured per the contract.
        ``opts['host']`` is used (best-effort) for the synthetic iface source URI.

    Returns
    -------
    dict
        ``{"nodes": [...], "edges": [...]}``. Always a valid (possibly empty)
        result; this function never raises — any failure yields whatever was
        collected so far.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    try:
        # Defensive: tolerate a non-dict opts without crashing the arm.
        if not isinstance(opts, dict):
            opts = {}
        if not host_id:
            # Without a host root we cannot attach contains/connects_to edges
            # meaningfully; the orchestrator always supplies one, but degrade
            # safely if it doesn't.
            return {"nodes": nodes, "edges": edges}

        # Track emitted node ids so we never duplicate a node and so the
        # orchestrator's first-occurrence-wins dedupe has nothing to discard
        # from within this collector. (host_id itself is emitted by the
        # orchestrator; we never emit it here.)
        seen_nodes: set[str] = set()
        seen_peer_ids: set[str] = set()

        host_tok = _hostname_token(opts)

        # 1) Interfaces (host -contains-> iface).
        _collect_interfaces(nodes, edges, seen_nodes, host_id, host_tok)

        # 2) Tailscale fleet peers (host -connects_to-> peer, EXTRACTED). Returns
        #    the TS IPv4s so the arp pass can avoid duplicating named fleet hosts.
        ts_ipv4s = _collect_tailscale_peers(nodes, edges, seen_nodes, seen_peer_ids, host_id)

        # 3) LAN neighbours from arp (host -connects_to-> peer, INFERRED).
        _collect_arp_peers(nodes, edges, seen_nodes, seen_peer_ids, host_id, ts_ipv4s)
    except Exception:
        # Absolute backstop — return partial results, never raise.
        return {"nodes": nodes, "edges": edges}

    return {"nodes": nodes, "edges": edges}
