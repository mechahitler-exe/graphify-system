"""graphify.sysmap.collect_network — network/interfaces + LAN/fleet collector.

Domain: ``iface`` / ``peer``.

Maps THIS macOS machine's *active* network interfaces and the LAN / Tailscale
fleet hosts it can reach, hanging them off the host (machine root) node. It does
**not** re-emit the host node — the orchestrator emits the host once and passes
its id in as ``host_id`` (see the COLLECTOR CONTRACT in
``graphify.sysmap.helpers``).

Nodes emitted
-------------
  * iface  — one per active network interface (host-scoped id
             ``_make_id("iface", host_id, <dev>)``; synthetic source
             ``system://<host>/network/<dev>``). Built from ``ifconfig -a``
             (device, live MAC, IPv4), enriched with the hardware-port name from
             ``networksetup -listallhardwareports`` and the IPv4 router from
             ``networksetup -getinfo <service>`` / ``route -n get default``.
  * peer   — one per reachable fleet/LAN host (GLOBAL id
             ``_make_id("peer", <name-or-ip>)`` so the same fleet host is ONE
             node across runs and across machines; synthetic source
             ``system://network/peers/<name>``). Built from
             ``tailscale status --json`` (guarded; EXTRACTED) and, best-effort,
             from ``arp -an`` LAN neighbours (INFERRED).

Edges emitted (only when BOTH endpoints are emitted nodes)
---------------------------------------------------------
  * host ``-contains->``    iface   (structural hierarchy; EXTRACTED)
  * host ``-connects_to->`` peer    (fleet/LAN reachability; EXTRACTED for
                                     tailscale-reported peers, INFERRED for
                                     arp-only LAN entries)

We deliberately emit ONLY ``contains`` for host->iface and ONLY ``connects_to``
for host->peer — one relation per node pair. ``build([...], directed=True)``
stores edges undirected with direction in ``_src``/``_tgt`` and collapses
*parallel relations between the same node pair* to a single surviving relation
(build.py:263-268); emitting a second relation between the same pair would make
build silently drop one of them. We also do not emit an iface->peer edge: ifaces
are host-scoped while peers are global, and the authoritative fleet/LAN edge per
the domain spec is ``host -connects_to-> peer``.

SECURITY: read-only; NAMES / non-secret scalar facts only. We capture IPv4
addresses, MACs, router IPs, hardware-port names, peer hostnames and Tailscale
IPs (LAN/fleet topology is in scope per the task) — but NEVER the Wi-Fi PSK, the
Tailscale node keys / auth URL, or any credential. Every external call is wrapped
via ``helpers._run`` / ``helpers._which`` so a missing binary degrades to an empty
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
    _make_id,
    _run,
    _which,
    build_edge,
    build_node,
)

__all__ = ["collect"]


# Path to the Tailscale CLI shipped inside the macOS app bundle (the CLI is not
# on $PATH when installed via the GUI app). Tried in addition to a plain
# ``_which("tailscale")``.
_TAILSCALE_APP_BIN = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"

# IPv4 octet pattern for validating addresses parsed out of text.
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Interface devices we never surface as iface nodes even if "active": the
# loopback and the AWDL / low-latency-WLAN link-local helper interfaces carry no
# meaningful topology. (Tunnels like utunN are kept only if they have an IPv4.)
_SKIP_IFACE_DEVICES = frozenset({"lo0", "awdl0", "llw0", "gif0", "stf0"})


# ---------------------------------------------------------------------------
# Small read-only helpers (all degrade to None / safe defaults, never raise)
# ---------------------------------------------------------------------------

def _hostname_token() -> str:
    """Best-effort short hostname for the synthetic ``system://<host>/...`` sources.

    Purely cosmetic (used only inside iface ``source_file`` URIs); the
    authoritative identity is ``host_id``, which the orchestrator passes in.
    Mirrors collect_host's resolution order. Never raises.
    """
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


def _is_ipv4(s: str) -> bool:
    """True if *s* is a syntactically valid dotted-quad IPv4 address."""
    if not s or not _IPV4_RE.match(s):
        return False
    try:
        return all(0 <= int(o) <= 255 for o in s.split("."))
    except ValueError:
        return False


def _norm_mac(raw: str) -> str | None:
    """Normalise a MAC address to colon-separated, zero-padded lowercase.

    ``arp``/``networksetup`` print octets without leading zeros (e.g.
    ``aa:bb:cc:dd:e:f``); normalise to ``aa:bb:cc:dd:0e:0f`` so the same NIC
    compares equal regardless of source. Returns None if it does not look like a
    6-octet MAC.
    """
    if not raw:
        return None
    parts = raw.strip().lower().split(":")
    if len(parts) != 6:
        return None
    out: list[str] = []
    for p in parts:
        if not p or len(p) > 2 or any(c not in "0123456789abcdef" for c in p):
            return None
        out.append(p.rjust(2, "0"))
    return ":".join(out)


# ---------------------------------------------------------------------------
# Parsers (pure; never raise)
# ---------------------------------------------------------------------------

def _parse_hardware_ports(text: str) -> dict[str, dict[str, str]]:
    """Parse ``networksetup -listallhardwareports`` into ``{device: {...}}``.

    Each block looks like::

        Hardware Port: Wi-Fi
        Device: en0
        Ethernet Address: aa:bb:cc:dd:ee:ff

    Returns a map keyed by device id with ``hardware_port`` and (normalised)
    ``mac`` when present. Devices may be empty (e.g. the Tailscale service has a
    blank Device:) — those blocks are skipped.
    """
    ports: dict[str, dict[str, str]] = {}
    port_name: str | None = None
    mac: str | None = None
    try:
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Hardware Port:"):
                port_name = stripped.split(":", 1)[1].strip() or None
                mac = None
            elif stripped.startswith("Ethernet Address:"):
                mac = _norm_mac(stripped.split(":", 1)[1].strip())
            elif stripped.startswith("Device:"):
                dev = stripped.split(":", 1)[1].strip()
                if dev:
                    entry: dict[str, str] = {}
                    if port_name:
                        entry["hardware_port"] = port_name
                    if mac:
                        entry["mac"] = mac
                    ports[dev] = entry
                port_name = None
                mac = None
    except Exception:
        return ports
    return ports


def _parse_ifconfig(text: str) -> dict[str, dict[str, Any]]:
    """Parse ``ifconfig -a`` into ``{device: {ipv4, mac, status, flags}}``.

    Only the first non-loopback IPv4 (``inet``) per interface is kept. ``ether``
    is captured as the live MAC, ``status:`` as active/inactive. Robust to
    interfaces lacking any of these lines.
    """
    ifaces: dict[str, dict[str, Any]] = {}
    cur: str | None = None
    try:
        for line in text.splitlines():
            if not line:
                continue
            # Interface header lines start in column 0 with "<dev>: flags=...".
            if not line[0].isspace():
                m = re.match(r"^([A-Za-z0-9._-]+):\s*flags=([0-9a-fA-Fx]+)", line)
                if m:
                    cur = m.group(1)
                    ifaces.setdefault(cur, {})
                    ifaces[cur]["flags"] = m.group(2)
                else:
                    cur = None
                continue
            if cur is None:
                continue
            stripped = line.strip()
            if stripped.startswith("inet ") and "ipv4" not in ifaces[cur]:
                # "inet 192.168.1.71 netmask 0x... broadcast ..."
                # tunnels print "inet 100.64.0.2 --> 100.64.0.2 netmask ..."
                parts = stripped.split()
                if len(parts) >= 2 and _is_ipv4(parts[1]) and not parts[1].startswith("127."):
                    ifaces[cur]["ipv4"] = parts[1]
            elif stripped.startswith("ether "):
                mac = _norm_mac(stripped.split(None, 1)[1] if " " in stripped else "")
                if mac:
                    ifaces[cur]["mac"] = mac
            elif stripped.startswith("status:"):
                ifaces[cur]["status"] = stripped.split(":", 1)[1].strip()
    except Exception:
        return ifaces
    return ifaces


def _parse_route_default(text: str) -> dict[str, str]:
    """Parse ``route -n get default`` into ``{gateway, interface}`` (best-effort)."""
    out: dict[str, str] = {}
    try:
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("gateway:"):
                gw = stripped.split(":", 1)[1].strip()
                if _is_ipv4(gw):
                    out["gateway"] = gw
            elif stripped.startswith("interface:"):
                iface = stripped.split(":", 1)[1].strip()
                if iface:
                    out["interface"] = iface
    except Exception:
        return out
    return out


def _parse_service_order(text: str) -> list[tuple[str, str]]:
    """Parse ``networksetup -listnetworkserviceorder`` into ``[(service, device)]``.

    Blocks look like::

        (3) Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)

    Used to map a device id (en0) back to a service name (Wi-Fi) so we can call
    ``networksetup -getinfo <service>`` for the router/subnet of that interface.
    """
    pairs: list[tuple[str, str]] = []
    cur_name: str | None = None
    try:
        for line in text.splitlines():
            stripped = line.strip()
            m_name = re.match(r"^\(\*?\d+\)\s+(.*)$", stripped)
            if m_name:
                cur_name = m_name.group(1).strip() or None
                continue
            m_dev = re.search(r"Device:\s*([A-Za-z0-9._-]+)", stripped)
            if m_dev and cur_name:
                pairs.append((cur_name, m_dev.group(1)))
                cur_name = None
    except Exception:
        return pairs
    return pairs


def _parse_getinfo(text: str) -> dict[str, str]:
    """Parse ``networksetup -getinfo <service>`` into a lowercase-key map.

    Caller reads ONLY ip address / router / subnet mask — never a Wi-Fi PSK
    (``getinfo`` does not print it). Generic line splitter on the first colon.
    """
    out: dict[str, str] = {}
    try:
        for line in text.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            key = k.strip().casefold()
            val = v.strip()
            if key:
                out[key] = val
    except Exception:
        return out
    return out


def _parse_arp(text: str) -> list[dict[str, str]]:
    """Parse ``arp -an`` into a list of ``{ip, mac, dev}`` LAN neighbour entries.

    Lines look like::

        ? (192.168.1.50) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]

    Incomplete entries (``at (incomplete)``) and non-IPv4 rows are skipped.
    """
    rows: list[dict[str, str]] = []
    pat = re.compile(
        r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]+)(?:\s+on\s+([A-Za-z0-9._-]+))?"
    )
    try:
        for line in text.splitlines():
            m = pat.search(line)
            if not m:
                continue
            ip = m.group(1)
            mac = _norm_mac(m.group(2))
            if not _is_ipv4(ip) or not mac:
                continue
            entry = {"ip": ip, "mac": mac}
            if m.group(3):
                entry["dev"] = m.group(3)
            rows.append(entry)
    except Exception:
        return rows
    return rows


# ---------------------------------------------------------------------------
# Tailscale (guarded; degrades to None when the app/CLI is absent)
# ---------------------------------------------------------------------------

def _tailscale_bin() -> str | None:
    """Locate a usable Tailscale CLI: $PATH first, then the app-bundle binary."""
    found = _which("tailscale")
    if found:
        return found
    try:
        import os

        if os.path.isfile(_TAILSCALE_APP_BIN) and os.access(_TAILSCALE_APP_BIN, os.X_OK):
            return _TAILSCALE_APP_BIN
    except OSError:
        pass
    return None


def _tailscale_status() -> dict[str, Any] | None:
    """Return parsed ``tailscale status --json`` or None (binary absent / error).

    Reads ONLY topology (hostnames, Tailscale IPs, OS, online state) — never the
    node keys, auth URL, or any credential field, even though they appear in the
    JSON.
    """
    bin_path = _tailscale_bin()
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
    is one global node across runs.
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
        if_out = _run(["ifconfig", "-a"], timeout=20)
        if not if_out:
            return
        parsed = _parse_ifconfig(if_out)
        if not parsed:
            return

        # Enrichment maps (all best-effort; absence is fine).
        hw_ports: dict[str, dict[str, str]] = {}
        hw_out = None
        ns_bin = _which("networksetup")
        if ns_bin:
            hw_out = _run([ns_bin, "-listallhardwareports"], timeout=20)
        if hw_out:
            hw_ports = _parse_hardware_ports(hw_out)

        # Map device -> service name (for per-iface router lookup).
        dev_to_service: dict[str, str] = {}
        if ns_bin:
            order_out = _run([ns_bin, "-listnetworkserviceorder"], timeout=20)
            if order_out:
                for svc_name, dev in _parse_service_order(order_out):
                    dev_to_service.setdefault(dev, svc_name)

        # Default route (gateway + its interface) for router context.
        default_route: dict[str, str] = {}
        route_out = _run(["route", "-n", "get", "default"], timeout=15)
        if route_out:
            default_route = _parse_route_default(route_out)
        default_dev = default_route.get("interface")
        default_gw = default_route.get("gateway")

        # Cache per-service getinfo so we don't shell out repeatedly.
        getinfo_cache: dict[str, dict[str, str]] = {}

        def _router_for(dev: str) -> str | None:
            # Prefer the service-specific router; fall back to the default gateway
            # only for the interface that actually carries the default route.
            svc = dev_to_service.get(dev)
            if svc and ns_bin:
                fields = getinfo_cache.get(svc)
                if fields is None:
                    info = _run([ns_bin, "-getinfo", svc], timeout=15)
                    fields = _parse_getinfo(info) if info else {}
                    getinfo_cache[svc] = fields
                router = fields.get("router")
                if router and router.casefold() not in ("none", "", "0.0.0.0") and _is_ipv4(router):
                    return router
            if dev == default_dev and default_gw:
                return default_gw
            return None

        for dev in sorted(parsed.keys()):
            try:
                info = parsed[dev]
                if dev in _SKIP_IFACE_DEVICES:
                    continue
                ipv4 = info.get("ipv4")
                status = (info.get("status") or "").casefold()
                # Surface an interface only if it is meaningfully "up": it is
                # marked active, OR it has a non-loopback IPv4 (covers tunnels
                # like the Tailscale utun which have no status line). Skip the
                # rest (inactive NICs with no address) to avoid noise.
                if status != "active" and not ipv4:
                    continue

                hw = hw_ports.get(dev, {})
                hardware_port = hw.get("hardware_port")
                # Prefer the live ifconfig MAC; fall back to the hardware MAC.
                mac = info.get("mac") or hw.get("mac")
                router = _router_for(dev)

                # Build a human-searchable label:
                #   "en0 (Wi-Fi 192.168.1.71)" / "en0 (Wi-Fi)" / "utun2 (100.64.0.2)"
                detail: list[str] = []
                if hardware_port:
                    detail.append(hardware_port)
                if ipv4:
                    detail.append(ipv4)
                label = "%s (%s)" % (dev, " ".join(detail)) if detail else dev

                iface_id = _make_id("iface", host_id, dev)
                source_file = "system://%s/network/%s" % (host_tok, dev)

                meta: dict[str, Any] = {"device": dev}
                if ipv4:
                    meta["ipv4"] = ipv4
                if mac:
                    meta["mac"] = mac
                if hardware_port:
                    meta["hardware_port"] = hardware_port
                if router:
                    meta["router"] = router
                if status:
                    meta["status"] = status
                if dev == default_dev:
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
    """Emit IP-only peer nodes for LAN neighbours from ``arp -an`` (INFERRED).

    arp is best-effort and shows the gateway and other devices; we dedupe by IP
    (a host appears twice when reachable via two interfaces) and skip any IP that
    Tailscale already gave us by name. Identity is the IPv4 itself (global), so
    the same LAN host is one node across runs.
    """
    try:
        arp_out = _run(["arp", "-an"], timeout=15)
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
                # Skip multicast / broadcast-ish ranges that arp sometimes lists.
                if ip.startswith(("224.", "239.", "255.")) or ip.endswith(".255"):
                    continue
                emitted_ips.add(ip)
                meta: dict[str, Any] = {"source": "arp", "ipv4": ip}
                mac = row.get("mac")
                if mac:
                    meta["mac"] = mac
                dev = row.get("dev")
                if dev:
                    meta["seen_on"] = dev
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

        host_tok = _hostname_token()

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
