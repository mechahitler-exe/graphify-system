"""graphify.sysmap.collect_disks — disks + volumes collector for `graphify system`.

Read-only. Maps THIS Mac's storage topology into graphify's canonical extraction
dict ``{"nodes": [...], "edges": [...]}``:

  * one **disk** node per physical device (``diskutil list -plist`` whole disks),
  * one **volume** node per APFS volume / mounted filesystem,
  * ``host -contains-> disk`` and ``disk -contains-> volume`` edges.

Mechanism (all wrapped so a missing binary / bad output degrades to []):
  * ``diskutil list -plist``        — structured topology (plistlib; the plain
                                      human-readable form is not parsed).
  * ``diskutil info -plist <id>``   — per-device size / media / fs / mount details.
  * ``df -k -P``                    — mount points + capacity percentage.

SECURITY: reads only structural/size/mount facts (no secret values). Every label
flows through ``build_node`` (``security.sanitize_label``) and every metadata
mapping through ``security.sanitize_metadata``. Volume names are not secrets.

Contract (see helpers.COLLECTOR CONTRACT): NEVER raises; emits an edge only when
both endpoints are emitted; disk/volume ids are host-scoped (per-machine
entities) via ``_make_id("disk", host_id, <identifier>)``.
"""
from __future__ import annotations

import plistlib
import re
from typing import Any

from graphify.sysmap.helpers import (
    _make_id,
    _run,
    _which,
    build_edge,
    build_node,
)

# Per the contract default; disks/volumes are tiny but we honour a cap defensively
# so a pathological diskutil output can never explode the node set.
_DEFAULT_MAX_DISK_NODES = 20000

# Identifier shapes (e.g. "disk0", "disk3s5", "disk3s1s1"). Used to derive a
# whole-disk identifier from a partition/slice identifier and to validate ids
# before they ever reach a shell argv.
_WHOLE_DISK_RE = re.compile(r"^(disk\d+)")
_VALID_IDENT_RE = re.compile(r"^disk\d+(?:s\d+)*$")


def _safe_int(value: Any) -> int | None:
    """Coerce *value* to a non-negative int, or None. Never raises."""
    try:
        if value is None or isinstance(value, bool):
            return None
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _whole_disk_of(identifier: str) -> str | None:
    """Return the whole-disk id for a slice id ('disk3s5' -> 'disk3'). None if odd."""
    if not identifier:
        return None
    m = _WHOLE_DISK_RE.match(identifier)
    return m.group(1) if m else None


def _human_size(num_bytes: int | None) -> str:
    """Render *num_bytes* as a short human string (e.g. '500.3 GB'). '' if unknown."""
    n = _safe_int(num_bytes)
    if n is None:
        return ""
    # Decimal units, matching how diskutil presents capacities to users.
    units = ("bytes", "KB", "MB", "GB", "TB", "PB")
    size = float(n)
    idx = 0
    while size >= 1000.0 and idx < len(units) - 1:
        size /= 1000.0
        idx += 1
    if idx == 0:
        return f"{int(size)} {units[idx]}"
    return f"{size:.1f} {units[idx]}"


def _diskutil_info(diskutil: str, identifier: str) -> dict[str, Any] | None:
    """Run ``diskutil info -plist <identifier>`` and parse it. None on any failure.

    The identifier is validated against a strict pattern before use; it only ever
    comes from diskutil's own structured output, and ``_run`` is shell=False, so
    there is no injection surface — this is belt-and-suspenders.
    """
    if not identifier or not _VALID_IDENT_RE.match(identifier):
        return None
    out = _run([diskutil, "info", "-plist", identifier])
    if not out:
        return None
    try:
        data = plistlib.loads(out.encode("utf-8", "replace"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _parse_df_capacity() -> dict[str, dict[str, Any]]:
    """Map device-identifier -> {'mount_point', 'capacity_pct'} from ``df -k -P``.

    Best-effort: returns {} on any failure. ``df -k -P`` emits one POSIX-format
    line per filesystem; we key on the trailing identifier of /dev/diskNsM rows.
    """
    result: dict[str, dict[str, Any]] = {}
    out = _run(["df", "-k", "-P"])
    if not out:
        return result
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("Filesystem"):
            continue
        parts = line.split()
        # POSIX -P guarantees: Filesystem 1024-blocks Used Available Capacity Mounted-on
        if len(parts) < 6:
            continue
        fs = parts[0]
        if not fs.startswith("/dev/disk"):
            continue
        ident = fs[len("/dev/"):]
        if not _VALID_IDENT_RE.match(ident):
            continue
        cap_raw = parts[4].rstrip("%")
        capacity_pct = _safe_int(cap_raw)
        # Mount point may contain spaces; it is everything after the capacity col.
        mount_point = " ".join(parts[5:]) if len(parts) > 5 else parts[5]
        entry: dict[str, Any] = {"mount_point": mount_point or None}
        if capacity_pct is not None:
            entry["capacity_pct"] = capacity_pct
        result[ident] = entry
    return result


def _disk_metadata(
    identifier: str, size_bytes: int | None, info: dict[str, Any] | None
) -> dict[str, Any]:
    """Assemble sanitisable metadata for a physical-disk node."""
    meta: dict[str, Any] = {"identifier": identifier}
    if size_bytes is not None:
        meta["size_bytes"] = size_bytes
    if info:
        media = info.get("MediaName") or info.get("IORegistryEntryName")
        if isinstance(media, str) and media.strip():
            meta["media_name"] = media.strip()
        for src_key, dst_key in (
            ("Internal", "internal"),
            ("Removable", "removable"),
            ("SolidState", "solid_state"),
            ("Ejectable", "ejectable"),
        ):
            val = info.get(src_key)
            if isinstance(val, bool):
                meta[dst_key] = val
        bus = info.get("BusProtocol")
        if isinstance(bus, str) and bus.strip():
            meta["bus"] = bus.strip()
        content = info.get("Content")
        if isinstance(content, str) and content.strip():
            meta["content"] = content.strip()
        # Prefer the authoritative size from `info` when the list size was absent.
        if "size_bytes" not in meta:
            isz = _safe_int(info.get("Size") or info.get("TotalSize"))
            if isz is not None:
                meta["size_bytes"] = isz
    return meta


def _disk_label(identifier: str, meta: dict[str, Any]) -> str:
    """Human-searchable disk label, e.g. 'disk0 (500.3 GB internal SSD)'."""
    parts: list[str] = []
    human = _human_size(meta.get("size_bytes"))
    if human:
        parts.append(human)
    if meta.get("internal") is True:
        parts.append("internal")
    elif meta.get("internal") is False:
        parts.append("external")
    if meta.get("solid_state") is True:
        parts.append("SSD")
    suffix = f" ({', '.join(parts)})" if parts else ""
    return f"{identifier}{suffix}"


def _volume_metadata(
    identifier: str,
    vol_name: str | None,
    info: dict[str, Any] | None,
    list_size: int | None,
    list_used: int | None,
    df_entry: dict[str, Any] | None,
) -> dict[str, Any]:
    """Assemble sanitisable metadata for a volume node."""
    meta: dict[str, Any] = {"identifier": identifier}
    if vol_name and vol_name.strip():
        meta["volume_name"] = vol_name.strip()

    size_bytes = list_size
    capacity_in_use = list_used
    mount_point = None
    fs = None

    if info:
        mount_point = info.get("MountPoint") or None
        fs = info.get("FilesystemType") or info.get("FilesystemName") or None
        if size_bytes is None:
            size_bytes = _safe_int(info.get("Size") or info.get("TotalSize"))
        if capacity_in_use is None:
            capacity_in_use = _safe_int(info.get("CapacityInUse"))

    if df_entry:
        if not mount_point and df_entry.get("mount_point"):
            mount_point = df_entry.get("mount_point")
        if "capacity_pct" in df_entry:
            meta["capacity_pct"] = df_entry["capacity_pct"]

    if isinstance(mount_point, str) and mount_point.strip():
        meta["mount_point"] = mount_point.strip()
    if isinstance(fs, str) and fs.strip():
        meta["fs"] = fs.strip()
    if size_bytes is not None:
        meta["size_bytes"] = size_bytes
    if capacity_in_use is not None:
        meta["used_bytes"] = capacity_in_use
    # Derive capacity_pct from sizes when df didn't supply it.
    if "capacity_pct" not in meta and size_bytes and capacity_in_use is not None:
        try:
            meta["capacity_pct"] = round(capacity_in_use * 100 / size_bytes)
        except ZeroDivisionError:
            pass
    return meta


def _volume_label(identifier: str, meta: dict[str, Any]) -> str:
    """Human-searchable volume label, e.g. 'Macintosh HD - Data (50.9 GB)'."""
    name = meta.get("volume_name") or identifier
    used = _human_size(meta.get("used_bytes"))
    size = _human_size(meta.get("size_bytes"))
    detail = used or size
    return f"{name} ({detail})" if detail else str(name)


def _collect_volume(
    *,
    identifier: str,
    vol_name: str | None,
    list_size: int | None,
    list_used: int | None,
    diskutil: str,
    df_map: dict[str, dict[str, Any]],
    host_src: str,
    disk_node_id: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    seen_nodes: set[str],
    budget: list[int],
) -> None:
    """Emit one volume node + its disk-contains-volume edge (cap-aware)."""
    if not identifier or budget[0] <= 0:
        return
    vol_node_id = _make_id("vol", host_src, identifier)
    if vol_node_id in seen_nodes:
        # Already emitted (e.g. listed both as a top-level partition and an APFS
        # volume); ensure the containment edge to *this* disk still exists.
        if disk_node_id in seen_nodes:
            edges.append(
                build_edge(
                    disk_node_id,
                    vol_node_id,
                    "contains",
                    source_file=host_src,
                )
            )
        return

    info = _diskutil_info(diskutil, identifier)
    df_entry = df_map.get(identifier)
    meta = _volume_metadata(
        identifier, vol_name, info, list_size, list_used, df_entry
    )
    src = f"system://{host_src}/disks/{identifier}"
    node = build_node(
        label=_volume_label(identifier, meta),
        system_kind="volume",
        source_file=src,
        file_type="concept",
        metadata=meta,
        id=vol_node_id,
    )
    nodes.append(node)
    seen_nodes.add(vol_node_id)
    budget[0] -= 1

    if disk_node_id in seen_nodes:
        edges.append(
            build_edge(disk_node_id, vol_node_id, "contains", source_file=src)
        )


def collect(host_id: str, opts: dict) -> dict:
    """Collect physical disks + volumes for THIS Mac. Never raises.

    Returns ``{"nodes": [...], "edges": [...]}``. Emits a ``disk`` node per
    physical device and a ``volume`` node per APFS volume / mounted filesystem,
    with ``host -contains-> disk`` and ``disk -contains-> volume`` edges. On any
    failure (missing ``diskutil``, unparseable plist, …) returns whatever was
    gathered so far — possibly ``{"nodes": [], "edges": []}``.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    try:
        host_src = host_id or "host"
        opts = opts if isinstance(opts, dict) else {}
        try:
            max_nodes = int(opts.get("max_files", _DEFAULT_MAX_DISK_NODES))
        except (TypeError, ValueError):
            max_nodes = _DEFAULT_MAX_DISK_NODES
        if max_nodes <= 0:
            max_nodes = _DEFAULT_MAX_DISK_NODES
        budget = [max_nodes]  # mutable shared cap across helper calls

        diskutil = _which("diskutil", extra_paths=("/usr/sbin", "/sbin"))
        if not diskutil:
            # Without diskutil there is no structured topology to read.
            return {"nodes": nodes, "edges": edges}

        out = _run([diskutil, "list", "-plist"])
        if not out:
            return {"nodes": nodes, "edges": edges}
        try:
            data = plistlib.loads(out.encode("utf-8", "replace"))
        except Exception:
            return {"nodes": nodes, "edges": edges}
        if not isinstance(data, dict):
            return {"nodes": nodes, "edges": edges}

        all_disks = data.get("AllDisksAndPartitions")
        if not isinstance(all_disks, list):
            return {"nodes": nodes, "edges": edges}

        df_map = _parse_df_capacity()

        # ------------------------------------------------------------------
        # Pass 1: emit one disk node per PHYSICAL (whole) device. APFS-container
        # synthesized disks (which carry APFSVolumes but no real media) are NOT
        # emitted as their own disk; their volumes are attached to the backing
        # physical disk so the tree reads host -> physical disk -> volume.
        # ------------------------------------------------------------------
        disk_node_for_ident: dict[str, str] = {}  # whole-disk ident -> disk node id

        def _emit_disk(ident: str, size_hint: int | None) -> str | None:
            if not ident or budget[0] <= 0:
                return None
            existing = disk_node_for_ident.get(ident)
            if existing:
                return existing
            info = _diskutil_info(diskutil, ident)
            meta = _disk_metadata(ident, size_hint, info)
            disk_node_id = _make_id("disk", host_src, ident)
            if disk_node_id in seen_nodes:
                disk_node_for_ident[ident] = disk_node_id
                return disk_node_id
            src = f"system://{host_src}/disks/{ident}"
            node = build_node(
                label=_disk_label(ident, meta),
                system_kind="disk",
                source_file=src,
                file_type="concept",
                metadata=meta,
                id=disk_node_id,
            )
            nodes.append(node)
            seen_nodes.add(disk_node_id)
            budget[0] -= 1
            disk_node_for_ident[ident] = disk_node_id
            # host -contains-> disk
            edges.append(
                build_edge(host_id, disk_node_id, "contains", source_file=src)
            )
            return disk_node_id

        # First, emit the obvious physical disks. NOTE: a synthesized APFS
        # container reports BOTH an APFSVolumes array AND a (legacy) Partitions
        # key, so APFSVolumes must be tested FIRST — otherwise the container gets
        # mistaken for physical media and its volumes never attach to the real
        # backing disk. Only entries with Partitions and NO APFSVolumes are real
        # physical/partitioned disks.
        apfs_container_entries: list[dict[str, Any]] = []
        partition_entries: list[dict[str, Any]] = []
        for entry in all_disks:
            if not isinstance(entry, dict):
                continue
            ident = entry.get("DeviceIdentifier")
            if not isinstance(ident, str) or not _VALID_IDENT_RE.match(ident):
                continue
            size_hint = _safe_int(entry.get("Size"))
            if "APFSVolumes" in entry:
                # Synthesized APFS container — resolve its physical disk later.
                apfs_container_entries.append(entry)
            elif "Partitions" in entry:
                _emit_disk(ident, size_hint)
                partition_entries.append(entry)
            else:
                # A bare disk with neither partitions nor apfs volumes (rare):
                # treat it as its own physical disk so nothing is lost.
                _emit_disk(ident, size_hint)

        # ------------------------------------------------------------------
        # Pass 2: volumes.
        #   (a) APFS volumes from synthesized containers -> attach to the
        #       physical disk that backs the container (via APFSPhysicalStores).
        #   (b) plain filesystem partitions inside a Partitions array that have
        #       a mount point -> attach to their own physical disk.
        # ------------------------------------------------------------------
        for entry in apfs_container_entries:
            container_ident = entry.get("DeviceIdentifier")
            # Determine the backing physical disk via APFSPhysicalStores.
            backing_whole: str | None = None
            stores = entry.get("APFSPhysicalStores")
            if isinstance(stores, list):
                for store in stores:
                    if not isinstance(store, dict):
                        continue
                    store_id = (
                        store.get("DeviceIdentifier")
                        or store.get("APFSPhysicalStore")
                    )
                    if isinstance(store_id, str):
                        backing_whole = _whole_disk_of(store_id)
                        if backing_whole:
                            break
            if not backing_whole:
                backing_whole = _whole_disk_of(container_ident) if isinstance(
                    container_ident, str
                ) else None

            # Ensure the backing physical disk node exists; if we can't resolve a
            # real physical disk, fall back to emitting the container as a disk so
            # its volumes still have a parent (no orphaned volumes).
            disk_node_id: str | None = None
            if backing_whole:
                disk_node_id = disk_node_for_ident.get(backing_whole)
                if not disk_node_id:
                    disk_node_id = _emit_disk(backing_whole, None)
            if not disk_node_id and isinstance(container_ident, str):
                disk_node_id = _emit_disk(
                    container_ident, _safe_int(entry.get("Size"))
                )
            if not disk_node_id:
                continue

            volumes = entry.get("APFSVolumes")
            if not isinstance(volumes, list):
                continue
            for vol in volumes:
                if not isinstance(vol, dict):
                    continue
                v_ident = vol.get("DeviceIdentifier")
                if not isinstance(v_ident, str) or not _VALID_IDENT_RE.match(
                    v_ident
                ):
                    continue
                _collect_volume(
                    identifier=v_ident,
                    vol_name=vol.get("VolumeName"),
                    list_size=_safe_int(vol.get("Size")),
                    list_used=_safe_int(vol.get("CapacityInUse")),
                    diskutil=diskutil,
                    df_map=df_map,
                    host_src=host_src,
                    disk_node_id=disk_node_id,
                    nodes=nodes,
                    edges=edges,
                    seen_nodes=seen_nodes,
                    budget=budget,
                )

        # (b) Mounted plain partitions (e.g. an HFS+/MS-DOS partition) that are
        # not APFS containers: emit as volumes under their physical disk. Only
        # the real partitioned disks collected above are considered (APFS
        # container entries also carry a legacy Partitions key but their slices
        # are scheme/store internals, not user volumes).
        for entry in partition_entries:
            parts = entry.get("Partitions")
            if not isinstance(parts, list):
                continue
            whole_ident = entry.get("DeviceIdentifier")
            disk_node_id = (
                disk_node_for_ident.get(whole_ident)
                if isinstance(whole_ident, str)
                else None
            )
            if not disk_node_id:
                continue
            for part in parts:
                if not isinstance(part, dict):
                    continue
                p_ident = part.get("DeviceIdentifier")
                if not isinstance(p_ident, str) or not _VALID_IDENT_RE.match(
                    p_ident
                ):
                    continue
                content = part.get("Content")
                mount = part.get("MountPoint")
                df_has = p_ident in df_map
                # Only surface partitions that are actually mounted filesystems;
                # skip scheme/container/recovery slices (they aren't user volumes).
                is_mounted = bool(mount) or df_has
                is_container = isinstance(content, str) and content.startswith(
                    "Apple_APFS"
                )
                if not is_mounted or is_container:
                    continue
                _collect_volume(
                    identifier=p_ident,
                    vol_name=part.get("VolumeName"),
                    list_size=_safe_int(part.get("Size")),
                    list_used=None,
                    diskutil=diskutil,
                    df_map=df_map,
                    host_src=host_src,
                    disk_node_id=disk_node_id,
                    nodes=nodes,
                    edges=edges,
                    seen_nodes=seen_nodes,
                    budget=budget,
                )

    except Exception:
        # Contract: never raise. Return whatever we gathered.
        return {"nodes": nodes, "edges": edges}

    return {"nodes": nodes, "edges": edges}
