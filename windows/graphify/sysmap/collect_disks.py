"""graphify.sysmap.collect_disks — disks + volumes collector for `graphify system` (Windows).

Read-only. Maps THIS Windows machine's storage topology into graphify's canonical
extraction dict ``{"nodes": [...], "edges": [...]}``:

  * one **disk** node per physical device (``Get-Disk``),
  * one **volume** node per mounted filesystem / partition (``Get-Volume`` joined
    to ``Get-Partition``),
  * ``host -contains-> disk`` and ``disk -contains-> volume`` edges.

Mechanism (all wrapped so a missing cmdlet / bad output degrades to []):
  * ``Get-Disk``       — physical devices: Number, FriendlyName, Size, BusType,
                         MediaType (SerialNumber is deliberately NOT read — it is
                         identifying, and the contract reads names/scalars only).
  * ``Get-Partition``  — DiskNumber, PartitionNumber, DriveLetter, Size, Type,
                         Guid (the join key from a volume back to its disk).
  * ``Get-Volume``     — DriveLetter, FileSystemLabel, FileSystem, Size,
                         SizeRemaining, DriveType, Path (carries the same
                         ``Volume{GUID}`` used to match a letterless volume to its
                         partition).

JOIN: a volume is matched to a partition either on DriveLetter (lettered volumes)
or on the volume GUID extracted from its ``Path`` (``\\?\Volume{GUID}\``) versus
the partition's ``Guid`` (letterless volumes). The partition then yields the
``DiskNumber``, which maps to the physical ``disk`` node. A volume that cannot be
resolved to a parent disk is skipped (no orphan edges).

SECURITY: reads only structural / size / mount facts (no secret values). Every
label flows through ``build_node`` (``security.sanitize_label``) and every
metadata mapping through ``security.sanitize_metadata``. Volume labels are not
secrets; disk serial numbers are not read.

Contract (see helpers.COLLECTOR CONTRACT): NEVER raises; emits an edge only when
both endpoints are emitted; disk/volume ids are host-scoped (per-machine
entities) via ``_make_id("disk", host_id, <number>)`` and
``_make_id("vol", host_id, <driveletter-or-guid>)``.
"""
from __future__ import annotations

import re
from typing import Any

from graphify.sysmap.helpers import (
    _as_list,
    _make_id,
    _ps_json,
    build_edge,
    build_node,
)

# Per the contract default; disks/volumes are tiny but we honour a cap defensively
# so a pathological CIM/Storage output can never explode the node set.
_DEFAULT_MAX_DISK_NODES = 20000

# Matches a "Volume{GUID}" segment inside a volume Path / UniqueId / partition
# AccessPath, used to join a letterless volume to its partition.
_VOL_GUID_RE = re.compile(r"Volume\{([0-9a-fA-F-]+)\}")
# Matches a bare brace-wrapped GUID (the partition's Guid field).
_BRACE_GUID_RE = re.compile(r"\{([0-9a-fA-F-]+)\}")


def _safe_int(value: Any) -> int | None:
    """Coerce *value* to a non-negative int, or None. Never raises.

    CIM/Storage uint64 sizes can serialize through ConvertTo-Json as a STRING,
    so we coerce defensively via ``int(str(x))``.
    """
    try:
        if value is None or isinstance(value, bool):
            return None
        n = int(value)
    except (TypeError, ValueError):
        try:
            n = int(str(value).strip())
        except (TypeError, ValueError):
            return None
    return n if n >= 0 else None


def _str_or_none(value: Any) -> str | None:
    """Return a stripped non-empty string, else None. Never raises."""
    if isinstance(value, str):
        s = value.strip()
        return s or None
    return None


def _human_size(num_bytes: int | None) -> str:
    """Render *num_bytes* as a short human string (e.g. '500.3 GB'). '' if unknown."""
    n = _safe_int(num_bytes)
    if n is None:
        return ""
    # Decimal units, matching how Windows presents capacities to users.
    units = ("bytes", "KB", "MB", "GB", "TB", "PB")
    size = float(n)
    idx = 0
    while size >= 1000.0 and idx < len(units) - 1:
        size /= 1000.0
        idx += 1
    if idx == 0:
        return f"{int(size)} {units[idx]}"
    return f"{size:.1f} {units[idx]}"


def _norm_guid(raw: Any) -> str | None:
    """Extract a normalised (lowercase, brace-less) GUID from a string, else None.

    Accepts a bare ``{GUID}``, a ``Volume{GUID}`` form, or a raw GUID; returns the
    lowercase inner GUID so a partition ``Guid`` and a volume ``Path`` join.
    """
    if not isinstance(raw, str) or not raw:
        return None
    m = _VOL_GUID_RE.search(raw)
    if not m:
        m = _BRACE_GUID_RE.search(raw)
    if m:
        return m.group(1).lower()
    # Bare guid with no braces.
    s = raw.strip().lower()
    if re.fullmatch(r"[0-9a-f-]{36}", s):
        return s
    return None


def _disk_metadata(disk: dict[str, Any]) -> dict[str, Any]:
    """Assemble sanitisable metadata for a physical-disk node."""
    meta: dict[str, Any] = {}
    number = _safe_int(disk.get("Number"))
    if number is not None:
        meta["disk_number"] = number
    size_bytes = _safe_int(disk.get("Size"))
    if size_bytes is not None:
        meta["size_bytes"] = size_bytes
    friendly = _str_or_none(disk.get("FriendlyName"))
    if friendly:
        meta["media_name"] = friendly
    bus = _str_or_none(disk.get("BusType"))
    if bus:
        meta["bus"] = bus
    media = _str_or_none(disk.get("MediaType"))
    if media:
        meta["media_type"] = media
        # Mirror the reference's solid_state hint when the media type tells us.
        low = media.lower()
        if "ssd" in low:
            meta["solid_state"] = True
        elif "hdd" in low:
            meta["solid_state"] = False
    return meta


def _disk_label(number: int, meta: dict[str, Any]) -> str:
    """Human-searchable disk label, e.g. 'disk0 (1.0 TB NVMe SSD)'."""
    parts: list[str] = []
    human = _human_size(meta.get("size_bytes"))
    if human:
        parts.append(human)
    bus = meta.get("bus")
    if isinstance(bus, str) and bus:
        parts.append(bus)
    if meta.get("solid_state") is True:
        parts.append("SSD")
    elif meta.get("solid_state") is False:
        parts.append("HDD")
    name = meta.get("media_name")
    suffix = f" ({', '.join(parts)})" if parts else ""
    base = f"disk{number}"
    if isinstance(name, str) and name:
        return f"{base} - {name}{suffix}"
    return f"{base}{suffix}"


def _volume_metadata(
    vol: dict[str, Any],
    drive_letter: str | None,
    part: dict[str, Any] | None,
) -> dict[str, Any]:
    """Assemble sanitisable metadata for a volume node."""
    meta: dict[str, Any] = {}

    vol_name = _str_or_none(vol.get("FileSystemLabel"))
    if vol_name:
        meta["volume_name"] = vol_name

    if drive_letter:
        meta["mount_letter"] = drive_letter
        meta["mount_point"] = f"{drive_letter}:\\"

    fs = _str_or_none(vol.get("FileSystem"))
    if fs:
        meta["fs"] = fs

    drive_type = _str_or_none(vol.get("DriveType"))
    if drive_type:
        meta["drive_type"] = drive_type

    size_bytes = _safe_int(vol.get("Size"))
    free_bytes = _safe_int(vol.get("SizeRemaining"))
    if size_bytes is None and part is not None:
        size_bytes = _safe_int(part.get("Size"))
    if size_bytes is not None:
        meta["size_bytes"] = size_bytes
    if free_bytes is not None:
        meta["free_bytes"] = free_bytes
    used_bytes = None
    if size_bytes is not None and free_bytes is not None:
        used_bytes = size_bytes - free_bytes
        if used_bytes < 0:
            used_bytes = None
    if used_bytes is not None:
        meta["used_bytes"] = used_bytes
        if size_bytes:
            try:
                meta["capacity_pct"] = round(used_bytes * 100 / size_bytes)
            except ZeroDivisionError:
                pass

    if part is not None:
        ptype = _str_or_none(part.get("Type"))
        if ptype:
            meta["partition_type"] = ptype
        pnum = _safe_int(part.get("PartitionNumber"))
        if pnum is not None:
            meta["partition_number"] = pnum

    return meta


def _volume_label(identifier: str, meta: dict[str, Any]) -> str:
    """Human-searchable volume label, e.g. 'OS (C:) (1.0 TB)'."""
    name = meta.get("volume_name")
    letter = meta.get("mount_letter")
    if name and letter:
        head = f"{name} ({letter}:)"
    elif name:
        head = str(name)
    elif letter:
        head = f"{letter}:"
    else:
        head = identifier
    used = _human_size(meta.get("used_bytes"))
    size = _human_size(meta.get("size_bytes"))
    detail = used or size
    return f"{head} ({detail})" if detail else str(head)


def collect(host_id: str, opts: dict) -> dict:
    """Collect physical disks + volumes for THIS Windows machine. Never raises.

    Returns ``{"nodes": [...], "edges": [...]}``. Emits a ``disk`` node per
    physical device and a ``volume`` node per mounted filesystem / partition,
    with ``host -contains-> disk`` and ``disk -contains-> volume`` edges. On any
    failure (missing Storage cmdlets, unparseable output, …) returns whatever was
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
        budget = max_nodes

        # ------------------------------------------------------------------
        # Pass 0: gather structured topology. Each query degrades to [] if its
        # cmdlet is missing or returns nothing.
        # ------------------------------------------------------------------
        disks = _as_list(
            _ps_json(
                "Get-Disk | Select-Object Number,FriendlyName,Size,BusType,"
                "MediaType | ConvertTo-Json -Depth 4"
            )
        )
        if not disks:
            # No physical disks => nothing to attach volumes to.
            return {"nodes": nodes, "edges": edges}

        partitions = _as_list(
            _ps_json(
                "Get-Partition | Select-Object DiskNumber,PartitionNumber,"
                "DriveLetter,Size,Type,Guid | ConvertTo-Json -Depth 4"
            )
        )
        volumes = _as_list(
            _ps_json(
                "Get-Volume | Select-Object DriveLetter,FileSystemLabel,"
                "FileSystem,Size,SizeRemaining,DriveType,Path,UniqueId "
                "| ConvertTo-Json -Depth 4"
            )
        )

        # ------------------------------------------------------------------
        # Pass 1: emit one disk node per physical device.
        # ------------------------------------------------------------------
        disk_node_for_number: dict[int, str] = {}

        for disk in disks:
            if not isinstance(disk, dict) or budget <= 0:
                continue
            number = _safe_int(disk.get("Number"))
            if number is None:
                continue
            if number in disk_node_for_number:
                continue
            meta = _disk_metadata(disk)
            disk_node_id = _make_id("disk", host_src, str(number))
            if disk_node_id in seen_nodes:
                disk_node_for_number[number] = disk_node_id
                continue
            src = f"system://{host_src}/disks/disk{number}"
            node = build_node(
                label=_disk_label(number, meta),
                system_kind="disk",
                source_file=src,
                file_type="concept",
                metadata=meta,
                id=disk_node_id,
            )
            nodes.append(node)
            seen_nodes.add(disk_node_id)
            budget -= 1
            disk_node_for_number[number] = disk_node_id
            # host -contains-> disk
            edges.append(
                build_edge(host_id, disk_node_id, "contains", source_file=src)
            )

        # ------------------------------------------------------------------
        # Build partition lookup tables for the volume join.
        #   by_letter : drive-letter -> partition (lettered volumes)
        #   by_guid   : normalised partition GUID -> partition (letterless join)
        # ------------------------------------------------------------------
        part_by_letter: dict[str, dict[str, Any]] = {}
        part_by_guid: dict[str, dict[str, Any]] = {}
        for part in partitions:
            if not isinstance(part, dict):
                continue
            letter = _str_or_none(part.get("DriveLetter"))
            if letter:
                part_by_letter[letter.upper()] = part
            guid = _norm_guid(part.get("Guid"))
            if guid:
                part_by_guid[guid] = part

        # ------------------------------------------------------------------
        # Pass 2: emit one volume node per volume, attached to its physical disk.
        # A volume with no resolvable parent disk is skipped (no orphan edges).
        # ------------------------------------------------------------------
        for vol in volumes:
            if not isinstance(vol, dict) or budget <= 0:
                continue

            drive_letter = _str_or_none(vol.get("DriveLetter"))
            if drive_letter:
                drive_letter = drive_letter.upper()

            # Resolve the backing partition: by drive letter first, else by GUID.
            part: dict[str, Any] | None = None
            if drive_letter and drive_letter in part_by_letter:
                part = part_by_letter[drive_letter]
            else:
                vguid = _norm_guid(vol.get("Path")) or _norm_guid(
                    vol.get("UniqueId")
                )
                if vguid and vguid in part_by_guid:
                    part = part_by_guid[vguid]

            if part is None:
                # Cannot resolve a parent disk (e.g. a network / virtual volume
                # with no backing partition). Skip — no orphan edges.
                continue
            disk_number = _safe_int(part.get("DiskNumber"))
            if disk_number is None:
                continue
            disk_node_id = disk_node_for_number.get(disk_number)
            if not disk_node_id or disk_node_id not in seen_nodes:
                continue

            # Volume identifier for the host-scoped id: drive letter if present,
            # else the volume GUID (mirrors the reference's driveletter-or-guid).
            if drive_letter:
                identifier = drive_letter
            else:
                identifier = (
                    _norm_guid(vol.get("Path"))
                    or _norm_guid(vol.get("UniqueId"))
                    or _norm_guid(part.get("Guid"))
                )
            if not identifier:
                continue

            vol_node_id = _make_id("vol", host_src, identifier)
            if vol_node_id in seen_nodes:
                # Already emitted; ensure the containment edge to this disk exists.
                edges.append(
                    build_edge(
                        disk_node_id,
                        vol_node_id,
                        "contains",
                        source_file=f"system://{host_src}/disks/{identifier}",
                    )
                )
                continue

            meta = _volume_metadata(vol, drive_letter, part)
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
            budget -= 1
            # disk -contains-> volume
            edges.append(
                build_edge(disk_node_id, vol_node_id, "contains", source_file=src)
            )

    except Exception:
        # Contract: never raise. Return whatever we gathered.
        return {"nodes": nodes, "edges": edges}

    return {"nodes": nodes, "edges": edges}


__all__ = ["collect"]
