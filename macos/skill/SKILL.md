---
name: system-map
description: Query the pre-built knowledge graph of THIS machine instead of scanning the live system. Use it for questions about installed programs and versions, running services and what launches at boot, hardware/system specs (CPU/RAM/GPU/disks/macOS version), macOS settings and network config, the LAN/fleet, and where apps/files/projects live. Prefer this over live system_profiler / brew list / launchctl / defaults / ifconfig / mdfind scans — it is precomputed, so it is far cheaper and faster.
---

# System map (this machine)

A Graphify knowledge graph of this Mac is prebuilt at `~/.graphify/system/graph.json`. Query it with the **`sysmap`** wrapper instead of re-scanning the live machine. It's a cheap lookup against a snapshot — that's the whole point: it saves time and tokens versus running (and parsing) `system_profiler`, `brew list`, `launchctl`, `defaults read`, `ifconfig`, `arp`, etc. live.

## Reach for this FIRST when asked about
- **Installed software** — "is X installed? what version? how was it installed?" → `sysmap find X` then `sysmap explain X` (apps carry an `installed_by` edge to brew/uv/npm/pipx/mas).
- **Specs** — CPU/RAM/GPU/disks/macOS version → `sysmap find spec` / `sysmap explain "<chip>"`.
- **Services** — what runs / what starts at boot → `sysmap find <name>` (kind `service`; launchd jobs are indexed).
- **Settings & network** — a macOS default, IP, interface, or what's on the LAN/fleet → `sysmap find <key>` (kinds `setting`, `iface`, `peer`).
- **Where things live** — an app, project, or dir → `sysmap find X`.

## Commands (all output is small — safe to call freely)
- `sysmap find <text>` — substring search over labels + paths. **Start here.**
- `sysmap explain <name>` — one node + its connections.
- `sysmap path <a> <b>` — how two things relate.
- `sysmap query <text>` — looser natural-language search.
- `sysmap stats` — node counts by kind + when the map was last built.
- `sysmap refresh` — full re-scan (~20s). `sysmap remap` — incremental change-detection.
- `sysmap viz` — open the visual graph.

## Node kinds
`host`, `spec` (cpu/ram/gpu), `disk`/`volume`, `app` + `package_manager` (with install provenance), `service` (launchd), `setting` (macOS defaults/network — **key values only, never secrets**), `file`/`dir`, `iface`/`peer` (network + LAN/fleet).

## Caveats
- It's a **snapshot.** If `sysmap stats` shows an old build (or you just installed/changed something), run `sysmap refresh` first.
- The **stable inventory** (apps, services, settings, specs, network) is the reliable, high-value layer — that's where live scanning is expensive and the map wins biggest.
- The **file layer covers** `~/Desktop`, `~/Documents`, `~/Downloads`, `~/projects`, `~/Developer`, `~/.config`, `/Applications`, `/opt` — **not `~/Library`**. For an exact file outside those, fall back to live `mdfind`/`find`.
- This is a local addition to Graphify (`graphify system`). See the repository README for install/restore details.
