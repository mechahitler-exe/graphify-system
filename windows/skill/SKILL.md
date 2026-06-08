---
name: system-map
description: Query the pre-built knowledge graph of THIS Windows machine instead of scanning the live system. Use it for questions about installed programs and versions, running services and what launches at boot, hardware/system specs (CPU/RAM/GPU/disks/Windows version), Windows settings and network config, the LAN/fleet, and where apps/files/projects live. Prefer this over live Get-CimInstance / winget list / Get-Service / Get-ItemProperty / Get-NetIPConfiguration / arp scans — it is precomputed, so it is far cheaper and faster.
---

# System map (this machine)

A Graphify knowledge graph of this Windows PC is prebuilt at `%USERPROFILE%\.graphify\system\graph.json`. Query it with the **`sysmap`** wrapper instead of re-scanning the live machine. It's a cheap lookup against a snapshot — that's the whole point: it saves time and tokens versus running (and parsing) `Get-CimInstance`, `winget list`, `Get-Service`, `Get-ItemProperty`, `Get-NetIPConfiguration`, `arp -a`, etc. live.

## Reach for this FIRST when asked about
- **Installed software** — "is X installed? what version? how was it installed?" → `sysmap find X` then `sysmap explain X` (apps carry an `installed_by` edge to registry/winget/store/uv/pip).
- **Specs** — CPU/RAM/GPU/disks/Windows version → `sysmap find spec` / `sysmap explain "<your CPU or GPU>"`.
- **Services** — what runs / what starts at boot → `sysmap find <name>` (kind `service`; autostart + running state in metadata).
- **Settings & network** — a Windows setting, IP, interface, or what's on the LAN/fleet → `sysmap find <key>` (kinds `setting`, `iface`, `peer`).
- **Where things live** — an app, project, or dir → `sysmap find X`.

## Commands (all output is small — safe to call freely)
- `sysmap find <text>` — substring search over labels + paths. **Start here.**
- `sysmap explain <name>` — one node + its connections.
- `sysmap path <a> <b>` — how two things relate.
- `sysmap query <text>` — looser natural-language search.
- `sysmap stats` — node counts by kind + when the map was last built.
- `sysmap refresh` — full re-scan (~20s). `sysmap remap` — incremental change-detection.
- `sysmap viz` — open the visual graph (file). `sysmap serve [port]` — serve it at `http://127.0.0.1:8765` (this PC). `sysmap serve --lan` — serve to the LAN (phone) at `http://<this-PC-IP>:8765` (adds a LocalSubnet firewall rule via UAC); `sysmap unshare` removes it.

## Node kinds
`host`, `spec` (cpu/ram/gpu), `disk`/`volume`, `app` + `package_manager` (with install provenance), `service` (Windows services + startup), `setting` (registry/network — **key values only, never secrets**), `file`/`dir`, `iface`/`peer` (network + LAN/fleet).

## Caveats
- It's a **snapshot.** If `sysmap stats` shows an old build (or you just installed/changed something), run `sysmap refresh` first.
- The **stable inventory** (apps, services, settings, specs, network) is the reliable, high-value layer — that's where live scanning is expensive and the map wins biggest.
- The **file layer covers** the user content dirs (Desktop, Documents, Downloads, .config), the active project roots under the home dir, and `C:\Program Files` / `C:\Program Files (x86)` — **not all of `AppData`**. For an exact file outside those, fall back to a live search.
- This is a local addition to Graphify (`graphify system`). See the repository README for install/restore details.
