"""sysmap_query.py — tiny, dependency-free reader for the system map's graph.json.

Backs `sysmap find` / `sysmap stats` (the PowerShell wrapper shells out to this).
Pure stdlib so it runs under any Python 3 on PATH. Output is intentionally small.

Usage:
    python sysmap_query.py <graph.json> find <text...>
    python sysmap_query.py <graph.json> stats
"""
from __future__ import annotations

import datetime
import json
import os
import sys


def _load(graph_path: str) -> dict:
    with open(graph_path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _edges(d: dict) -> list:
    # graphify writes edges under "links" (node-link form) or "edges".
    return d.get("links", d.get("edges", [])) or []


def cmd_find(graph_path: str, query: str) -> int:
    q = query.lower().strip()
    if not q:
        print("usage: sysmap find <text>")
        return 1
    d = _load(graph_path)
    out = []
    for n in d.get("nodes", []):
        label = str(n.get("label", "") or "")
        src = str(n.get("source_file", "") or "")
        hay = (label + " " + src).lower()
        if q in hay:
            kind = (n.get("metadata") or {}).get("system_kind", "?")
            out.append((str(kind), label, src))
    out.sort()
    for kind, label, src in out[:50]:
        print("[%s] %s  ::  %s" % (kind, label, src))
    extra = " (showing 50)" if len(out) > 50 else ""
    print("\n%d match(es)%s" % (len(out), extra))
    return 0


def cmd_stats(graph_path: str) -> int:
    d = _load(graph_path)
    kinds: dict[str, int] = {}
    for n in d.get("nodes", []):
        k = (n.get("metadata") or {}).get("system_kind", "?")
        kinds[k] = kinds.get(k, 0) + 1
    print("map:  ", graph_path)
    print("nodes:", len(d.get("nodes", [])), " edges:", len(_edges(d)))
    print("kinds:", ", ".join("%s=%d" % (k, v) for k, v in sorted(kinds.items(), key=lambda x: -x[1])))
    try:
        mtime = os.path.getmtime(graph_path)
        print("built:", datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M"))
    except OSError:
        pass
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: sysmap_query.py <graph.json> <find|stats> [text...]", file=sys.stderr)
        return 2
    graph_path, sub = argv[1], argv[2]
    if not os.path.isfile(graph_path):
        print(f"sysmap: no map at {graph_path} — run: sysmap refresh", file=sys.stderr)
        return 1
    try:
        if sub == "find":
            return cmd_find(graph_path, " ".join(argv[3:]))
        if sub == "stats":
            return cmd_stats(graph_path)
    except Exception as exc:  # never crash the wrapper
        print(f"sysmap: error reading map ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 1
    print(f"sysmap: unknown subcommand {sub!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
