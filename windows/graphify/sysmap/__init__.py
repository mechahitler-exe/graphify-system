"""graphify.sysmap — Windows machine-fact mapping for the `graphify system` feature.

Read-only collectors scan THIS machine and emit graphify's canonical extraction
dict ({"nodes": [...], "edges": [...]}) so the existing build/cluster/serve/viz
pipeline works unchanged. Shared primitives (ID hashing, node/edge builders,
subprocess wrappers, the collector contract) live in `helpers`.

SECURITY: collectors read NAMES only — never secret values (env values, tokens,
Wi-Fi PSK, Credential Manager, DPAPI). Mirrors mcp_ingest's env-name-only rule.
"""
from __future__ import annotations

__all__ = ["helpers"]
