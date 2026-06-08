"""sysmap_serve.py - serve the system map's interactive graph.html at a local URL.

Backs `sysmap serve [port] [--lan]`. Zero dependencies (stdlib http.server).
Default binds to 127.0.0.1 only (local-only). With --lan it binds to 0.0.0.0 so
another device on the same network (e.g. your phone) can reach it at
http://<this-pc-LAN-IP>:<port>/ - pair this with the LocalSubnet firewall rule
the `sysmap` wrapper adds. `/` serves graph.html; graph.json is also reachable.

Usage:
    python sysmap_serve.py <map_dir> [port] [--lan] [--no-open]
"""
from __future__ import annotations

import functools
import http.server
import os
import re
import socket
import socketserver
import sys
import urllib.request
import webbrowser

DEFAULT_PORT = 8765
LIB_NAME = "vis-network.min.js"
# graph.html loads this from a CDN; we fetch it once so a phone with no internet
# still renders. Pinned to the version graphify's template references.
LIB_URL = "https://unpkg.com/vis-network@9.1.6/standalone/umd/vis-network.min.js"

# graph.html, transformed for self-contained + mobile serving (set in main()).
_HTML_BYTES: bytes | None = None


def _ensure_lib(map_dir: str) -> bool:
    """Make sure the viewer library is present locally; fetch it once if missing.

    Best-effort: if there is no internet (or the download is implausibly small) we
    leave it absent and the served page falls back to the CDN. Never raises.
    """
    dest = os.path.join(map_dir, LIB_NAME)
    if os.path.isfile(dest):
        return True
    try:
        with urllib.request.urlopen(LIB_URL, timeout=15) as resp:
            data = resp.read()
        if data and len(data) > 100_000:  # sanity: the real file is ~700 KB
            with open(dest, "wb") as fh:
                fh.write(data)
            return True
    except Exception:
        pass
    return False


def _transform_html(html: str, have_local_lib: bool) -> str:
    """Make graphify's graph.html phone-friendly and CDN-independent.

    1. Add a mobile viewport meta (graphify's template omits it, so phones render
       at desktop width).
    2. If a local copy of the vis-network library is present, rewrite the unpkg
       CDN <script> (src + integrity + crossorigin) to load it from THIS server,
       so the phone needs no internet at all - only the laptop. This is the usual
       cause of "page loads but the graph is empty": the phone could not fetch the
       CDN library. If no local lib exists, the CDN tag is left intact.
    """
    if 'name="viewport"' not in html:
        html = html.replace(
            '<meta charset="UTF-8">',
            '<meta charset="UTF-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            1,
        )
    if have_local_lib:
        html = re.sub(
            r'<script\b[^>]*unpkg\.com/vis-network@.*?</script>',
            f'<script src="/{LIB_NAME}"></script>',
            html,
            count=1,
            flags=re.DOTALL,
        )
    return html


class _MapHandler(http.server.SimpleHTTPRequestHandler):
    """Serve files from the map dir; serve the transformed graph.html at `/`."""

    def do_GET(self):  # noqa: N802 (stdlib naming)
        if self.path in ("/", "", "/index.html", "/graph.html") and _HTML_BYTES is not None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(_HTML_BYTES)))
            self.end_headers()
            try:
                self.wfile.write(_HTML_BYTES)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        return super().do_GET()

    def log_message(self, *args):  # silence per-request logging
        return


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _local_ipv4s() -> list[str]:
    """Return non-loopback, non-APIPA IPv4 addresses, private ranges first."""
    ips: set[str] = set()
    # Primary route IP (the address used to reach the internet / LAN gateway).
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ips.add(s.getsockname()[0])
        finally:
            s.close()
    except OSError:
        pass
    # Everything bound to this host.
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass

    def _ok(ip: str) -> bool:
        return bool(ip) and not ip.startswith(("127.", "169.254."))

    def _rank(ip: str) -> int:
        # Surface common home-LAN ranges first so the phone URL is obvious.
        if ip.startswith("192.168."):
            return 0
        if ip.startswith("10."):
            return 1
        if ip.startswith("172."):
            return 2
        return 3

    return sorted((ip for ip in ips if _ok(ip)), key=lambda ip: (_rank(ip), ip))


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: sysmap_serve.py <map_dir> [port] [--lan] [--no-open]", file=sys.stderr)
        return 2
    map_dir = argv[1]
    rest = argv[2:]
    do_open = "--no-open" not in rest
    lan = "--lan" in rest
    advertise = None
    for i, a in enumerate(rest):
        if a == "--advertise" and i + 1 < len(rest):
            advertise = rest[i + 1]
    port = DEFAULT_PORT
    for a in rest:
        if a.isdigit():
            port = int(a)
            break

    graph_html = os.path.join(map_dir, "graph.html")
    if not os.path.isfile(graph_html):
        print(f"sysmap: no graph.html at {map_dir} - run: sysmap refresh", file=sys.stderr)
        return 1

    # Prepare the phone-friendly, CDN-independent HTML once (served from memory).
    global _HTML_BYTES
    try:
        with open(graph_html, "r", encoding="utf-8") as fh:
            raw = fh.read()
        _ensure_lib(map_dir)  # fetch the viewer library once if it's missing
        have_lib = os.path.isfile(os.path.join(map_dir, LIB_NAME))
        _HTML_BYTES = _transform_html(raw, have_lib).encode("utf-8")
        if not have_lib:
            print(f"sysmap: note - {LIB_NAME} not found in map dir; the graph still "
                  "needs the unpkg CDN (so the viewing device needs internet).", flush=True)
    except OSError:
        _HTML_BYTES = None  # fall back to plain static serving of graph.html

    host = "0.0.0.0" if lan else "127.0.0.1"
    handler = functools.partial(_MapHandler, directory=map_dir)

    httpd = None
    for p in range(port, port + 20):
        try:
            httpd = _Server((host, p), handler)
            port = p
            break
        except OSError as exc:
            if exc.errno in (socket.EADDRINUSE, getattr(socket, "WSAEADDRINUSE", 10048)):
                continue
            raise
    if httpd is None:
        print(f"sysmap: no free port in {DEFAULT_PORT}..{DEFAULT_PORT + 19}", file=sys.stderr)
        return 1

    local_url = f"http://127.0.0.1:{port}/"
    if lan:
        all_ips = _local_ipv4s()
        # Prefer the caller-supplied physical-LAN IP (the wrapper computes it from
        # the default-gateway adapter); fall back to the default-route source IP.
        primary = advertise if advertise else (all_ips[0] if all_ips else None)
        print("sysmap: serving the map (Ctrl+C to stop).", flush=True)
        if primary:
            print(f"  >> On your phone (same Wi-Fi), open:  http://{primary}:{port}/", flush=True)
        else:
            print("  (could not detect a LAN IP - run `ipconfig` and use the IPv4 of your Wi-Fi/Ethernet)", flush=True)
        ts = [ip for ip in all_ips if ip.startswith("100.")]
        if ts and ts[0] != primary:
            print(f"     (or, if the phone has Tailscale: http://{ts[0]}:{port}/)", flush=True)
        print(f"  local (this PC only): {local_url}", flush=True)
    else:
        print(f"sysmap: serving the map at {local_url}  (Ctrl+C to stop)", flush=True)

    if do_open:
        try:
            webbrowser.open(local_url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nsysmap: stopped.")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
