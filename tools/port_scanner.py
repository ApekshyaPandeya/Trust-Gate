"""Open port scanning and service/version detection (Nmap + Python socket fallback)."""

from __future__ import annotations

import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from typing import Any

COMMON_PORTS: tuple[tuple[int, str], ...] = (
    (21, "ftp"),
    (22, "ssh"),
    (25, "smtp"),
    (53, "domain"),
    (80, "http"),
    (110, "pop3"),
    (143, "imap"),
    (443, "https"),
    (445, "microsoft-ds"),
    (3306, "mysql"),
    (5432, "postgresql"),
    (8080, "http-proxy"),
    (8443, "https-alt"),
)


def _probe_tcp_port(host: str, port: int, default_service: str, timeout: float = 1.2) -> dict[str, Any] | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(0.8)
            banner = ""
            try:
                if port in (80, 8080):
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode("ascii", "ignore") + b"\r\n\r\n")
                raw = sock.recv(256)
                banner = raw.decode("utf-8", errors="ignore").splitlines()[0].strip()[:100] if raw else ""
            except OSError:
                banner = ""
            return {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": default_service,
                "version": banner or "Detected via TCP connect",
            }
    except OSError:
        return None


def _run_nmap(host: str) -> list[dict[str, Any]] | None:
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return None
    ports_arg = ",".join(str(p) for p, _ in COMMON_PORTS)
    try:
        proc = subprocess.run(
            [nmap_bin, "-sV", "-Pn", "-T4", "-p", ports_arg, "-oX", "-", host],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        root = ET.fromstring(proc.stdout)
        results: list[dict[str, Any]] = []
        for port_el in root.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            service_el = port_el.find("service")
            svc_name = service_el.attrib.get("name", "unknown") if service_el is not None else "unknown"
            product = service_el.attrib.get("product", "") if service_el is not None else ""
            ver = service_el.attrib.get("version", "") if service_el is not None else ""
            version_str = " ".join(x for x in (product, ver) if x).strip() or "Detected by Nmap"
            results.append({
                "port": int(port_el.attrib["portid"]),
                "protocol": port_el.attrib.get("protocol", "tcp"),
                "state": "open",
                "service": svc_name,
                "version": version_str,
            })
        return sorted(results, key=lambda x: x["port"])
    except (OSError, subprocess.SubprocessError, ET.ParseError):
        return None


def scan_open_ports(host: str, timeout: float = 1.2) -> dict[str, Any]:
    """Scan common ports and service versions via Nmap (if installed) or TCP socket probe."""
    nmap_ports = _run_nmap(host)
    if nmap_ports is not None:
        return {
            "host": host,
            "engine": "nmap",
            "status": "ok",
            "open_count": len(nmap_ports),
            "ports": nmap_ports,
        }

    open_ports: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_probe_tcp_port, host, port, svc, timeout) for port, svc in COMMON_PORTS]
        for fut in futures:
            res = fut.result()
            if res is not None:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x["port"])
    return {
        "host": host,
        "engine": "python-socket",
        "status": "ok",
        "open_count": len(open_ports),
        "ports": open_ports,
    }
