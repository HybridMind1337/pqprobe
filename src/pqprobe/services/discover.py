from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from pqprobe.utils.fs import iter_files_safe, read_text_bounded, resolve_under_root

_TLS_PORTS = {443, 8443, 9443, 465, 993, 995, 636, 853}
_SSH_PORTS = {22, 2222}

_SERVER_NAME_RE = re.compile(r"\bserver_name\s+([^;]+);", re.IGNORECASE)
_LISTEN_RE = re.compile(r"\blisten\s+([^\s;]+)(?:\s+([^;]*))?;", re.IGNORECASE)
_SSH_PORT_RE = re.compile(r"^\s*Port\s+(\d+)\b", re.IGNORECASE | re.MULTILINE)
_SSH_HOSTNAME_RE = re.compile(r"^\s*HostName\s+(\S+)", re.IGNORECASE | re.MULTILINE)


@dataclass(slots=True)
class DiscoveryResult:
    tls_targets: list[str] = field(default_factory=list)
    ssh_targets: list[str] = field(default_factory=list)
    listening_ports: list[tuple[str, int]] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "tls_targets": self.tls_targets,
            "ssh_targets": self.ssh_targets,
            "listening_ports": [f"{ip}:{port}" for ip, port in self.listening_ports],
            "sources": self.sources,
        }


def _decode_proc_ipv4(hex_ip: str) -> str:
    raw = bytes.fromhex(hex_ip)
    return str(ipaddress.IPv4Address(raw[::-1]))


def _decode_proc_ipv6(hex_ip: str) -> str:
    raw = bytes.fromhex(hex_ip)
    # Linux /proc/net/tcp6 stores four 32-bit little-endian words
    fixed = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
    return str(ipaddress.IPv6Address(fixed))


def parse_proc_net_tcp(text: str, ipv6: bool = False) -> list[tuple[str, int]]:
    """Parse Linux /proc/net/tcp or tcp6 and return (ip, port) for LISTEN sockets."""
    found: list[tuple[str, int]] = []
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 4 or cols[3] != "0A":  # 0A == TCP_LISTEN
            continue
        local_hex = cols[1]
        if ":" not in local_hex:
            continue
        ip_hex, port_hex = local_hex.split(":", 1)
        try:
            port = int(port_hex, 16)
            ip = _decode_proc_ipv6(ip_hex) if ipv6 else _decode_proc_ipv4(ip_hex)
        except ValueError:
            continue
        if port > 0:
            found.append((ip, port))
    return found


def _probe_host_for_ip(ip: str) -> str:
    if ip in ("0.0.0.0", "127.0.0.1"):
        return "127.0.0.1"
    if ip in ("::", "::1"):
        return "[::1]"
    return f"[{ip}]" if ":" in ip else ip


def discover_linux_targets(
    root: Path = Path("/"),
    include_ssh_client_config: bool = True,
) -> DiscoveryResult:
    """Auto-discover local TLS and SSH endpoints from /proc/net/tcp, Nginx, and SSH configs."""
    resolved_root = root.resolve()
    result = DiscoveryResult()
    tls_seen: set[str] = set()
    ssh_seen: set[str] = set()
    custom_ssh_ports = set(_SSH_PORTS)

    def add_tls(target: str) -> None:
        if target not in tls_seen:
            tls_seen.add(target)
            result.tls_targets.append(target)

    def add_ssh(target: str) -> None:
        if target not in ssh_seen:
            ssh_seen.add(target)
            result.ssh_targets.append(target)

    # 1. Inspect sshd_config for custom SSH listening ports
    sshd_cfg = resolve_under_root(resolved_root, "/etc/ssh/sshd_config")
    sshd_text = read_text_bounded(sshd_cfg) if sshd_cfg.is_file() else None
    if sshd_text:
        result.sources.append("/etc/ssh/sshd_config")
        for m in _SSH_PORT_RE.finditer(sshd_text):
            port = int(m.group(1))
            if 1 <= port <= 65535:
                custom_ssh_ports.add(port)

    # 2. Parse Linux /proc/net/tcp and /proc/net/tcp6
    for rel, is_v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        proc_file = resolve_under_root(resolved_root, rel)
        text = read_text_bounded(proc_file, max_bytes=256 * 1024) if proc_file.is_file() else None
        if not text:
            continue
        result.sources.append(rel)
        for ip, port in parse_proc_net_tcp(text, ipv6=is_v6):
            result.listening_ports.append((ip, port))
            host_tok = _probe_host_for_ip(ip)
            if port in _TLS_PORTS:
                add_tls(f"{host_tok}:{port}")
            elif port in custom_ssh_ports:
                add_ssh(f"{host_tok}:{port}")

    # 3. Discover TLS hostnames from Nginx server blocks
    nginx_files: list[Path] = []
    main_ng = resolve_under_root(resolved_root, "/etc/nginx/nginx.conf")
    if main_ng.is_file():
        nginx_files.append(main_ng)
    for rel_dir in ("/etc/nginx/conf.d", "/etc/nginx/sites-enabled"):
        nginx_files.extend(iter_files_safe(resolve_under_root(resolved_root, rel_dir), max_files=100))

    for cfg in nginx_files:
        text = read_text_bounded(cfg)
        if not text:
            continue
        cleaned = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        if "ssl" not in cleaned.lower():
            continue
        tls_port = 443
        for lm in _LISTEN_RE.finditer(cleaned):
            if "ssl" in (lm.group(2) or "").lower():
                port_part = lm.group(1).rsplit(":", 1)[-1]
                if port_part.isdigit():
                    tls_port = int(port_part)
                    break
        for sm in _SERVER_NAME_RE.finditer(cleaned):
            for token in sm.group(1).split():
                name = token.strip().strip('"').strip("'")
                if not name or name in ("_", "localhost") or "*" in name or name.startswith("~"):
                    continue
                add_tls(f"{name}:{tls_port}")
        if "/etc/nginx" not in result.sources:
            result.sources.append("/etc/nginx")

    # 4. Discover SSH endpoints from /etc/ssh/ssh_config or user ~/.ssh/config
    if include_ssh_client_config:
        ssh_client_files = [resolve_under_root(resolved_root, "/etc/ssh/ssh_config")]
        if resolved_root == Path("/").resolve():
            ssh_client_files.append(Path.home() / ".ssh" / "config")
        for cfg in ssh_client_files:
            text = read_text_bounded(cfg) if cfg.is_file() else None
            if not text:
                continue
            result.sources.append(str(cfg))
            for hm in _SSH_HOSTNAME_RE.finditer(text):
                host = hm.group(1).strip()
                if host and "%" not in host and "*" not in host:
                    add_ssh(host)

    return result
