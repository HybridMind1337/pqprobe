from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass

_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


@dataclass(frozen=True, slots=True)
class TargetEndpoint:
    host: str
    port: int
    raw: str

    @property
    def label(self) -> str:
        if ":" in self.host:
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"


def parse_target(raw: str, default_port: int) -> TargetEndpoint:
    text = raw.strip()
    if not text:
        raise ValueError("empty target")
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]

    host: str
    port = default_port

    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket == -1:
            raise ValueError(f"invalid IPv6 target: {raw}")
        host = text[1:end_bracket]
        rest = text[end_bracket + 1 :]
        if rest.startswith(":"):
            port = _parse_port(rest[1:], raw)
        elif rest:
            raise ValueError(f"invalid IPv6 target: {raw}")
    elif text.count(":") == 1:
        host, port_s = text.rsplit(":", 1)
        port = _parse_port(port_s, raw)
    else:
        host = text

    _validate_host(host, raw)
    return TargetEndpoint(host=host, port=port, raw=raw.strip())


def expand_target(raw: str, default_port: int, max_hosts: int = 1024) -> list[TargetEndpoint]:
    """Parse a target or expand an IPv4/IPv6 CIDR subnet (optionally with :port) into endpoints."""
    text = raw.strip()
    if not text:
        raise ValueError("empty target")

    if "://" not in text and "/" in text:
        net_part = text
        port = default_port
        if text.startswith("["):
            end_bracket = text.find("]")
            if end_bracket != -1:
                net_part = text[1:end_bracket]
                rest = text[end_bracket + 1 :]
                if rest.startswith(":"):
                    port = _parse_port(rest[1:], raw)
                elif rest:
                    raise ValueError(f"invalid CIDR target: {raw}")
        else:
            # Handle IPv4 CIDR with optional :port, e.g. 10.0.0.0/24:2222
            slash_idx = text.rfind("/")
            after_slash = text[slash_idx + 1 :]
            if ":" in after_slash:
                prefix_s, port_s = after_slash.split(":", 1)
                net_part = f"{text[:slash_idx]}/{prefix_s}"
                port = _parse_port(port_s, raw)

        try:
            net = ipaddress.ip_network(net_part, strict=False)
        except ValueError:
            net = None

        if net is not None:
            if net.num_addresses == 1:
                addrs = [net.network_address]
            elif net.prefixlen == net.max_prefixlen - 1:
                addrs = list(net)
            else:
                host_count = max(0, net.num_addresses - 2)
                if host_count > max_hosts:
                    raise ValueError(
                        f"CIDR range '{raw}' expands to {host_count} hosts (max {max_hosts})"
                    )
                addrs = list(net.hosts())
            return [TargetEndpoint(host=str(ip), port=port, raw=raw.strip()) for ip in addrs]

    return [parse_target(raw, default_port=default_port)]


def _parse_port(port_str: str, raw: str) -> int:
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"invalid port in target '{raw}'") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range in target '{raw}'")
    return port


def _validate_host(host: str, raw: str) -> None:
    if not host:
        raise ValueError(f"missing host in target '{raw}'")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if not _HOST_RE.match(host):
        raise ValueError(f"invalid hostname in target '{raw}'")


def open_tcp(host: str, port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def recv_exact(sock: socket.socket, length: int, max_length: int = 131072) -> bytes:
    if length < 0 or length > max_length:
        raise ValueError(f"requested read size {length} exceeds bound {max_length}")
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise EOFError("connection closed before expected bytes arrived")
        buf.extend(chunk)
    return bytes(buf)


def recv_line(sock: socket.socket, max_bytes: int = 1024) -> bytes:
    buf = bytearray()
    while len(buf) < max_bytes:
        ch = sock.recv(1)
        if not ch:
            break
        buf.extend(ch)
        if ch == b"\n":
            break
    return bytes(buf)
