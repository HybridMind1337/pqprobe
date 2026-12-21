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
