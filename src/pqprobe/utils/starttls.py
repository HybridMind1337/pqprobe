from __future__ import annotations

import socket
import struct

from pqprobe.utils.binary import DecodeError
from pqprobe.utils.network import recv_exact, recv_line

STARTTLS_DEFAULT_PORTS: dict[str, int] = {
    "smtp": 587,
    "imap": 143,
    "pop3": 110,
    "postgres": 5432,
}

_MAX_BANNER_LINES = 64


def _read_smtp_reply(sock: socket.socket) -> tuple[int, list[str]]:
    lines: list[str] = []
    code = 0
    for _ in range(_MAX_BANNER_LINES):
        raw = recv_line(sock, max_bytes=1024)
        if not raw:
            raise EOFError("SMTP connection closed during STARTTLS negotiation")
        line = raw.decode("ascii", errors="replace").strip()
        lines.append(line)
        if len(line) < 3 or not line[:3].isdigit():
            raise DecodeError(f"malformed SMTP response: {line!r}")
        code = int(line[:3])
        if len(line) == 3 or line[3] == " ":
            return code, lines
    raise DecodeError("SMTP multi-line response exceeded limit")


def _negotiate_smtp(sock: socket.socket) -> None:
    code, _ = _read_smtp_reply(sock)
    if code != 220:
        raise DecodeError(f"unexpected SMTP greeting code {code}")

    sock.sendall(b"EHLO pqprobe.local\r\n")
    code, lines = _read_smtp_reply(sock)
    if code != 250:
        raise DecodeError(f"SMTP EHLO rejected with code {code}")
    if not any("starttls" in ln.lower() for ln in lines):
        raise DecodeError("SMTP server did not advertise STARTTLS")

    sock.sendall(b"STARTTLS\r\n")
    code, _ = _read_smtp_reply(sock)
    if code != 220:
        raise DecodeError(f"SMTP STARTTLS rejected with code {code}")


def _negotiate_imap(sock: socket.socket) -> None:
    greeting = recv_line(sock, max_bytes=1024).decode("ascii", errors="replace").strip()
    if not greeting.upper().startswith("* OK"):
        raise DecodeError(f"unexpected IMAP greeting: {greeting!r}")

    sock.sendall(b"a001 STARTTLS\r\n")
    for _ in range(_MAX_BANNER_LINES):
        line = recv_line(sock, max_bytes=1024).decode("ascii", errors="replace").strip()
        if not line:
            raise EOFError("IMAP connection closed during STARTTLS")
        up = line.upper()
        if up.startswith("A001 OK"):
            return
        if up.startswith("A001 NO") or up.startswith("A001 BAD"):
            raise DecodeError(f"IMAP STARTTLS rejected: {line}")
    raise DecodeError("IMAP STARTTLS response exceeded line limit")


def _negotiate_pop3(sock: socket.socket) -> None:
    greeting = recv_line(sock, max_bytes=1024).decode("ascii", errors="replace").strip()
    if not greeting.upper().startswith("+OK"):
        raise DecodeError(f"unexpected POP3 greeting: {greeting!r}")

    sock.sendall(b"STLS\r\n")
    reply = recv_line(sock, max_bytes=1024).decode("ascii", errors="replace").strip()
    if not reply.upper().startswith("+OK"):
        raise DecodeError(f"POP3 STLS rejected: {reply!r}")


def _negotiate_postgres(sock: socket.socket) -> None:
    # PostgreSQL SSLRequest message: length=8, code=80877103 (0x04d2162f)
    sock.sendall(struct.pack("!II", 8, 80877103))
    reply = recv_exact(sock, 1, max_length=1)
    if reply != b"S":
        raise DecodeError("PostgreSQL server declined SSL/TLS upgrade")


def negotiate_starttls(sock: socket.socket, protocol: str) -> None:
    """Perform an explicit STARTTLS upgrade on an already-connected TCP socket."""
    proto = protocol.strip().lower()
    if proto == "smtp":
        _negotiate_smtp(sock)
    elif proto == "imap":
        _negotiate_imap(sock)
    elif proto == "pop3":
        _negotiate_pop3(sock)
    elif proto == "postgres":
        _negotiate_postgres(sock)
    else:
        raise ValueError(f"unsupported STARTTLS protocol: {protocol}")
