from __future__ import annotations

import struct


class DecodeError(ValueError):
    """Raised when a binary protocol frame is truncated or malformed."""


class BufferReader:
    """Zero-copy cursor over big-endian binary protocol frames."""

    __slots__ = ("_view", "_pos", "_end")

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self._view = memoryview(data)
        self._pos = 0
        self._end = len(self._view)

    @property
    def remaining(self) -> int:
        return self._end - self._pos

    @property
    def offset(self) -> int:
        return self._pos

    def read_bytes(self, length: int) -> bytes:
        if length < 0 or self._pos + length > self._end:
            raise DecodeError(f"truncated read: need {length}, have {self.remaining}")
        chunk = self._view[self._pos : self._pos + length].tobytes()
        self._pos += length
        return chunk

    def skip(self, length: int) -> None:
        if length < 0 or self._pos + length > self._end:
            raise DecodeError(f"truncated skip: need {length}, have {self.remaining}")
        self._pos += length

    def read_u8(self) -> int:
        if self._pos + 1 > self._end:
            raise DecodeError("truncated u8")
        val = self._view[self._pos]
        self._pos += 1
        return val

    def read_u16(self) -> int:
        return struct.unpack("!H", self.read_bytes(2))[0]

    def read_u24(self) -> int:
        b = self.read_bytes(3)
        return (b[0] << 16) | (b[1] << 8) | b[2]

    def read_u32(self) -> int:
        return struct.unpack("!I", self.read_bytes(4))[0]

    def read_vec8(self) -> bytes:
        return self.read_bytes(self.read_u8())

    def read_vec16(self) -> bytes:
        return self.read_bytes(self.read_u16())

    def read_vec32(self) -> bytes:
        return self.read_bytes(self.read_u32())

    def read_ssh_namelist(self) -> list[str]:
        raw = self.read_vec32()
        if not raw:
            return []
        return [item for item in raw.decode("ascii", errors="replace").split(",") if item]


def pack_u16(value: int) -> bytes:
    return struct.pack("!H", value)


def pack_u24(value: int) -> bytes:
    return bytes(((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF))


def pack_u32(value: int) -> bytes:
    return struct.pack("!I", value)


def pack_vec8(payload: bytes) -> bytes:
    return bytes((len(payload),)) + payload


def pack_vec16(payload: bytes) -> bytes:
    return pack_u16(len(payload)) + payload
