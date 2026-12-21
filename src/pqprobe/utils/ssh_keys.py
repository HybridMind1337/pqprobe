from __future__ import annotations

import base64
from dataclasses import dataclass

from pqprobe.utils.binary import BufferReader, DecodeError


@dataclass(frozen=True, slots=True)
class ParsedSSHKey:
    key_type: str
    algorithm: str
    bits: int | None
    comment: str = ""


_ECDSA_BITS: dict[str, int] = {
    "ecdsa-sha2-nistp256": 256,
    "ecdsa-sha2-nistp384": 384,
    "ecdsa-sha2-nistp521": 521,
    "sk-ecdsa-sha2-nistp256@openssh.com": 256,
}


def parse_openssh_pubkey(line: str) -> ParsedSSHKey | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    parts = stripped.split(None, 2)
    if len(parts) < 2:
        return None

    # Handle authorized_keys options prefix (e.g. command="...",no-pty ssh-ed25519 AAAA...)
    if not _looks_like_key_type(parts[0]):
        tokens = stripped.split()
        for idx, tok in enumerate(tokens):
            if _looks_like_key_type(tok) and idx + 1 < len(tokens):
                key_type = tok
                blob_b64 = tokens[idx + 1]
                comment = " ".join(tokens[idx + 2 :])
                return _decode_pubkey_blob(key_type, blob_b64, comment)
        return None

    key_type = parts[0]
    blob_b64 = parts[1]
    comment = parts[2] if len(parts) > 2 else ""
    return _decode_pubkey_blob(key_type, blob_b64, comment)


def _looks_like_key_type(token: str) -> bool:
    return token.startswith(("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"))


def _decode_pubkey_blob(key_type: str, blob_b64: str, comment: str) -> ParsedSSHKey | None:
    try:
        blob = base64.b64decode(blob_b64, validate=True)
    except ValueError:
        return None

    bits: int | None = None
    if key_type == "ssh-rsa":
        bits = _extract_ssh_rsa_bits(blob)
        alg = "RSA"
    elif key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        bits = 256
        alg = "Ed25519"
    elif key_type in _ECDSA_BITS:
        bits = _ECDSA_BITS[key_type]
        alg = f"ECDSA-P{bits}"
    elif key_type == "ssh-dss":
        bits = 1024
        alg = "DSA"
    else:
        alg = key_type

    return ParsedSSHKey(key_type=key_type, algorithm=alg, bits=bits, comment=comment)


def _extract_ssh_rsa_bits(blob: bytes) -> int | None:
    try:
        reader = BufferReader(blob)
        _key_alg = reader.read_vec32()
        _exponent = reader.read_vec32()
        modulus_bytes = reader.read_vec32()
        modulus = int.from_bytes(modulus_bytes, "big", signed=False)
        return modulus.bit_length() or None
    except DecodeError:
        return None


def peek_pem_label(first_chunk: str) -> str | None:
    for line in first_chunk.splitlines()[:5]:
        s = line.strip()
        if s.startswith("-----BEGIN ") and s.endswith("-----"):
            return s[len("-----BEGIN ") : -len("-----")].strip()
    return None
