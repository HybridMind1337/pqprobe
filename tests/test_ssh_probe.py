from __future__ import annotations

import socket
import threading
import unittest

from pqprobe.services.ssh_probe import probe_ssh
from pqprobe.utils.binary import pack_u32
from pqprobe.utils.network import TargetEndpoint


def _namelist(items: list[str]) -> bytes:
    raw = ",".join(items).encode("ascii")
    return pack_u32(len(raw)) + raw


def _make_ssh_kexinit_packet(
    kex: list[str],
    host_keys: list[str],
    ciphers: list[str],
    macs: list[str],
) -> bytes:
    payload = (
        b"\x14"  # SSH_MSG_KEXINIT
        + (b"\x00" * 16)
        + _namelist(kex)
        + _namelist(host_keys)
        + _namelist(ciphers)
        + _namelist(ciphers)
        + _namelist(macs)
        + _namelist(macs)
        + _namelist(["none"])
        + _namelist(["none"])
        + _namelist([])
        + _namelist([])
        + b"\x00"
        + pack_u32(0)
    )
    pad_len = 8 - ((len(payload) + 5) % 8)
    if pad_len < 4:
        pad_len += 8
    packet_len = 1 + len(payload) + pad_len
    return pack_u32(packet_len) + bytes((pad_len,)) + payload + (b"\x00" * pad_len)


def _run_mock_ssh(banner: bytes, packet: bytes):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    def serve() -> None:
        try:
            srv.settimeout(2.0)
            conn, _ = srv.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(1.0)
            conn.sendall(banner)
            try:
                conn.recv(256)
                conn.sendall(packet)
            except OSError:
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        return probe_ssh(TargetEndpoint(host="127.0.0.1", port=port, raw=f"127.0.0.1:{port}"), timeout=2.0)
    finally:
        srv.close()
        thread.join(timeout=2.0)


class SSHProbeTests(unittest.TestCase):
    def test_pqc_ready_openssh_10_server(self) -> None:
        pkt = _make_ssh_kexinit_packet(
            kex=["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
            host_keys=["ssh-ed25519", "rsa-sha2-512"],
            ciphers=["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
            macs=["hmac-sha2-512-etm@openssh.com"],
        )
        res = _run_mock_ssh(b"SSH-2.0-OpenSSH_10.0p1 Debian-1\r\n", pkt)
        self.assertIsNone(res.error)
        self.assertTrue(res.pqc_ready)
        self.assertEqual(res.score, 100)
        self.assertIn("mlkem768x25519-sha256", res.metadata["pqc_kex"])

    def test_legacy_ssh_server_flags_hndl_and_weak_kex(self) -> None:
        pkt = _make_ssh_kexinit_packet(
            kex=["curve25519-sha256", "diffie-hellman-group1-sha1"],
            host_keys=["ssh-rsa", "ssh-ed25519"],
            ciphers=["3des-cbc", "aes128-ctr"],
            macs=["hmac-sha1"],
        )
        res = _run_mock_ssh(b"SSH-2.0-OpenSSH_8.4p1\r\n", pkt)
        self.assertIsNone(res.error)
        self.assertFalse(res.pqc_ready)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("SSH-NO-PQC-KEX", rule_ids)
        self.assertIn("SSH-WEAK-KEX", rule_ids)
        self.assertIn("SSH-LEGACY-HOSTKEY", rule_ids)
        self.assertIn("SSH-WEAK-CIPHER", rule_ids)


if __name__ == "__main__":
    unittest.main()
