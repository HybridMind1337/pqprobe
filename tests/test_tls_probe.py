from __future__ import annotations

import socket
import threading
import unittest

from pqprobe.services.tls_probe import (
    HRR_RANDOM,
    build_client_hello,
    parse_server_hello,
    probe_tls,
)
from pqprobe.utils.binary import pack_u16, pack_u24, pack_vec8, pack_vec16
from pqprobe.utils.network import TargetEndpoint


def _make_server_hello_record(
    cipher_suite: int = 0x1302,
    tls_version: int = 0x0304,
    group_id: int | None = 0x11EC,
    is_hrr: bool = False,
) -> bytes:
    srv_random = HRR_RANDOM if is_hrr else (b"\x42" * 32)
    exts = bytearray()
    if tls_version == 0x0304:
        exts.extend(pack_u16(0x002B) + pack_vec16(pack_u16(0x0304)))
    if group_id is not None:
        if is_hrr:
            exts.extend(pack_u16(0x0033) + pack_vec16(pack_u16(group_id)))
        else:
            exts.extend(pack_u16(0x0033) + pack_vec16(pack_u16(group_id) + pack_vec16(b"\x01" * 32)))

    body = (
        pack_u16(0x0303)
        + srv_random
        + pack_vec8(b"\xaa" * 32)
        + pack_u16(cipher_suite)
        + b"\x00"
        + pack_vec16(bytes(exts))
    )
    hs = b"\x02" + pack_u24(len(body)) + body
    return b"\x16" + pack_u16(0x0303) + pack_vec16(hs)


class TLSProbeTests(unittest.TestCase):
    def test_build_client_hello_contains_pqc_group_and_sni(self) -> None:
        pkt = build_client_hello(
            server_name="pqc.example.com",
            groups=(0x11EC, 0x001D),
            key_shares=((0x001D, b"\x09" + b"\x00" * 31),),
        )
        self.assertEqual(pkt[0], 22)
        self.assertIn(b"pqc.example.com", pkt)
        self.assertIn(b"\x11\xec", pkt)

    def test_parse_server_hello_and_hrr(self) -> None:
        rec = _make_server_hello_record(cipher_suite=0x1302, group_id=0x11EC, is_hrr=False)
        sh = parse_server_hello(rec[9:])
        self.assertEqual(sh.tls_version, 0x0304)
        self.assertEqual(sh.cipher_suite, 0x1302)
        self.assertEqual(sh.selected_group, 0x11EC)
        self.assertFalse(sh.is_hrr)

        hrr_rec = _make_server_hello_record(cipher_suite=0x1302, group_id=0x11EB, is_hrr=True)
        hrr = parse_server_hello(hrr_rec[9:])
        self.assertTrue(hrr.is_hrr)
        self.assertEqual(hrr.selected_group, 0x11EB)

    def test_probe_tls_against_mock_pqc_server(self) -> None:
        response = _make_server_hello_record(cipher_suite=0x1302, group_id=0x11EC)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            for _ in range(2):
                try:
                    srv.settimeout(2.0)
                    conn, _ = srv.accept()
                except OSError:
                    break
                with conn:
                    conn.settimeout(1.0)
                    try:
                        conn.recv(4096)
                        conn.sendall(response)
                    except OSError:
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            res = probe_tls(TargetEndpoint(host="127.0.0.1", port=port, raw=f"127.0.0.1:{port}"), timeout=2.0)
        finally:
            srv.close()
            thread.join(timeout=2.0)

        self.assertIsNone(res.error)
        self.assertTrue(res.pqc_ready)
        self.assertEqual(res.score, 100)
        self.assertEqual(res.metadata["key_exchange"], "X25519MLKEM768")

    def test_probe_tls_against_classical_server_flags_hndl(self) -> None:
        classical_sh = _make_server_hello_record(cipher_suite=0x1301, group_id=0x001D)
        alert_record = b"\x15\x03\x03\x00\x02\x02\x28"  # fatal handshake_failure for PQC-only HRR

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            replies = [classical_sh, alert_record, b""]
            for reply in replies:
                try:
                    srv.settimeout(2.0)
                    conn, _ = srv.accept()
                except OSError:
                    break
                with conn:
                    conn.settimeout(1.0)
                    try:
                        conn.recv(4096)
                        if reply:
                            conn.sendall(reply)
                    except OSError:
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            res = probe_tls(TargetEndpoint(host="127.0.0.1", port=port, raw=f"127.0.0.1:{port}"), timeout=2.0)
        finally:
            srv.close()
            thread.join(timeout=2.0)

        self.assertIsNone(res.error)
        self.assertFalse(res.pqc_ready)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("TLS-NO-PQC-KEX", rule_ids)
        self.assertIn("TLS-SYM-128", rule_ids)

    def test_probe_tls_falls_back_when_peer_drops_large_pqc_clienthello(self) -> None:
        classical_sh = _make_server_hello_record(cipher_suite=0x1302, group_id=0x001D)

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            # First connection simulates middlebox closing socket on large PQC ClientHello;
            # second connection replies with classical ServerHello.
            for idx in range(3):
                try:
                    srv.settimeout(2.0)
                    conn, _ = srv.accept()
                except OSError:
                    break
                with conn:
                    conn.settimeout(1.0)
                    try:
                        conn.recv(4096)
                        if idx == 1:
                            conn.sendall(classical_sh)
                    except OSError:
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            res = probe_tls(TargetEndpoint(host="127.0.0.1", port=port, raw=f"127.0.0.1:{port}"), timeout=2.0)
        finally:
            srv.close()
            thread.join(timeout=2.0)

        self.assertIsNone(res.error)
        self.assertTrue(res.metadata.get("pqc_clienthello_intolerant"))
        self.assertIn("TLS-NO-PQC-KEX", {f.rule_id for f in res.findings})


if __name__ == "__main__":
    unittest.main()
