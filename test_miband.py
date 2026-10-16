"""Offline checks use synthetic keys; no phone or band is required."""
import asyncio
from contextlib import nullcontext, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from extract_auth import read_device_rows, select_band
from miband_notify import BandProtocol, READ, WRITE, command, derive_keys, fields, notification, load_targets, main


class TargetSelectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="miband-", dir=Path(__file__).parent)
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.first = self.folder / "first.json"
        self.second = self.folder / "second.json"
        self.configs = [
            {"name": "First", "mac": "AA:BB:CC:DD:EE:01", "auth_key": "01" * 16, "adb_serial": "phone-1"},
            {"name": "Second", "mac": "AA:BB:CC:DD:EE:02", "auth_key": "02" * 16, "adb_serial": "phone-2"},
        ]
        for path, config in zip((self.first, self.second), self.configs):
            path.write_text(json.dumps(config), encoding="utf-8")
        self.registry = self.folder / "bands.json"
        self.registry.write_text(json.dumps({"bands": {"one": "first.json", "two": "second.json"}}), encoding="utf-8")

    def test_registry_paths_resolve_relative_to_registry(self):
        targets = load_targets(band_names=["two", "one"], registry_path=self.registry)
        self.assertEqual([target[1] for target in targets], [self.second.resolve(), self.first.resolve()])
        self.assertEqual([target[2]["auth_key"] for target in targets], ["02" * 16, "01" * 16])

    def test_existing_default_and_single_config_still_work(self):
        with patch("miband_notify.DEFAULT_CONFIG", self.first):
            self.assertEqual(load_targets()[0][2], self.configs[0])
        self.assertEqual(load_targets([self.second])[0][2], self.configs[1])

    def test_alias_and_same_file_send_only_once(self):
        targets = load_targets([self.first, self.first], ["one"], self.registry)
        self.assertEqual(len(targets), 1)

    def test_conflicting_files_for_same_mac_are_rejected(self):
        duplicate = dict(self.configs[1], mac=self.configs[0]["mac"].lower())
        self.second.write_text(json.dumps(duplicate), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "same band"):
            load_targets([self.first, self.second])

    def test_invalid_second_config_prevents_all_device_actions(self):
        self.second.write_text(json.dumps(dict(self.configs[1], auth_key="secret-invalid-key")), encoding="utf-8")
        with patch("miband_notify.pause_fitness") as pause, patch("miband_notify.run", new_callable=AsyncMock) as run:
            output = io.StringIO()
            with redirect_stderr(output):
                result = main(["Hello", "--config", str(self.first), "--config", str(self.second)])
            self.assertEqual(result, 1)
            pause.assert_not_called()
            run.assert_not_called()
            self.assertNotIn("secret-invalid-key", output.getvalue())

    def test_batch_isolates_keys_and_phones_and_continues_on_failure(self):
        with patch("miband_notify.pause_fitness", return_value=nullcontext()) as pause:
            with patch("miband_notify.run", new_callable=AsyncMock) as run:
                run.side_effect = [RuntimeError("Band offline"), None]
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    result = main(["Hello", "--config", str(self.first), "--config", str(self.second), "--pause-mi-fitness"])
                self.assertEqual(result, 1)
                self.assertEqual([call.args[1]["auth_key"] for call in run.await_args_list], ["01" * 16, "02" * 16])
                self.assertEqual([call.args[3] for call in pause.call_args_list], ["phone-1", "phone-2"])

    def test_explicit_serial_overrides_config_phone(self):
        with patch("miband_notify.pause_fitness", return_value=nullcontext()) as pause:
            with patch("miband_notify.run", new_callable=AsyncMock):
                with redirect_stdout(io.StringIO()):
                    result = main(["Hello", "--band", "two", "--registry", str(self.registry), "--serial", "override"])
                self.assertEqual(result, 0)
                self.assertEqual(pause.call_args.args[3], "override")

    def test_unknown_alias_does_not_fall_back_to_default(self):
        with self.assertRaisesRegex(ValueError, "Unknown band"):
            load_targets(band_names=["typo"], registry_path=self.registry)

    def test_listing_does_not_contact_devices_or_show_keys(self):
        with patch("miband_notify.pause_fitness") as pause:
            output = io.StringIO()
            with redirect_stdout(output):
                result = main(["--list-bands", "--registry", str(self.registry)])
            self.assertEqual(result, 0)
            self.assertIn("one\t", output.getvalue())
            self.assertIn("two\t", output.getvalue())
            self.assertNotIn("01" * 16, output.getvalue())
            pause.assert_not_called()


class CryptoAndWireTests(unittest.TestCase):
    def test_key_schedule_matches_independent_hkdf(self):
        secret, phone, watch = bytes(range(16)), bytes(range(16, 32)), bytes(range(32, 48))
        material = HKDF(algorithm=hashes.SHA256(), length=64,
                        salt=phone + watch, info=b"miwear-auth").derive(secret)
        rx, tx, rx_nonce, tx_nonce = derive_keys(secret, phone, watch)
        self.assertEqual(rx + tx + rx_nonce + tx_nonce, material[:40])

    def test_command_zero_subtype_is_present(self):
        self.assertEqual(command(7, 0), bytes.fromhex("08071000"))

    def test_unicode_notification_and_nested_fields(self):
        message = fields(notification("測試", "你好 🌟", notification_id=123))
        self.assertEqual((message[1], message[2]), (7, 0))
        inner = fields(fields(fields(message[9])[3])[1])
        self.assertEqual(inner[3].decode(), "測試")
        self.assertEqual(inner[5].decode(), "你好 🌟")
        self.assertEqual(inner[7], 123)
        self.assertEqual(inner[4], b"")

    def test_malformed_protobuf_rejected(self):
        for bad in (b"\x08\x80", b"\x0a\x05x", b"\0", b"\x08" + b"\xff" * 10):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fields(bad)


class TransportTests(unittest.IsolatedAsyncioTestCase):
    def make_protocol(self):
        characteristic = SimpleNamespace(properties=["write"], max_write_without_response_size=244)
        client = SimpleNamespace(mtu_size=247,
                                 services=SimpleNamespace(get_characteristic=lambda _: characteristic))
        protocol = BandProtocol(client, timeout=0.1)
        protocol.authenticated = True
        protocol.tx_key = bytes(range(16))
        protocol.rx_key = bytes(range(16, 32))
        protocol.tx_nonce = b"send"
        protocol.rx_nonce = b"recv"
        return protocol

    async def test_single_packet_counter_and_ciphertext(self):
        protocol = self.make_protocol()
        captured = []

        async def write(uuid, packet):
            captured.append(packet)
            protocol.acks.put_nowait((3, 0, b""))

        protocol._write = write
        await protocol.send(command(7, 0))
        await protocol.send(command(7, 0))
        for counter, packet in enumerate(captured, 1):
            self.assertEqual(packet[:6], b"\0\0\2\1" + struct.pack("<H", counter))
            plain = AESCCM(protocol.tx_key, tag_length=4).decrypt(
                b"send" + bytes(4) + struct.pack("<I", counter), packet[6:], None)
            self.assertEqual(plain, command(7, 0))

    async def test_large_message_retransmission_and_decryption(self):
        protocol = self.make_protocol()
        chunks, counts, count = {}, {}, 0
        payload = notification("Long", "測試 " * 120, notification_id=1)

        async def write(uuid, packet):
            nonlocal count
            self.assertLessEqual(len(packet), 244)
            index = int.from_bytes(packet[:2], "little")
            if index == 0:
                self.assertEqual(packet[:4], b"\0\0\0\1")
                count = int.from_bytes(packet[4:6], "little")
                protocol.acks.put_nowait((1, 1, b""))
            else:
                chunks[index] = packet[2:]
                counts[index] = counts.get(index, 0) + 1
                if index == count and counts[index] == 1:
                    protocol.acks.put_nowait((1, 5, b"\x01\x00"))
                elif index == 1 and counts[index] == 2:
                    protocol.acks.put_nowait((1, 0, b""))

        protocol._write = write
        await protocol.send(payload)
        self.assertGreater(count, 1)
        self.assertEqual(counts[1], 2)
        assembled = b"".join(chunks[i] for i in range(1, count + 1))
        self.assertEqual(assembled[:2], b"\1\0")
        plaintext = AESCCM(protocol.tx_key, tag_length=4).decrypt(b"send" + bytes(4) + b"\1\0\0\0", assembled[2:], None)
        self.assertEqual(plaintext, payload)

    async def test_reject_nack(self):
        protocol = self.make_protocol()

        async def write(uuid, packet):
            protocol.acks.put_nowait((3, 2, b""))

        protocol._write = write
        with self.assertRaisesRegex(RuntimeError, "rejected"):
            await protocol.send(command(7, 0))

    async def test_incoming_fragments_out_of_order(self):
        protocol = self.make_protocol()
        written = []

        async def write(uuid, packet):
            written.append((uuid, packet))

        protocol._write = write
        ciphertext = AESCCM(protocol.rx_key, tag_length=4).encrypt(b"recv" + bytes(8), command(7, 0), None)
        await protocol._handle_packet(READ, b"\0\0\0\1\2\0")
        await protocol._handle_packet(READ, b"\2\0" + ciphertext[4:])
        await protocol._handle_packet(READ, b"\1\0" + ciphertext[:4])
        self.assertEqual(protocol.messages.get_nowait(), {1: 7, 2: 0})
        self.assertEqual(written, [(READ, b"\0\0\1\1"), (READ, b"\0\0\1\0")])

    async def test_tampered_ciphertext_fails_closed(self):
        protocol = self.make_protocol()
        protocol.worker = asyncio.create_task(protocol._read_packets())

        async def write(uuid, packet):
            pass

        protocol._write = write
        ciphertext = AESCCM(protocol.rx_key, tag_length=4).encrypt(b"recv" + bytes(8), command(7, 0), None)
        changed = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        protocol.packets.put_nowait((READ, b"\0\0\2\1" + changed))
        with self.assertRaisesRegex(RuntimeError, "receive failed"):
            await protocol._get(protocol.messages)
        await protocol.close()


class ExtractionTests(unittest.TestCase):
    def test_selects_one_of_two_bands_of_same_model_by_mac(self):
        rows = [{"model": "miwear.watch.m66gl", "name": f"Band {index}",
                 "detail": json.dumps({"mac": f"AA:BB:CC:DD:EE:0{index}", "encrypt_key": f"0{index}" * 16})}
                for index in (1, 2)]
        with self.assertRaisesRegex(RuntimeError, "--mac"):
            select_band(rows, "miwear.watch.m66gl", None)
        config = select_band(rows, "miwear.watch.m66gl", None, "aa:bb:cc:dd:ee:02")
        self.assertEqual(config["name"], "Band 2")
        self.assertEqual(config["auth_key"], "02" * 16)

    def test_extracts_committed_wal_row_and_filters_credentials(self):
        # The committed device row is still in WAL, not the main database.
        with tempfile.TemporaryDirectory(prefix="miband-", dir=Path(__file__).parent) as folder:
            path = Path(folder) / "device_db"
            connection = sqlite3.connect(path)
            try:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA wal_autocheckpoint=0")
                connection.execute("CREATE TABLE device(model TEXT, name TEXT, detail TEXT)")
                detail = {"encrypt_key": "01" * 16, "token": "02" * 16,
                          "mac": "AA:BB:CC:DD:EE:FF", "phone_id": "unrelated", "sn": "unrelated"}
                connection.execute("INSERT INTO device VALUES (?, ?, ?)",
                                   ("miwear.watch.m66gl", "Band 8", json.dumps(detail)))
                connection.commit()
                data = {"": path.read_bytes(), "-wal": Path(str(path) + "-wal").read_bytes()}
            finally:
                connection.close()

        class FakeAdb:
            def root(self, command, **kwargs):
                if command == "id":
                    return b"uid=0(root)"
                return data["-wal" if command.endswith("-wal") else ""]

        result = select_band(read_device_rows(FakeAdb(), "com.xiaomi.wearable"), "miwear.watch.m66gl", None)
        self.assertEqual(result["auth_key"], "01" * 16)
        self.assertEqual(result["key_source"], "encrypt_key")
        self.assertNotIn("phone_id", result)
        self.assertNotIn("sn", result)


if __name__ == "__main__":
    unittest.main()
