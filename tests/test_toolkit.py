from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
from pathlib import Path
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from eggy_toolkit import cli, macho, npk, packing, plist


def synthetic_macho(path: Path) -> None:
    section_command_size = 72 + 80
    data = bytearray(0x2000)
    struct.pack_into("<8I", data, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, section_command_size, 0, 0)
    struct.pack_into("<II", data, 32, 0x19, section_command_size)
    data[40:56] = b"__TEXT".ljust(16, b"\0")
    struct.pack_into("<QQQQ", data, 56, 0x100000000, 0x1000, 0, 0x1000)
    struct.pack_into("<IIIII", data, 88, 7, 5, 1, 0, 0)
    section = 32 + 72
    data[section:section + 16] = b"__text".ljust(16, b"\0")
    data[section + 16:section + 32] = b"__TEXT".ljust(16, b"\0")
    struct.pack_into("<QQI", data, section + 32, 0x100001000, 0x100, 0x1000)
    struct.pack_into("<IIIIIII", data, section + 64, 0, 0, 0, 0, 0, 0, 0)
    data[0x1000:0x1004] = b"\xc0\x03\x5f\xd6"
    path.write_bytes(data)


class ToolkitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_macho_injection_is_append_only(self) -> None:
        client = self.root / "client"
        output = self.root / "patched"
        dylib = self.root / "hook.dylib"
        synthetic_macho(client)
        dylib.write_bytes(b"synthetic dylib")
        expected = hashlib.sha256(dylib.read_bytes()).hexdigest()
        before = client.read_bytes()
        result = macho.inject_load_dylib(
            client,
            output,
            "@executable_path/Frameworks/hook.dylib",
            dylib_file=dylib,
            expected_dylib_sha256=expected,
        )
        after = output.read_bytes()
        parsed = macho.parse_macho(output)
        self.assertEqual(len(after), len(before))
        self.assertEqual(result["ncmds_before"], 1)
        self.assertEqual(result["ncmds_after"], 2)
        self.assertEqual(parsed["dependencies"], ["@executable_path/Frameworks/hook.dylib"])
        self.assertEqual(after[32:result["command_offset"]], before[32:result["command_offset"]])
        self.assertEqual(
            after[result["command_offset"] + result["command_size"] :],
            before[result["command_offset"] + result["command_size"] :],
        )
        with self.assertRaisesRegex(ValueError, "already exists"):
            macho.inject_load_dylib(output, self.root / "again", "@executable_path/Frameworks/hook.dylib")

    def test_macho_rejects_nonzero_padding(self) -> None:
        client = self.root / "client"
        synthetic_macho(client)
        parsed = macho.parse_macho(client)
        original = client.read_bytes()
        client.write_bytes(
            original[: parsed["load_commands_end"]]
            + b"X"
            + original[parsed["load_commands_end"] + 1 :]
        )
        with self.assertRaisesRegex(ValueError, "not zero-filled"):
            macho.inject_load_dylib(
                client,
                self.root / "patched",
                "@executable_path/Frameworks/hook.dylib",
            )

    def test_macho_rejects_wrong_hash(self) -> None:
        client = self.root / "client"
        dylib = self.root / "hook.dylib"
        synthetic_macho(client)
        dylib.write_bytes(b"synthetic dylib")
        with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
            macho.inject_load_dylib(
                client,
                self.root / "patched",
                "@executable_path/Frameworks/hook.dylib",
                dylib_file=dylib,
                expected_dylib_sha256="00" * 32,
            )

    def test_strict_ipa_round_trip(self) -> None:
        source = self.root / "source.ipa"
        output = self.root / "output.ipa"
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Payload/client.app/Info.plist", b"old plist")
            archive.writestr("Payload/client.app/client", b"old client" * 23)
            archive.writestr("Payload/client.app/Resources/unchanged.bin", bytes(range(256)) * 5)
        replacement = self.root / "Info.plist"
        replacement.write_bytes(b"new plist")
        addition = self.root / "hook.dylib"
        addition.write_bytes(b"synthetic dylib")
        replacements = {"Payload/client.app/Info.plist": replacement}
        additions = {"Payload/client.app/Frameworks/hook.dylib": addition}
        result = packing.pack_ipa(source, output, replacements=replacements, additions=additions)
        self.assertEqual(result["entries"], 4)
        self.assertEqual(result["crc_entries"], 4)
        self.assertEqual(result["unchanged_byte_identical"], 2)
        self.assertEqual(result["replacements_verified"], 1)
        self.assertEqual(result["additions_verified"], 1)
        verified = packing.verify_ipa(output, source=source, replacements=replacements, additions=additions)
        self.assertEqual(verified["sha256"], result["output_sha256"])
        with zipfile.ZipFile(output) as archive:
            self.assertTrue(all(info.compress_type == zipfile.ZIP_STORED for info in archive.infolist()))
            self.assertTrue(
                all(info.create_version == 20 and info.extract_version == 20 for info in archive.infolist())
            )
            self.assertTrue(all(not info.extra and not info.flag_bits & 0x08 for info in archive.infolist()))

    def test_packing_rejects_duplicate_entries(self) -> None:
        source = self.root / "duplicate.ipa"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("a.txt", b"one")
            archive.writestr("a.txt", b"two")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            packing.verify_ipa(source)

    def test_plist_single_key_change(self) -> None:
        original = self.root / "Info.plist"
        patched = self.root / "Patched.plist"
        original_data = {
            "CFBundleIdentifier": "com.example.app",
            "CFBundleShortVersionString": "1.0.0",
            "UIFileSharingEnabled": True,
        }
        original.write_bytes(plistlib.dumps(original_data))
        result = plist.set_plist_key(
            original,
            patched,
            "CADisableMinimumFrameDurationOnPhone",
            True,
            expected_bundle="com.example.app",
            expected_version="1.0.0",
        )
        self.assertFalse(result["existed"])
        verified = plist.verify_single_key_change(
            original,
            patched,
            "CADisableMinimumFrameDurationOnPhone",
            True,
        )
        self.assertTrue(verified["only_requested_key_changed"])
        patched.write_bytes(
            plistlib.dumps(
                {
                    **original_data,
                    "CADisableMinimumFrameDurationOnPhone": True,
                    "Extra": "not allowed",
                }
            )
        )
        with self.assertRaisesRegex(ValueError, "beyond"):
            plist.verify_single_key_change(
                original,
                patched,
                "CADisableMinimumFrameDurationOnPhone",
                True,
            )

    def test_npk_header_and_hash_list(self) -> None:
        container = self.root / "script.npk"
        first = b"block-one"
        payload = first + b"x" * (65536 - len(first)) + b"block-two"
        count = 2
        index_offset = 24 + count * 28
        data = bytearray(index_offset)
        struct.pack_into("<4sIIIII", data, 0, b"NXPK", count, 0, 3, 0, index_offset)
        container.write_bytes(data + payload)
        complete = container.read_bytes()
        hash_list = self.root / "script.npk_hash_list"
        expected = b"".join(
            hashlib.md5(complete[offset:offset + 65536]).hexdigest().encode("ascii")
            for offset in range(0, len(complete), 65536)
        )
        hash_list.write_bytes(expected)
        inspected = npk.inspect_npk(container, expected_count=2)
        self.assertEqual(inspected["mode"], 3)
        self.assertEqual(inspected["entries"], 2)
        self.assertEqual(npk.verify_block_hashes(container, hash_list)["blocks"], 2)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(cli.main(["--json", "inspect-npk", str(container), "--expected-count", "2"]), 0)
        self.assertIn('"entries": 2', output.getvalue())
        hash_list.write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            npk.verify_block_hashes(container, hash_list)


if __name__ == "__main__":
    unittest.main()
