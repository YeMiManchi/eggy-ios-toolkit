from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from . import __version__, macho, npk, packing, plist


def _typed_value(raw: str, kind: str) -> Any:
    if kind == "bool":
        lowered = raw.lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
        raise ValueError("boolean value must be true or false")
    if kind == "int":
        return int(raw, 0)
    return raw


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eggy-toolkit",
        description="Offline iOS IPA research and strict verification toolkit.",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_macho = subparsers.add_parser("inspect-macho", help="inspect a 64-bit Mach-O")
    inspect_macho.add_argument("path", type=Path)

    inspect_npk = subparsers.add_parser("inspect-npk", help="inspect an NXPK header")
    inspect_npk.add_argument("path", type=Path)
    inspect_npk.add_argument("--expected-count", type=int)

    verify_hashes = subparsers.add_parser("verify-npk-hashes", help="verify MD5 block hashes")
    verify_hashes.add_argument("npk", type=Path)
    verify_hashes.add_argument("hash_list", type=Path)
    verify_hashes.add_argument("--block-size", type=int, default=npk.DEFAULT_BLOCK_SIZE)

    inject = subparsers.add_parser("inject-dylib", help="append one LC_LOAD_DYLIB command")
    inject.add_argument("client", type=Path)
    inject.add_argument("output", type=Path)
    inject.add_argument("--dylib-name", required=True)
    inject.add_argument("--dylib-file", type=Path)
    inject.add_argument("--expected-sha256")
    inject.add_argument("--force", action="store_true")

    pack = subparsers.add_parser("pack-ipa", help="repack an IPA using strict TrollStore ZIP settings")
    pack.add_argument("source", type=Path)
    pack.add_argument("output", type=Path)
    pack.add_argument("--replace", action="append", default=[], metavar="NAME=PATH")
    pack.add_argument("--add", action="append", default=[], metavar="NAME=PATH")
    pack.add_argument("--force", action="store_true")

    verify = subparsers.add_parser("verify-ipa", help="verify ZIP structure, CRC, and reference bytes")
    verify.add_argument("ipa", type=Path)
    verify.add_argument("--source", type=Path)
    verify.add_argument("--replace", action="append", default=[], metavar="NAME=PATH")
    verify.add_argument("--add", action="append", default=[], metavar="NAME=PATH")

    set_key = subparsers.add_parser("set-plist-key", help="set one plist key and write a new file")
    set_key.add_argument("source", type=Path)
    set_key.add_argument("output", type=Path)
    set_key.add_argument("key")
    set_key.add_argument("value")
    set_key.add_argument("--type", choices=("bool", "int", "string"), default="string")
    set_key.add_argument("--bundle")
    set_key.add_argument("--version")
    set_key.add_argument("--force", action="store_true")

    verify_key = subparsers.add_parser("verify-plist-change", help="verify a single-key plist change")
    verify_key.add_argument("original", type=Path)
    verify_key.add_argument("patched", type=Path)
    verify_key.add_argument("key")
    verify_key.add_argument("value")
    verify_key.add_argument("--type", choices=("bool", "int", "string"), default="string")
    return parser


def _dispatch(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "inspect-macho":
        return macho.parse_macho(args.path)
    if args.command == "inspect-npk":
        return npk.inspect_npk(args.path, expected_count=args.expected_count)
    if args.command == "verify-npk-hashes":
        return npk.verify_block_hashes(args.npk, args.hash_list, block_size=args.block_size)
    if args.command == "inject-dylib":
        return macho.inject_load_dylib(
            args.client,
            args.output,
            args.dylib_name,
            dylib_file=args.dylib_file,
            expected_dylib_sha256=args.expected_sha256,
            force=args.force,
        )
    if args.command == "pack-ipa":
        return packing.pack_ipa(
            args.source,
            args.output,
            replacements=packing.parse_mapping_pairs(args.replace),
            additions=packing.parse_mapping_pairs(args.add),
            force=args.force,
        )
    if args.command == "verify-ipa":
        return packing.verify_ipa(
            args.ipa,
            source=args.source,
            replacements=packing.parse_mapping_pairs(args.replace),
            additions=packing.parse_mapping_pairs(args.add),
        )
    if args.command == "set-plist-key":
        return plist.set_plist_key(
            args.source,
            args.output,
            args.key,
            _typed_value(args.value, args.type),
            expected_bundle=args.bundle,
            expected_version=args.version,
            force=args.force,
        )
    if args.command == "verify-plist-change":
        return plist.verify_single_key_change(
            args.original,
            args.patched,
            args.key,
            _typed_value(args.value, args.type),
        )
    raise ValueError(f"unsupported command: {args.command}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = _dispatch(args)
    except Exception as error:
        if args.json:
            print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=False))
        else:
            print(f"error: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"ok: {args.command}")
        if isinstance(result, dict):
            for key in ("path", "output", "entries", "crc", "sha256", "output_sha256", "key", "value"):
                if key in result:
                    print(f"{key}: {result[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
