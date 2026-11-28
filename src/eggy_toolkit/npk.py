from __future__ import annotations

import hashlib
from pathlib import Path
import struct
from typing import Any

NXPK_MAGIC = b"NXPK"
HEADER_SIZE = 24
DEFAULT_BLOCK_SIZE = 65536


def inspect_npk(path: Path, *, expected_count: int | None = None) -> dict[str, Any]:
    size = path.stat().st_size
    with path.open("rb") as stream:
        header = stream.read(HEADER_SIZE)
    if len(header) != HEADER_SIZE:
        raise ValueError("truncated NXPK header")
    magic, count, field8, mode, field16, index_offset = struct.unpack("<4sIIIII", header)
    if magic != NXPK_MAGIC:
        raise ValueError("not an NXPK container")
    if mode not in {0, 1, 2, 3}:
        raise ValueError(f"unsupported NXPK mode: {mode}")
    if expected_count is not None and count != expected_count:
        raise ValueError(f"unexpected NXPK entry count: {count}")
    index_bytes = count * 28
    if index_offset < HEADER_SIZE or index_offset + index_bytes > size:
        raise ValueError("NXPK index lies outside the file")
    return {
        "path": str(path.resolve()),
        "size": size,
        "magic": magic.decode("ascii"),
        "field8": field8,
        "mode": mode,
        "field16": field16,
        "entries": count,
        "index_offset": index_offset,
        "index_bytes": index_bytes,
        "sha256": _sha256(path),
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_block_hashes(
    npk: Path,
    hash_list: Path,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> dict[str, Any]:
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    expected_parts: list[bytes] = []
    with npk.open("rb") as stream:
        while chunk := stream.read(block_size):
            expected_parts.append(hashlib.md5(chunk).hexdigest().encode("ascii"))
    expected = b"".join(expected_parts)
    actual = hash_list.read_bytes()
    if actual != expected:
        raise ValueError("NPK block hash list mismatch")
    return {
        "ok": True,
        "npk": str(npk.resolve()),
        "hash_list": str(hash_list.resolve()),
        "block_size": block_size,
        "blocks": len(expected_parts),
        "algorithm": "md5-hex",
        "npk_sha256": _sha256(npk),
        "hash_list_sha256": _sha256(hash_list),
    }
