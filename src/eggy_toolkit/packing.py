from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import tempfile
import zipfile
from typing import Any, Mapping

# The classic ZIP limit is 4 GiB; zipfile otherwise applies a conservative 2 GiB threshold.
zipfile.ZIP64_LIMIT = 0xFFFFFFFF
CHUNK_SIZE = 1024 * 1024
FIXED_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_name(name: str) -> None:
    if not name or name.startswith("/") or "\\" in name:
        raise ValueError(f"unsafe ZIP entry name: {name!r}")
    parts = name.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"unsafe ZIP entry path: {name!r}")
    if name.endswith("/"):
        raise ValueError("directory entries are not supported")


def _parse_pairs(values: list[str] | None) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for value in values or []:
        if "=" not in value:
            raise ValueError(f"expected NAME=PATH, got {value!r}")
        name, raw_path = value.split("=", 1)
        _validate_name(name)
        path = Path(raw_path)
        if not path.is_file():
            raise ValueError(f"file does not exist: {path}")
        if name in result:
            raise ValueError(f"duplicate mapping: {name}")
        result[name] = path
    return result


def _entry_names(archive: zipfile.ZipFile) -> list[str]:
    names = [info.filename for info in archive.infolist()]
    if len(names) != len(set(names)):
        raise ValueError("duplicate ZIP entries")
    for name in names:
        _validate_name(name)
    return names


def _stream_equal(left: Any, right: Any) -> bool:
    while True:
        left_chunk = left.read(CHUNK_SIZE)
        right_chunk = right.read(CHUNK_SIZE)
        if left_chunk != right_chunk:
            return False
        if not left_chunk:
            return True


def _verify_structure(archive: zipfile.ZipFile) -> None:
    infos = archive.infolist()
    for info in infos:
        if info.compress_type != zipfile.ZIP_STORED:
            raise ValueError(f"entry is not ZIP_STORED: {info.filename}")
        if info.create_version != 20 or info.extract_version != 20:
            raise ValueError(f"unexpected ZIP version: {info.filename}")
        if info.flag_bits & 0x08:
            raise ValueError(f"data descriptor flag is set: {info.filename}")
        if info.extra:
            raise ValueError(f"ZIP extra field is present: {info.filename}")
        if info.file_size >= 0xFFFFFFFF or info.compress_size >= 0xFFFFFFFF:
            raise ValueError(f"ZIP64-sized entry: {info.filename}")
        if info.header_offset >= 0xFFFFFFFF:
            raise ValueError(f"ZIP64-sized offset: {info.filename}")


def pack_ipa(
    source: Path,
    output: Path,
    *,
    replacements: Mapping[str, Path] | None = None,
    additions: Mapping[str, Path] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    if source.resolve() == output.resolve():
        raise ValueError("output must differ from the source IPA")
    if output.exists() and not force:
        raise FileExistsError(f"output exists: {output}")
    replacements = dict(replacements or {})
    additions = dict(additions or {})
    for name, path in {**replacements, **additions}.items():
        _validate_name(name)
        if not path.is_file():
            raise ValueError(f"mapping target does not exist: {path}")
    if replacements.keys() & additions.keys():
        raise ValueError("an entry cannot be both replaced and added")
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=output.name + ".tmp-", dir=output.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        with zipfile.ZipFile(source, "r") as src, zipfile.ZipFile(
            temporary, "w", compression=zipfile.ZIP_STORED, allowZip64=False
        ) as dst:
            source_names = _entry_names(src)
            unknown = replacements.keys() - set(source_names)
            if unknown:
                raise ValueError(f"replacement entries missing from source: {sorted(unknown)}")
            duplicate_additions = additions.keys() & set(source_names)
            if duplicate_additions:
                raise ValueError(f"addition entries already exist: {sorted(duplicate_additions)}")
            for info in src.infolist():
                name = info.filename
                new_info = zipfile.ZipInfo(name, info.date_time)
                new_info.compress_type = zipfile.ZIP_STORED
                new_info.create_system = 0
                new_info.create_version = 20
                new_info.extract_version = 20
                new_info.flag_bits = 0
                new_info.external_attr = (stat.S_IFREG | 0o644) << 16
                replacement = replacements.get(name)
                if replacement is None:
                    with src.open(info, "r") as reader, dst.open(new_info, "w", force_zip64=False) as writer:
                        while chunk := reader.read(CHUNK_SIZE):
                            writer.write(chunk)
                else:
                    new_info.file_size = replacement.stat().st_size
                    with replacement.open("rb") as reader, dst.open(new_info, "w", force_zip64=False) as writer:
                        while chunk := reader.read(CHUNK_SIZE):
                            writer.write(chunk)
            for name, path in additions.items():
                new_info = zipfile.ZipInfo(name, FIXED_TIMESTAMP)
                new_info.compress_type = zipfile.ZIP_STORED
                new_info.create_system = 0
                new_info.create_version = 20
                new_info.extract_version = 20
                new_info.flag_bits = 0
                new_info.external_attr = (stat.S_IFREG | 0o644) << 16
                new_info.file_size = path.stat().st_size
                with path.open("rb") as reader, dst.open(new_info, "w", force_zip64=False) as writer:
                    while chunk := reader.read(CHUNK_SIZE):
                        writer.write(chunk)
        result = verify_ipa(temporary, source=source, replacements=replacements, additions=additions)
        os.replace(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()
    result["path"] = str(output.resolve())
    result["output_sha256"] = sha256_file(output)
    return result


def verify_ipa(
    ipa: Path,
    *,
    source: Path | None = None,
    replacements: Mapping[str, Path] | None = None,
    additions: Mapping[str, Path] | None = None,
) -> dict[str, Any]:
    replacements = dict(replacements or {})
    additions = dict(additions or {})
    with zipfile.ZipFile(ipa, "r") as archive:
        _verify_structure(archive)
        names = _entry_names(archive)
        bad_crc = archive.testzip()
        if bad_crc is not None:
            raise ValueError(f"CRC mismatch: {bad_crc}")
        unchanged = 0
        verified_replacements = 0
        verified_additions = 0
        if source is not None:
            with zipfile.ZipFile(source, "r") as src:
                source_names = set(_entry_names(src))
                expected_names = source_names | set(additions)
                if set(names) != expected_names:
                    missing = sorted(expected_names - set(names))
                    extra = sorted(set(names) - expected_names)
                    raise ValueError(f"entry set mismatch; missing={missing}, extra={extra}")
                if replacements.keys() - source_names:
                    raise ValueError("replacement mapping contains an entry absent from source")
                for name in names:
                    if name in additions:
                        with archive.open(name) as left, additions[name].open("rb") as right:
                            if not _stream_equal(left, right):
                                raise ValueError(f"addition differs from reference: {name}")
                        verified_additions += 1
                    elif name in replacements:
                        with archive.open(name) as left, replacements[name].open("rb") as right:
                            if not _stream_equal(left, right):
                                raise ValueError(f"replacement differs from reference: {name}")
                        verified_replacements += 1
                    else:
                        with archive.open(name) as left, src.open(name) as right:
                            if not _stream_equal(left, right):
                                raise ValueError(f"unchanged entry differs from source: {name}")
                        unchanged += 1
        else:
            for name, path in replacements.items():
                if name not in names:
                    raise ValueError(f"replacement entry missing: {name}")
                with archive.open(name) as left, path.open("rb") as right:
                    if not _stream_equal(left, right):
                        raise ValueError(f"replacement differs from reference: {name}")
                verified_replacements += 1
            for name, path in additions.items():
                if name not in names:
                    raise ValueError(f"addition entry missing: {name}")
                with archive.open(name) as left, path.open("rb") as right:
                    if not _stream_equal(left, right):
                        raise ValueError(f"addition differs from reference: {name}")
                verified_additions += 1
        return {
            "ok": True,
            "path": str(ipa.resolve()),
            "size": ipa.stat().st_size,
            "sha256": sha256_file(ipa),
            "entries": len(names),
            "compression": "ZIP_STORED",
            "crc": "full",
            "crc_entries": len(names),
            "unchanged_byte_identical": unchanged,
            "replacements_verified": verified_replacements,
            "additions_verified": verified_additions,
        }


def parse_mapping_pairs(values: list[str] | None) -> dict[str, Path]:
    return _parse_pairs(values)
