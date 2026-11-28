from __future__ import annotations

import hashlib
import mmap
import os
from pathlib import Path
import struct
import tempfile
from typing import Any

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
LC_LOAD_DYLIB = 0x0C
LC_SEGMENT_64 = 0x19
DEPENDENCY_COMMANDS = {0x0C, 0x20, 0x80000018, 0x8000001F, 0x80000023}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _cstring(data: bytes | mmap.mmap, start: int, end: int) -> str:
    if not 0 <= start < end <= len(data):
        raise ValueError("invalid string bounds")
    nul = data.find(b"\0", start, end)
    if nul < 0:
        raise ValueError("unterminated load-command string")
    return bytes(data[start:nul]).decode("utf-8")


def parse_macho(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if len(data) < 32:
            raise ValueError(f"{path}: truncated Mach-O header")
        header = struct.unpack_from("<8I", data, 0)
        magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = header
        if magic != MH_MAGIC_64:
            raise ValueError(f"{path}: expected a little-endian 64-bit Mach-O")
        command_end = 32 + sizeofcmds
        if command_end > len(data):
            raise ValueError(f"{path}: load commands exceed file size")
        commands: list[dict[str, Any]] = []
        sections: list[dict[str, Any]] = []
        offset = 32
        for index in range(ncmds):
            if offset + 8 > command_end:
                raise ValueError(f"{path}: truncated command header")
            cmd, cmdsize = struct.unpack_from("<II", data, offset)
            if cmdsize < 8 or cmdsize % 8 or offset + cmdsize > command_end:
                raise ValueError(f"{path}: invalid command size at {offset:#x}")
            item: dict[str, Any] = {
                "index": index,
                "offset": offset,
                "cmd": cmd,
                "cmdsize": cmdsize,
            }
            if cmd in DEPENDENCY_COMMANDS:
                if cmdsize < 24:
                    raise ValueError(f"{path}: short dylib command")
                name_offset = struct.unpack_from("<I", data, offset + 8)[0]
                if not 24 <= name_offset < cmdsize:
                    raise ValueError(f"{path}: invalid dylib name offset")
                item["name"] = _cstring(data, offset + name_offset, offset + cmdsize)
            elif cmd == LC_SEGMENT_64:
                if cmdsize < 72:
                    raise ValueError(f"{path}: short segment command")
                segname = bytes(data[offset + 8:offset + 24]).split(b"\0", 1)[0].decode("ascii")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, offset + 24)
                nsects = struct.unpack_from("<I", data, offset + 64)[0]
                if cmdsize < 72 + nsects * 80:
                    raise ValueError(f"{path}: short section array")
                item["segment"] = segname
                for section_index in range(nsects):
                    section_offset = offset + 72 + section_index * 80
                    sectname = bytes(data[section_offset:section_offset + 16]).split(b"\0", 1)[0].decode("ascii")
                    section_segname = bytes(data[section_offset + 16:section_offset + 32]).split(b"\0", 1)[0].decode("ascii")
                    addr, size, section_fileoff = struct.unpack_from("<QQI", data, section_offset + 32)
                    if section_fileoff and section_fileoff + size > len(data):
                        raise ValueError(f"{path}: section exceeds file size")
                    sections.append(
                        {
                            "segment": section_segname,
                            "name": sectname,
                            "addr": addr,
                            "size": size,
                            "offset": section_fileoff,
                        }
                    )
            commands.append(item)
            offset += cmdsize
        if offset != command_end:
            raise ValueError(f"{path}: load-command walk does not match sizeofcmds")
        nonzero_sections = [section["offset"] for section in sections if section["offset"]]
        return {
            "path": str(path.resolve()),
            "size": len(data),
            "header": {
                "magic": magic,
                "cputype": cputype,
                "cpusubtype": cpusubtype,
                "filetype": filetype,
                "ncmds": ncmds,
                "sizeofcmds": sizeofcmds,
                "flags": flags,
                "reserved": reserved,
            },
            "commands": commands,
            "sections": sections,
            "dependencies": [item["name"] for item in commands if item["cmd"] in DEPENDENCY_COMMANDS],
            "load_commands_end": command_end,
            "first_nonzero_section_offset": min(nonzero_sections) if nonzero_sections else None,
        }


def build_load_dylib_command(name: str) -> bytes:
    encoded = name.encode("utf-8")
    if not encoded or b"\0" in encoded:
        raise ValueError("dylib name must be non-empty and contain no NUL byte")
    payload = struct.pack("<6I", LC_LOAD_DYLIB, 0, 24, 2, 0, 0) + encoded + b"\0"
    command_size = (len(payload) + 7) // 8 * 8
    return struct.pack("<II", LC_LOAD_DYLIB, command_size) + payload[8:] + b"\0" * (command_size - len(payload))


def inject_load_dylib(
    client: Path,
    output: Path,
    dylib_name: str,
    *,
    dylib_file: Path | None = None,
    expected_dylib_sha256: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    if client.resolve() == output.resolve():
        raise ValueError("output must differ from the input client")
    if output.exists() and not force:
        raise FileExistsError(f"output exists: {output}")
    if dylib_file is not None:
        if not dylib_file.is_file():
            raise ValueError(f"dylib does not exist: {dylib_file}")
        digest = sha256_file(dylib_file)
        if expected_dylib_sha256 and digest.lower() != expected_dylib_sha256.lower():
            raise ValueError("dylib SHA256 mismatch")
    before = parse_macho(client)
    header = before["header"]
    if header["cputype"] != CPU_TYPE_ARM64:
        raise ValueError("only CPU_TYPE_ARM64 clients are supported")
    if header["filetype"] != MH_EXECUTE:
        raise ValueError("input is not an MH_EXECUTE client")
    if dylib_name in before["dependencies"]:
        raise ValueError("dylib dependency already exists")
    command = build_load_dylib_command(dylib_name)
    command_offset = before["load_commands_end"]
    first_section = before["first_nonzero_section_offset"]
    available_end = first_section if first_section is not None else before["size"]
    if command_offset + len(command) > available_end:
        raise ValueError("insufficient padding before the first section")
    with client.open("rb") as stream:
        stream.seek(command_offset)
        if any(stream.read(len(command))):
            raise ValueError("load-command padding is not zero-filled")
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=output.name + ".tmp-", dir=output.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        temporary.write_bytes(client.read_bytes())
        with temporary.open("r+b") as stream:
            stream.seek(command_offset)
            stream.write(command)
            stream.seek(16)
            stream.write(struct.pack("<II", header["ncmds"] + 1, header["sizeofcmds"] + len(command)))
            stream.flush()
            os.fsync(stream.fileno())
        after = parse_macho(temporary)
        if after["dependencies"].count(dylib_name) != 1:
            raise ValueError("injected dependency verification failed")
        if after["header"]["ncmds"] != header["ncmds"] + 1:
            raise ValueError("injected command count verification failed")
        os.replace(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()
    return {
        "input": str(client.resolve()),
        "output": str(output.resolve()),
        "input_sha256": sha256_file(client),
        "output_sha256": sha256_file(output),
        "command_offset": command_offset,
        "command_size": len(command),
        "ncmds_before": header["ncmds"],
        "ncmds_after": after["header"]["ncmds"],
        "sizeofcmds_before": header["sizeofcmds"],
        "sizeofcmds_after": after["header"]["sizeofcmds"],
        "dylib_name": dylib_name,
        "dylib_sha256": sha256_file(dylib_file) if dylib_file else None,
        "section_overlap": False,
    }
