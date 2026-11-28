from __future__ import annotations

import os
from pathlib import Path
import plistlib
import tempfile
from typing import Any


def read_plist(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        value = plistlib.load(stream)
    if not isinstance(value, dict):
        raise ValueError("plist root must be a dictionary")
    return value


def _atomic_write(data: bytes, output: Path, force: bool) -> None:
    if output.exists() and not force:
        raise FileExistsError(f"output exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=output.name + ".tmp-", dir=output.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()


def set_plist_key(
    source: Path,
    output: Path,
    key: str,
    value: Any,
    *,
    expected_bundle: str | None = None,
    expected_version: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    if source.resolve() == output.resolve():
        raise ValueError("output must differ from the source plist")
    if not key:
        raise ValueError("key must be non-empty")
    info = read_plist(source)
    if expected_bundle is not None and info.get("CFBundleIdentifier") != expected_bundle:
        raise ValueError("unexpected bundle identifier")
    if expected_version is not None and info.get("CFBundleShortVersionString") != expected_version:
        raise ValueError("unexpected bundle version")
    existed = key in info
    previous = info.get(key)
    info[key] = value
    data = plistlib.dumps(info, fmt=plistlib.FMT_XML, sort_keys=False)
    _atomic_write(data, output, force)
    written = read_plist(output)
    if written.get(key) != value:
        raise ValueError("plist write verification failed")
    return {
        "source": str(source.resolve()),
        "output": str(output.resolve()),
        "key": key,
        "value": value,
        "existed": existed,
        "previous": previous,
        "source_size": source.stat().st_size,
        "output_size": output.stat().st_size,
    }


def verify_single_key_change(
    original: Path,
    patched: Path,
    key: str,
    expected_value: Any,
) -> dict[str, Any]:
    before = read_plist(original)
    after = read_plist(patched)
    if key not in after:
        raise ValueError(f"patched plist is missing key: {key}")
    if after.get(key) != expected_value:
        raise ValueError("patched plist value mismatch")
    normalized = dict(after)
    del normalized[key]
    if normalized != before:
        raise ValueError("patched plist contains changes beyond the requested key")
    return {
        "ok": True,
        "key": key,
        "value": expected_value,
        "only_requested_key_changed": True,
        "original": str(original.resolve()),
        "patched": str(patched.resolve()),
    }
