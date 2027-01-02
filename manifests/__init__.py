"""Read game manifests from ZIP uploads or exported tar.zst files, never extracting arbitrary files."""

import logging
import stat
import tarfile
import zlib
from pathlib import Path
from xml.etree.ElementTree import ParseError
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from . import factorio, rimworld, stormworks, zomboid
from .model import Manifest, Requirement

try:
    from compression.zstd import ZstdError
except ImportError:  # Python 3.13 has no standard-library tar.zst decoder.
    ZstdError = tarfile.CompressionError

log = logging.getLogger(__name__)

__all__ = ["Manifest", "Requirement", "read_archive"]
_READERS = {
    "factorio": ("info.json", factorio.parse),
    "rimworld": ("about/about.xml", rimworld.parse),
}
_MAX_BYTES = 512 * 1024
_SCENARIO = 1
_WRAPPED = 2
_ROOT = 3


def _priority(filename: str, suffix: str, root_only: bool) -> int:
    name = filename.replace(chr(92), "/").casefold().removeprefix("./")
    if name == suffix:
        return _ROOT
    if suffix == "about/about.xml" and "/" not in name and name.endswith(".rsc") and len(name) > 4:
        return _SCENARIO
    if root_only:
        return 0
    folder, _, child = name.partition("/")
    return _WRAPPED if child == suffix and folder not in {"", ".", "..", "__macosx"} else 0


def _tar_manifest(path: Path, suffix: str, root_only: bool) -> tuple[int, bytes | None]:
    raw = None
    best = 0
    with tarfile.open(path, "r|zst", stream=True) as archive:
        for index, entry in enumerate(archive):
            if index >= 100_000 or entry.offset_data + entry.size > 2 * 1024**3:
                raise ValueError("archive exceeds scan budget")
            priority = _priority(entry.name, suffix, root_only)
            if not priority or priority < best:
                continue
            if priority == best or not entry.isfile() or not 0 <= entry.size <= _MAX_BYTES:
                # Reject ties at the winning level only. A root entry can still follow.
                raw = None
            else:
                with archive.extractfile(entry) as stream:
                    raw = stream.read(_MAX_BYTES + 1)
            best = priority
    return best, raw


def _multi_manifest(path: Path, reader) -> Manifest | None:
    files = {}
    total = 0
    max_files = 1024 if reader is zomboid else 64

    def collect(name, size, regular, open_entry):
        nonlocal total
        name = name.replace(chr(92), "/").casefold().removeprefix("./")
        limit = reader.limit(name)
        if not limit or any(part in {"", ".", ".."} for part in name.split("/")):
            return
        prefix = reader is stormworks and limit == stormworks.HEADER_BYTES
        total += min(size, limit)
        if (not regular or name in files or size < 0 or (not prefix and size > limit)
                or len(files) >= max_files or total > _MAX_BYTES):
            raise ValueError("Ambiguous, unsupported or oversized manifest set")
        with open_entry() as stream:
            raw = stream.read(min(size, limit))
        if len(raw) != min(size, limit):
            raise ValueError("Truncated manifest")
        files[name] = raw

    if path.name.endswith(".tar.zst"):
        with tarfile.open(path, "r|zst", stream=True) as archive:
            for index, entry in enumerate(archive):
                if index >= 100_000 or entry.offset_data + entry.size > 2 * 1024**3:
                    raise ValueError("archive exceeds scan budget")
                collect(entry.name, entry.size, entry.isfile(), lambda: archive.extractfile(entry))
    else:
        with ZipFile(path) as archive:
            if len(archive.infolist()) > 100_000:
                raise ValueError("archive exceeds scan budget")
            for entry in archive.infolist():
                regular = (not entry.flag_bits & 1 and not stat.S_ISLNK(entry.external_attr >> 16)
                           and entry.compress_type in {ZIP_STORED, ZIP_DEFLATED})
                collect(entry.filename, entry.file_size, regular, lambda: archive.open(entry))
    return reader.parse(files) if files else None


def read_archive(game: str, path: Path, *, root_only: bool | None = None) -> Manifest | None:
    """RimWorld uses the installed root. Only opt into a wrapper for a known distribution layout."""
    if root_only is None:
        root_only = game == "rimworld"
    try:
        if game in {"zomboid", "stormworks"}:
            return _multi_manifest(path, zomboid if game == "zomboid" else stormworks)
        suffix, parse = _READERS[game]
        if path.name.endswith(".tar.zst"):
            level, raw = _tar_manifest(path, suffix, root_only)
            if raw is None:
                return None
            return rimworld.parse_scenario(raw) if level == _SCENARIO else parse(raw)
        with ZipFile(path) as archive:
            levels = {}
            for entry in archive.infolist():
                if level := _priority(entry.filename, suffix, root_only):
                    levels.setdefault(level, []).append(entry)
            best = max(levels, default=0)
            if not best:
                return None
            candidates = levels[best]
            if len(candidates) != 1:
                raise ValueError("ambiguous manifest path")
            entry = candidates[0]
            if (
                entry.file_size > _MAX_BYTES
                or entry.compress_size > _MAX_BYTES * 2
                or entry.flag_bits & 1
                or stat.S_ISLNK(entry.external_attr >> 16)
                or entry.compress_type not in {ZIP_DEFLATED, ZIP_STORED}
            ):
                raise ValueError("oversized, encrypted or unsupported manifest")
            with archive.open(entry) as stream:
                raw = stream.read(_MAX_BYTES + 1)
            if len(raw) > _MAX_BYTES:
                raise ValueError("manifest exceeds size limit")
        return rimworld.parse_scenario(raw) if best == _SCENARIO else parse(raw)
    except (
        OSError,
        EOFError,
        tarfile.TarError,
        ZstdError,
        BadZipFile,
        zlib.error,
        NotImplementedError,
        ParseError,
        ValueError,
        TypeError,
        LookupError,
        RecursionError,
    ) as exc:
        log.warning("Ignoring invalid %s manifest in %s: %s", game, path.name, exc)
        return None
