"""Read a single game manifest from ZIP uploads or exported tar.zst files, never extracting arbitrary files."""

import logging
import tarfile
import zlib
from pathlib import Path
from xml.etree.ElementTree import ParseError
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from . import factorio, rimworld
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


def _priority(filename: str, suffix: str, root_only: bool) -> int:
    name = filename.replace(chr(92), "/").casefold().removeprefix("./")
    if name == suffix:
        return 2
    if root_only:
        return 0
    folder, _, child = name.partition("/")
    return int(child == suffix and folder not in {"", ".", "..", "__macosx"})


def _tar_manifest(path: Path, suffix: str, root_only: bool) -> bytes | None:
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
    return raw


def read_archive(game: str, path: Path, *, root_only: bool | None = None) -> Manifest | None:
    """RimWorld uses the installed root. Only opt into a wrapper for a known distribution layout."""
    suffix, parse = _READERS[game]
    if root_only is None:
        root_only = game == "rimworld"
    try:
        if path.name.endswith(".tar.zst"):
            raw = _tar_manifest(path, suffix, root_only)
            return parse(raw) if raw is not None else None
        with ZipFile(path) as archive:
            levels = {1: [], 2: []}
            for entry in archive.infolist():
                if level := _priority(entry.filename, suffix, root_only):
                    levels[level].append(entry)
            candidates = levels[2] or levels[1]
            if not candidates:
                return None
            if len(candidates) != 1:
                raise ValueError("ambiguous manifest path")
            entry = candidates[0]
            if (
                entry.file_size > _MAX_BYTES
                or entry.compress_size > _MAX_BYTES * 2
                or entry.flag_bits & 1
                or entry.compress_type not in {ZIP_DEFLATED, ZIP_STORED}
            ):
                raise ValueError("oversized, encrypted or unsupported manifest")
            with archive.open(entry) as stream:
                raw = stream.read(_MAX_BYTES + 1)
            if len(raw) > _MAX_BYTES:
                raise ValueError("manifest exceeds size limit")
        return parse(raw)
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
