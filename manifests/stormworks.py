"""Stormworks XML roots identify content, not a release or required add-ons."""

from defusedxml.ElementTree import DefusedXMLParser, fromstring

from .model import Manifest

ROOTS = {
    "vehicle.xml": ("vehicle", "Vehicle"),
    "microcontroller.xml": ("microprocessor", "Microcontroller"),
    "playlist/playlist.xml": ("playlist", "Mission"),
    "playlist.xml": ("playlist", "Mission"),
    "mod.xml": ("mod", "Mod"),
    "language.xml": ("meta", "Language"),
}
HEADER_BYTES = 16 * 1024


def limit(name: str) -> int:
    if name not in ROOTS:
        return 0
    return 512 * 1024 if name == "mod.xml" else HEADER_BYTES


class _RootFound(Exception):
    pass


class _Header:
    def start(self, tag, attrib):
        raise _RootFound(tag)


def _root(data: bytes) -> str:
    # Vehicle and mission bodies may be hundreds of MiB. Stop at the first start tag.
    parser = DefusedXMLParser(target=_Header(), forbid_dtd=True)
    try:
        parser.feed(data)
    except _RootFound as found:
        return found.args[0]
    raise ValueError("Missing XML root in Stormworks header")


def parse(files: dict[str, bytes]) -> Manifest:
    tags = set()
    for name, data in files.items():
        expected, tag = ROOTS[name]
        root = fromstring(data, forbid_dtd=True).tag if name == "mod.xml" else _root(data)
        if root != expected:
            raise ValueError("Unexpected Stormworks XML root")
        tags.add(tag)
    return Manifest(content_tags=tuple(sorted(tags)))
