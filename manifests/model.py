"""Game metadata. No catalogue IDs, platform clients or network lookups."""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class Requirement:
    package: str
    kind: Literal["required", "optional", "conflict"]
    operator: str = ""
    version: str = ""
    order: Literal["before", "after"] | None = None
    strength: Literal["required", "recommended"] | None = None
    url: str = ""


@dataclass(frozen=True)
class Manifest:
    package: str = ""
    version: str = ""
    game_versions: tuple[str, ...] = ()
    requirements: tuple[Requirement, ...] = ()
    description: str = ""
    homepage: str = ""
    complete: bool = True
    aliases: tuple[str, ...] = ()
    content_tags: tuple[str, ...] = ()


def field_text(value: object, limit: int = 128) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return text if len(text) <= limit and text.isprintable() else ""
