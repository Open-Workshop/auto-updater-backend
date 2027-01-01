"""Factorio info.json and its equivalent embedded release metadata."""

import json
import re

from .model import Manifest, Requirement, field_text

_DEPENDENCY = re.compile(
    r"(?P<prefix>\(\?\)|[!?~+])?\s*(?P<name>[\w-]+(?: +[\w-]+)*)"
    r"(?:\s*(?P<op>[<>]=?|=)\s*(?P<version>\d+(?:\.\d+){0,2}))?",
    re.ASCII,
)


def parse_info(info: dict) -> Manifest:
    dependencies = info.get("dependencies")
    rules = []
    complete = isinstance(dependencies, list)
    for value in dependencies if isinstance(dependencies, list) else ():
        match = _DEPENDENCY.fullmatch(field_text(value, 256))
        if not match:
            complete = False
            continue
        prefix, name, op, version = match.groups("")
        if name in {"base", "core"}:
            continue
        if prefix == "!":
            rules.append(Requirement(name, "conflict"))
            continue
        ordered = prefix != "~"
        rules.append(
            Requirement(
                name,
                "optional" if prefix in {"+", "?", "(?)"} else "required",
                op,
                version,
                "before" if ordered else None,
                "required" if ordered else None,
            )
        )
    # These engine features require the expansion, but a mod can forbid enabling
    # its gameplay package. Never turn an explicit conflict into a requirement.
    flags = (
        "expansion_required",
        "space_travel_required",
        "spoiling_required",
        "freezing_required",
        "segmented_units_required",
        "expansion_shaders_required",
        "quality_required",
        "rail_bridges_required",
    )
    if any(info.get(k) is True for k in flags) and not any(
        r.package == "space-age" and r.kind == "conflict" for r in rules
    ):
        rules = [r for r in rules if r.package != "space-age" or r.kind == "required"]
        if not any(r.package == "space-age" for r in rules):
            rules.append(Requirement("space-age", "required"))
    game = field_text(info.get("factorio_version"))
    return Manifest(
        package=field_text(info.get("name")),
        version=field_text(info.get("version")),
        game_versions=(game,) if re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}", game) else (),
        requirements=tuple(dict.fromkeys(rules)),
        complete=complete,
        description=info["description"].strip()[:10000] if isinstance(info.get("description"), str) else "",
        homepage=field_text(info.get("homepage"), 512),
    )


def parse(data: bytes) -> Manifest:
    value = json.loads(data.decode("utf-8-sig"))
    if not isinstance(value, dict):
        raise TypeError("Expected a JSON object in info.json")
    return parse_info(value)
