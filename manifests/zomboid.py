"""Project Zomboid Workshop layout. A single archive can supply several module IDs."""

import re
from collections import defaultdict

from .model import Manifest, Requirement, field_text

_PATH = re.compile(r"mods/([^/]+)/(?:(common|42(?:\.[0-9]{1,4}){0,2})/)?mod\.info")
_LISTS = {"require", "incompatible", "loadModAfter", "loadModBefore", "renamedFromId"}


def limit(name: str) -> int:
    return 64 * 1024 if _PATH.fullmatch(name) else 0


def _fields(raw: bytes) -> dict:
    data = {}
    for line in raw.decode("utf-8-sig", "replace").splitlines():
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or key not in _LISTS | {"id", "modversion", "versionMin", "versionMax"}:
            continue
        if "\ufffd" in value or "\0" in value:
            raise ValueError("Invalid mod.info field encoding")
        if key in _LISTS:
            ids = data.setdefault(key, set())
            for part in value.split(","):
                if not part.strip():
                    continue
                package = field_text(part.strip().lstrip("\\"))
                if not package:
                    raise ValueError("Invalid module reference")
                ids.add(package)
                if len(ids) > 512:
                    raise ValueError("Too many module references")
        else:
            text = field_text(value)
            if key in data and data[key] != text:
                # Only the major build is represented. 42.0 and 42.12 agree on it.
                if key in {"versionMin", "versionMax"} and _major(text) is not None and (
                    _major(text) == _major(data[key])
                ):
                    continue
                raise ValueError("Conflicting mod.info values")
            data[key] = text
    if not data.get("id"):
        raise ValueError("Missing module ID")
    return data


def _rules(fields, internal):
    required = fields.get("require", set())
    conflicts = fields.get("incompatible", set())
    before = fields.get("loadModAfter", set())
    after = fields.get("loadModBefore", set())
    rules = {}
    complete = True
    for target in (required | conflicts | before | after) - internal:
        if target in conflicts:
            if target in required:
                complete = False
                continue
            rules[target] = Requirement(target, "conflict")
            continue
        order = None
        if target in before and target in after:
            complete = False
            if target not in required:
                continue
        elif target in before:
            order = "before"
        elif target in after:
            order = "after"
        kind = "required" if target in required else "optional"
        rules[target] = Requirement(target, kind, order=order, strength="required" if order else None)
    return rules, complete


def _major(value):
    if re.fullmatch(r"[0-9]{2}(?:\.[0-9]{1,4}){0,2}", value):
        return int(value[:2])
    return None


def parse(files: dict[str, bytes]) -> Manifest:
    folders = defaultdict(dict)
    for name, raw in files.items():
        folder, branch = _PATH.fullmatch(name).groups()
        folders[folder][branch] = raw

    variants = []
    builds = set()
    for branches in folders.values():
        # A numbered mod.info overrides common. The legacy root is read separately.
        numbered = [key for key in branches if key and key != "common"]
        selected = numbered or (["common"] if "common" in branches else [])
        if None in branches:
            selected.append(None)
        for key in selected:
            data = _fields(branches[key])
            minimum = _major(data.get("versionMin", ""))
            maximum = _major(data.get("versionMax", ""))
            if key is not None:
                major = 42 if key == "common" else int(key[:2])
                if (minimum and minimum > major) or (maximum and maximum < major):
                    continue
                builds.add("Build 42")
            elif minimum and minimum >= 42:
                if len(selected) > 1:
                    continue
                if minimum == 42:
                    builds.add("Build 42")
            elif maximum == 40:
                builds.add("Build 40")
            elif minimum == 41 or maximum == 41 or len(selected) > 1:
                builds.add("Build 41")
            variants.append(data)
    if not variants:
        raise ValueError("No compatible mod.info")
    packages = {data["id"] for data in variants}
    for data in variants:
        packages.update(data.get("renamedFromId", ()))
    versions = {data.get("modversion", "") for data in variants}
    # OW rules apply to the entire build. Avoid imposing optional modules' or
    # individual game branches' requirements on every installation.
    maps = [_rules(data, packages) for data in variants]
    complete = all(ok for _, ok in maps)
    # Intersect first. Traversing the union for every module would be quadratic
    # on large collections with unrelated dependency lists.
    common = set(maps[0][0])
    for row, _ in maps[1:]:
        if row.keys() != common:
            complete = False
            common.intersection_update(row)
    rules = []
    for target in sorted(common):
        values = {row[target] for row, _ in maps}
        if len(values) == 1:
            rules.append(values.pop())
        else:
            complete = False
            if all(rule.kind == "required" for rule in values):
                rules.append(Requirement(target, "required"))
    primary = variants[0]["id"]
    return Manifest(
        package=primary,
        aliases=tuple(sorted(packages - {primary})),
        version=versions.pop() if len(versions) == 1 else "",
        game_versions=tuple(sorted(builds)),
        requirements=tuple(rules),
        complete=complete,
    )
