"""RimWorld About/About.xml and standalone .rsc scenarios."""

import re
from dataclasses import replace

from defusedxml.ElementTree import fromstring

from .model import Manifest, Requirement, field_text


def parse_scenario(data: bytes) -> Manifest:
    """A save records enabled packages, not installation requirements or load order."""
    root = fromstring(data, forbid_dtd=True)
    if root.tag != "savedscenario" or len(root.findall("meta")) != 1:
        raise ValueError("Expected a single savedscenario metadata block")
    meta = root.find("meta")
    version = field_text(meta.findtext("gameVersion"))
    match = re.fullmatch(r"([0-9]{1,4}\.[0-9]{1,4})(?:\.[0-9]+)*(?: rev[0-9]+)?", version)
    packages = meta.findall("modIds/li")
    steam_ids = meta.findall("modSteamIds/li")
    if len(packages) > 4096 or len(meta.findall("modIds")) > 1:
        raise ValueError("Ambiguous or oversized scenario package list")
    paired = len(packages) == len(steam_ids) and len(meta.findall("modSteamIds")) == 1
    # Older saves used Workshop IDs directly in modIds alongside the literal Core.
    legacy = meta.find("modSteamIds") is None and any(
        field_text(node.text).casefold() == "core" for node in packages
    )
    hints = {}
    for index, node in enumerate(packages):
        package = field_text(node.text).casefold()
        if not package or package in {"core", "ludeon.rimworld"}:
            continue
        sid = field_text(steam_ids[index].text) if paired else ""
        if legacy:
            sid = package
        hint = f"steam://url/CommunityFilePage/{sid}" if re.fullmatch(r"[1-9][0-9]{0,19}", sid) else ""
        # A conflicting pair of hints cannot disambiguate a package.
        hints[package] = hint if hints.get(package, hint) == hint else ""
    if not hints and not match and not packages:
        raise ValueError("Missing scenario metadata")
    return Manifest(
        game_versions=(match[1],) if match else (),
        requirements=tuple(Requirement(key, "optional", url=url) for key, url in hints.items()),
        complete=False,
    )


def parse(data: bytes) -> Manifest:
    root = fromstring(data, forbid_dtd=True)
    if root.tag.lower() != "modmetadata":
        raise ValueError("Expected ModMetaData in About.xml")
    package = field_text(root.findtext("packageId")).casefold()
    versions = tuple(
        dict.fromkeys(
            value
            for node in root.findall("supportedVersions/li")
            if re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}", value := field_text(node.text))
        )
    )
    # One OW build can cover multiple game versions. Publish only relations true
    # across all of them. A version-specific list overrides the entire default list.
    sections = (
        "modDependencies",
        "loadAfter",
        "loadBefore",
        "forceLoadAfter",
        "forceLoadBefore",
        "incompatibleWith",
    )
    overrides = {name: {node.tag: node for node in root.findall(name + "ByVersion/*")} for name in sections}
    complete = True
    common = None
    profiles = set()
    for version in versions or ("",):
        profile = tuple(overrides[name].get("v" + version, root.find(name)) for name in sections)
        if profile in profiles:
            continue
        profiles.add(profile)
        if len(profiles) > 90:
            raise ValueError("too many RimWorld version overrides")
        rules, valid = _rules(dict(zip(sections, profile)))
        complete &= valid
        if common is None:
            common = rules
        else:
            complete &= common == rules
            common = {key: rule for key, rule in common.items() if rules.get(key) == rule}
    if not versions and any(overrides.values()):
        complete = False
    return Manifest(
        package=package,
        version=field_text(root.findtext("modVersion")),
        game_versions=versions,
        complete=complete and bool(package),
        requirements=tuple(r for key, r in (common or {}).items() if key not in {package, "ludeon.rimworld"}),
        description=(root.findtext("description") or "").strip()[:10000],
        homepage=field_text(root.findtext("url"), 512),
    )


def _rules(sections):
    def nodes(name):
        section = sections[name]
        return section.findall("li") if section is not None else ()

    complete = True
    rules: dict[str, Requirement] = {}
    for dep in nodes("modDependencies"):
        target = field_text(dep.findtext("packageId")).casefold()
        if not target or dep.findall("alternativePackageIds/li"):
            # Never pick one alternative as the sole mandatory dependency.
            complete = False
            continue
        rules[target] = Requirement(target, "required", url=field_text(dep.findtext("steamWorkshopUrl"), 512))
    for section, order, strength in (
        ("loadAfter", "before", "recommended"),
        ("loadBefore", "after", "recommended"),
        ("forceLoadAfter", "before", "required"),
        ("forceLoadBefore", "after", "required"),
    ):
        for node in nodes(section):
            target = field_text(node.text).casefold()
            if target:
                # A load hint alone does not require installing the other mod.
                rule = rules.get(target) or Requirement(target, "optional")
                rules[target] = replace(rule, order=order, strength=strength)
    for node in nodes("incompatibleWith"):
        target = field_text(node.text).casefold()
        if target and (target not in rules or rules[target].kind == "optional"):
            rules[target] = Requirement(target, "conflict")
    return rules, complete
