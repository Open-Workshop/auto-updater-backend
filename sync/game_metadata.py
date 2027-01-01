"""Resolve game-native packages against the current mirror and the OW catalogue."""

from __future__ import annotations

import json
import logging
import re
import threading
from collections import defaultdict
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from manifests import Manifest, Requirement, read_archive
from sync.state import ModPayload, SourceDependency, SourceTagGroup

log = logging.getLogger(__name__)

RIMWORLD_DLC = {
    "1149640": "ludeon.rimworld.royalty",
    "1392840": "ludeon.rimworld.ideology",
    "1826140": "ludeon.rimworld.biotech",
    "2380740": "ludeon.rimworld.anomaly",
    "3022790": "ludeon.rimworld.odyssey",
}
FACTORIO_DLC = {"space-age", "quality", "elevated-rails", "recycler"}


def workshop_id(link: str) -> str:
    try:
        url = urlsplit(link)
    except ValueError:
        return ""
    if url.scheme == "steam" and url.netloc == "url" and url.path.startswith("/CommunityFilePage/"):
        value = url.path.removeprefix("/CommunityFilePage/")
    elif (
        url.scheme in {"http", "https"}
        and url.hostname == "steamcommunity.com"
        and url.path.rstrip("/") in {"/sharedfiles/filedetails", "/workshop/filedetails"}
    ):
        value = parse_qs(url.query).get("id", [""])[0]
    else:
        return ""
    return value if re.fullmatch(r"[1-9]\d{0,19}", value, re.ASCII) else ""


class GameMetadata:
    def __init__(self, source: str, app_id: int, game_id: int, root: Path):
        self.game = (
            "factorio"
            if source == "factorio"
            else "rimworld"
            if source == "steam" and app_id == 294100
            else ""
        )
        self.game_id = game_id
        self.directory = root / "manifests" / str(game_id) / source
        self.builtins = (
            set(RIMWORLD_DLC.values()) if self.game == "rimworld" else FACTORIO_DLC if self.game else set()
        )
        self.local: dict[str, dict] = {}
        self._packages: dict[str, set[str]] = defaultdict(set)
        self._index: dict[str, str] = {}
        self._lock = threading.Lock()
        self._deferred: dict[int, tuple[str, tuple[Requirement, ...], list[SourceDependency], set[str]]] = {}

    def preload(self, api):
        if not self.game:
            return
        # A local source_id alone is not unique. Only accept cards curated by the game owner.
        response = api.request("get", f"/games/{self.game_id}", params={"include": ["authors"]})
        response.raise_for_status()
        owners = {key for key, row in response.json()["authors"].items() if row["owner"]}
        candidates = defaultdict(list)
        for mod in api.get_mods_by_source_ids("local", sorted(self.builtins)):
            if (
                mod["game_id"] == self.game_id
                and mod["condition"] == "published"
                and mod["public"] == 0
                and any(row["owner"] and key in owners for key, row in (mod["authors"] or {}).items())
            ):
                candidates[mod["source_id"]].append(mod)
        self.local = {key: items[0] for key, items in candidates.items() if len(items) == 1}
        if self.game == "rimworld":
            for path in self.directory.glob("*.json"):
                if path.stem.isdecimal():
                    entry = self._cached(path.stem)
                    if entry and entry.get("package"):
                        self._index[path.stem] = entry["package"]
                        self._packages[entry["package"]].add(path.stem)

    def _cache_path(self, item: str) -> Path:
        # Never use an external package name as a filesystem path.
        key = item if item.isascii() and item.isdecimal() else sha256(item.encode()).hexdigest()
        return self.directory / f"{key}.json"

    def _cached(self, item: str) -> dict:
        try:
            data = json.loads(self._cache_path(item).read_bytes())
            if (not isinstance(data, dict) or not isinstance(data.get("requirements"), list)
                    or not isinstance(data.get("game_versions"), list) or not isinstance(data.get("build"), int)
                    or "replaced" not in data):
                raise TypeError("unknown manifest cache format")
            return data
        except FileNotFoundError:
            return {}
        except (ValueError, TypeError, OSError) as exc:
            log.warning("Ignoring manifest cache for %s: %s", item, exc)
            return {}

    def forget(self, item: str) -> None:
        # A published file without a usable manifest invalidates its old package.
        try:
            self._cache_path(item).unlink(missing_ok=True)
        except OSError as exc:
            log.warning("Cannot invalidate manifest for %s: %s", item, exc)
        self._update_package(item, "")

    def remember_build(self, item: str, manifest: Manifest, build_id: int, replaced: str | None) -> None:
        """A replace keeps the build id. Match the exact Manager timestamp as well."""
        entry = {**asdict(manifest), "build": build_id, "replaced": replaced}
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            path = self._cache_path(item)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(entry, ensure_ascii=False), encoding="utf-8")
            tmp.replace(path)
        except OSError as exc:
            log.warning("Cannot cache manifest for %s: %s", item, exc)
        self._update_package(item, manifest.package)

    def _update_package(self, item: str, package: str) -> None:
        if self.game != "rimworld":
            return
        with self._lock:
            previous = self._index.pop(item, None)
            if previous:
                self._packages[previous].discard(item)
            if package:
                self._index[item] = package
                self._packages[package].add(item)

    def _target(self, rule: Requirement) -> str:
        if rule.package in self.builtins or self.game == "factorio":
            return rule.package
        explicit = workshop_id(rule.url)
        with self._lock:
            if explicit:
                return explicit if self._index.get(explicit, rule.package) == rule.package else ""
            candidates = self._packages.get(rule.package)
            return next(iter(candidates)) if candidates and len(candidates) == 1 else ""

    def _current_manifest(self, item, ow_mod):
        entry = self._cached(item)
        if (not entry or entry.pop("build") != ow_mod["build_id"]
                or entry.pop("replaced") != ow_mod.get("file_replaced_at")):
            return None
        try:
            entry["game_versions"] = tuple(entry["game_versions"])
            entry["requirements"] = tuple(Requirement(**r) for r in entry["requirements"])
            return Manifest(**entry)
        except TypeError as exc:
            log.warning("Invalid cached game metadata for %s: %s", item, exc)
            return None

    def enrich(self, payload: ModPayload, path: Path | None = None, *, use_cache: bool = True) -> None:
        """Combine page and file metadata for the same release, never older cached files."""
        if not self.game:
            return
        mod = payload.mod
        page = getattr(mod, "manifest", None)
        stored = bool(use_cache and not path and (payload.ow_mod or {}).get("build_id"))
        manifest = None
        if path:
            manifest = read_archive(self.game, path)
        elif stored:
            manifest = self._current_manifest(str(mod.item_id), payload.ow_mod)
        if self.game == "factorio":
            if manifest:
                if (manifest.package and manifest.package != mod.item_id) or (
                    path and manifest.version and manifest.version != mod.version
                ):
                    raise RuntimeError(f"Factorio archive identity mismatch for {mod.item_id} {mod.version}")
                if page and manifest.version == mod.version:
                    if not manifest.complete:
                        combined = {r.package: r for r in (*page.requirements, *manifest.requirements)}
                        manifest = replace(manifest, requirements=tuple(combined.values()))
                    manifest = replace(manifest, game_versions=manifest.game_versions or page.game_versions)
            elif not stored:
                manifest = page
        payload.manifest = manifest
        versions = list(manifest.game_versions) if manifest else []
        # Rebuild from the page when a real archive supersedes cached metadata.
        deps = {d.source_id: d for d in payload.deps if not d.rule}
        payload.deps_ok = getattr(mod, "page_ok", payload.deps_ok)
        payload.build_tags = []
        conflicts = set(getattr(mod, "conflicts", []))
        if self.game == "factorio" and stored and not manifest:
            # The portal only describes its latest release, which may differ from the stored file.
            deps.clear()
            conflicts.clear()
            payload.deps_ok = False
        if self.game == "rimworld":
            if not versions:
                versions = [v for v in payload.tags if re.fullmatch(r"\d{1,4}\.\d{1,4}", v, re.ASCII)]
            for app in getattr(mod, "dlc_app_ids", ()):
                if key := RIMWORLD_DLC.get(app):
                    deps[key] = SourceDependency(key)
            if not manifest:
                payload.deps_ok = False
        if versions:
            payload.build_tags = [SourceTagGroup("Version", versions)]
        if manifest:
            payload.deps_ok &= manifest.complete
            if self.game == "factorio":
                deps.clear()
                conflicts.clear()
            if not self._merge(str(mod.item_id), manifest.requirements, deps, conflicts):
                payload.deps_ok = False
            conflicts.difference_update(deps)
        payload.deps = list(deps.values())
        payload.conflicts = sorted(conflicts - {str(mod.item_id)})

    def _merge(self, item, rules, deps, conflicts) -> bool:
        complete = True
        for rule in rules:
            target = self._target(rule)
            if not target:
                complete = False
                continue
            if target == item:
                continue
            if rule.kind == "conflict":
                conflicts.add(target)
                continue
            if target in deps and not deps[target].optional:
                rule = replace(rule, kind="required")
            if target in self.builtins:
                # The game installs these packages, so there is no OW build boundary.
                rule = replace(rule, operator="", version="")
            deps[target] = SourceDependency(target, rule.kind == "optional", rule)
        return complete

    def defer(self, mod_id: int, payload: ModPayload) -> None:
        if (
            self.game == "rimworld"
            and payload.manifest
            and not payload.deps_ok
            and any(not self._target(rule) for rule in payload.manifest.requirements)
        ):
            with self._lock:
                self._deferred[mod_id] = (
                    str(payload.mod.item_id),
                    payload.manifest.requirements,
                    payload.deps,
                    set(payload.conflicts or ()),
                )

    def resolved_after_scan(self):
        # Called after all workers join. A package from another archive may now be known.
        while self._deferred:
            mod_id, (item, rules, original, conflicts) = self._deferred.popitem()
            deps = {d.source_id: d for d in original}
            before = (dict(deps), set(conflicts))
            self._merge(item, rules, deps, conflicts)
            conflicts.difference_update(deps)
            if before != (deps, conflicts):
                yield mod_id, list(deps.values()), sorted(conflicts)
