"""Resolve game-native packages against the current mirror and the OW catalogue."""

from __future__ import annotations

import json
import logging
import re
import threading
from collections import defaultdict
from dataclasses import asdict, dataclass, replace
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


STEAM_GAMES = {294100: "rimworld", 108600: "zomboid", 573090: "stormworks"}
INDEXED_GAMES = {"rimworld", "zomboid"}


class ManifestMismatch(RuntimeError):
    """The file belongs to a different mod or release."""


def build_manifest(game: str, path: Path, item: str, *, release: str = "") -> Manifest | None:
    data = read_archive(game, path)
    if data and game == "factorio" and (
        data.package != item or (release and data.version and data.version != release)
    ):
        raise ManifestMismatch(f"Factorio archive identity mismatch for {item} {release}")
    return data


def manifest_repository(data: Manifest) -> str:
    return data.homepage if re.fullmatch(
        r"https://(?:github\.com|gitlab\.com|codeberg\.org)/[\w.-]+/[\w./-]+", data.homepage
    ) else ""


def build_tags(game: str, manifest: Manifest | None, page_tags: list[str]) -> list[SourceTagGroup]:
    versions = list(manifest.game_versions) if manifest else []
    if not versions:
        pattern = {
            "rimworld": r"\d{1,4}\.\d{1,4}",
            "zomboid": r"Build 4[0-2]",
            "stormworks": r"v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}[a-z]?",
        }.get(game)
        if pattern:
            versions = [v for v in page_tags if re.fullmatch(pattern, v, re.ASCII)]
    groups = [SourceTagGroup("Version", versions)] if versions else []
    if manifest and manifest.content_tags:
        groups.append(SourceTagGroup("", list(manifest.content_tags)))
    return groups


@dataclass(frozen=True)
class PendingRules:
    item: str
    requirements: tuple[Requirement, ...]
    page_deps: tuple[SourceDependency, ...]
    page_conflicts: tuple[str, ...]
    complete: bool


class GameMetadata:
    def __init__(self, source: str, app_id: int, game_id: int, root: Path):
        self.game = STEAM_GAMES.get(app_id, "") if source == "steam" else ""
        if source == "factorio":
            self.game = "factorio"
        self.game_id = game_id
        self.directory = root / "manifests" / str(game_id) / source
        self.builtins = {"rimworld": set(RIMWORLD_DLC.values()), "factorio": FACTORIO_DLC}.get(self.game, set())
        self.local: dict[str, dict] = {}
        self._packages: dict[str, set[str]] = defaultdict(set)
        self._index: dict[str, tuple[str, ...]] = {}
        self._needs_explicit_target: set[str] = set()
        self._lock = threading.Lock()
        self._deferred: dict[int, PendingRules] = {}

    def preload(self, api):
        if self.game in INDEXED_GAMES:
            for path in self.directory.glob("*.json"):
                if path.stem.isdecimal():
                    entry = self._cached(path.stem)
                    if entry and entry.get("package"):
                        self._update_package(
                            path.stem, entry["package"], tuple(entry.get("aliases", ())),
                            complete=entry.get("complete") is True,
                        )
        if not self.builtins:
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

    def _cache_path(self, item: str) -> Path:
        # Never use an external package name as a filesystem path.
        key = item if item.isascii() and item.isdecimal() else sha256(item.encode()).hexdigest()
        return self.directory / f"{key}.json"

    def _cached(self, item: str) -> dict:
        try:
            data = json.loads(self._cache_path(item).read_bytes())
            if (not isinstance(data, dict) or not isinstance(data.get("requirements"), list)
                    or not isinstance(data.get("game_versions"), list) or not isinstance(data.get("build"), int)
                    or any(not isinstance(data.get(key, []), list)
                           or not all(isinstance(v, str) for v in data.get(key, []))
                           for key in ("aliases", "content_tags"))
                    or not isinstance(data.get("package", ""), str) or "replaced" not in data):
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
        self.index_manifest(item, manifest)

    def index_manifest(self, item: str, manifest: Manifest | None) -> None:
        if manifest is None:
            self._update_package(item, "")
        else:
            self._update_package(item, manifest.package, manifest.aliases, complete=manifest.complete)

    def _update_package(
        self, item: str, package: str, aliases: tuple[str, ...] = (), *, complete: bool = False,
    ) -> None:
        if self.game not in INDEXED_GAMES:
            return
        with self._lock:
            self._needs_explicit_target.discard(item)
            for previous in self._index.pop(item, ()):
                self._packages[previous].discard(item)
            if package:
                # A module inside a heterogeneous server pack does not identify the
                # pack as its publisher. Still count it when detecting duplicate IDs.
                if self.game == "zomboid" and aliases and not complete:
                    self._needs_explicit_target.add(item)
                self._index[item] = (package, *aliases)
                for key in self._index[item]:
                    self._packages[key].add(item)

    def _target(self, rule: Requirement) -> str:
        if rule.package in self.builtins or self.game == "factorio":
            return rule.package
        explicit = workshop_id(rule.url)
        with self._lock:
            if explicit:
                # Legacy scenario files name the Workshop item instead of a package.
                # Modern files provide both IDs, so require them to agree.
                if rule.kind == "optional":
                    packages = self._index.get(explicit, ())
                    return explicit if packages and (rule.package == explicit or rule.package in packages) else ""
                return explicit if rule.package in self._index.get(explicit, (rule.package,)) else ""
            candidates = self._packages.get(rule.package)
            if not candidates or len(candidates) != 1:
                return ""
            item = next(iter(candidates))
            return "" if item in self._needs_explicit_target else item

    def _current_manifest(self, item, ow_mod):
        entry = self._cached(item)
        if (not entry or entry.pop("build") != ow_mod["build_id"]
                or entry.pop("replaced") != ow_mod.get("file_replaced_at")):
            return None
        try:
            for key in ("game_versions", "content_tags", "aliases"):
                entry[key] = tuple(entry.get(key, ()))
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
            manifest = build_manifest(self.game, path, mod.item_id, release=getattr(mod, "version", ""))
        elif stored:
            manifest = self._current_manifest(str(mod.item_id), payload.ow_mod)
        if self.game == "factorio":
            if manifest:
                if manifest.package != mod.item_id:
                    raise ManifestMismatch(f"Factorio cache identity mismatch for {mod.item_id}")
                if page and manifest.version == mod.version:
                    if not manifest.complete:
                        combined = {r.package: r for r in (*page.requirements, *manifest.requirements)}
                        manifest = replace(manifest, requirements=tuple(combined.values()))
                    manifest = replace(manifest, game_versions=manifest.game_versions or page.game_versions)
            elif not stored:
                manifest = page
        payload.manifest = manifest
        # Rebuild from the page when a real archive supersedes cached metadata.
        original = payload.page_deps if payload.page_deps is not None else payload.deps
        deps = {d.source_id: d for d in original if not d.rule}
        payload.deps_ok = getattr(mod, "page_ok", payload.deps_ok)
        payload.build_tags = build_tags(self.game, manifest, payload.tags)
        conflicts = set(getattr(mod, "conflicts", []))
        if self.game == "factorio" and stored and not manifest:
            # The portal only describes its latest release, which may differ from the stored file.
            deps.clear()
            conflicts.clear()
            payload.deps_ok = False
        if self.game == "rimworld":
            for app in getattr(mod, "dlc_app_ids", ()):
                if key := RIMWORLD_DLC.get(app):
                    deps[key] = SourceDependency(key)
        if self.game in INDEXED_GAMES:
            payload.page_deps = tuple(deps.values())
            if not manifest:
                payload.deps_ok = False
        if manifest:
            payload.deps_ok &= manifest.complete
            if self.game == "factorio":
                deps.clear()
                conflicts.clear()
            if not self.merge_requirements(str(mod.item_id), manifest.requirements, deps, conflicts):
                payload.deps_ok = False
        payload.deps = list(deps.values())
        payload.conflicts = sorted(conflicts - {str(mod.item_id)})

    def merge_requirements(self, item, rules, deps, conflicts) -> bool:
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
        conflicts.difference_update(deps)
        conflicts.discard(item)
        return complete

    def defer(self, mod_id: int, payload: ModPayload) -> bool:
        # A unique match can become ambiguous when a later file declares the same ID.
        data = payload.manifest
        if self.game not in INDEXED_GAMES or not data or not any(
            rule.package not in self.builtins for rule in data.requirements
        ):
            return False
        with self._lock:
            self._deferred[mod_id] = PendingRules(
                str(payload.mod.item_id), data.requirements, payload.page_deps or (),
                tuple(getattr(payload.mod, "conflicts", ())), payload.mod.page_ok and data.complete,
            )
        return True

    def resolved_after_scan(self):
        # Resolve again from the page, without tentative matches from earlier in the scan.
        while self._deferred:
            mod_id, pending = self._deferred.popitem()
            deps = {d.source_id: d for d in pending.page_deps}
            conflicts = set(pending.page_conflicts)
            resolved = self.merge_requirements(pending.item, pending.requirements, deps, conflicts)
            yield mod_id, pending.item, list(deps.values()), sorted(conflicts), resolved and pending.complete
