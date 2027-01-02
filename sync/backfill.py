"""One-off, resumable import of verified manifest exports for existing mirror builds."""

from __future__ import annotations

import argparse
import gzip
import logging
import os
import re
import time
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import requests

from factorio.factorio_mod import FactorioModLoader
from manifests import Manifest
from ow.bbcode import damaged_description, normalize_link
from ow.ow_api import OWClient
from steam.steam_mod import _unwrap_steam_linkfilter_url
from sync.game_metadata import GameMetadata, ManifestMismatch, build_manifest, build_tags, manifest_repository
from sync.metadata import mod_text, parse_ow_datetime
from sync.relationships import TagManager

STEAM_APPS = {1: 573090, 2: 294100, 5: 108600}

_LINK = re.compile(r"\[url=([^\]\n]+)]((?:(?!\[url=|\[/url]).)*)\[/url](?:\[([a-z0-9._-]+\.[a-z0-9-]+)])?", re.I | re.S)
_CODE = re.compile(r"(\[code].*?\[/code])", re.I | re.S)


def clean_steam_links(text: str) -> str:
    """Strip only the generated suffix matching the actual link, outside code samples."""
    def link(match):
        raw, title, label = match.groups()
        target = normalize_link(raw, steam_link=_unwrap_steam_linkfilter_url)
        if not target:
            return match[0]
        url = urlsplit(target)
        suffix = f"[{label}]" if label and label.casefold() != url.hostname else ""
        return f"[url={target}]{title}[/url]{suffix}"

    return "".join(part if i % 2 else _LINK.sub(link, part) for i, part in enumerate(_CODE.split(text)))


@dataclass(frozen=True)
class Entry:
    mod: int
    build: int
    replaced: int
    item: str
    version: int
    published: int

    def path(self, root: Path) -> Path:
        return (root / str(self.replaced) if self.replaced else root) / f"{self.build}.zip"

    def matches(self, card, game, source, owner):
        builds = card.get("builds", [])
        return (
            card["id"] == self.mod and card.get("condition") == "published" and card.get("public") == 0
            and card.get("game_id") == game and card.get("source") == source and card.get("source_id") == self.item
            and (card.get("authors") or {}).get(str(owner), {}).get("owner")
            and len(builds) == 1 and builds[0]["id"] == self.build and builds[0]["version_id"] == self.version
            and builds[0]["status"] == "published"
            and parse_ow_datetime(builds[0].get("published_at")) == self.published
            and parse_ow_datetime(builds[0].get("file_replaced_at")) == self.replaced
        )


def manifest_for(game, entry, root):
    path = entry.path(root)
    if not path.is_file():
        return None
    try:
        return build_manifest(game, path, entry.item)
    except ManifestMismatch as exc:
        logging.warning("Ignoring build %d: %s", entry.build, exc)
        return None


def card_changes(api, card, source, manifest):
    changes = {}
    if source == "steam":
        old = card.get("description") or ""
        cleaned = clean_steam_links(old)
        summary = card.get("short_description") or ""
        repair_short = any(tag in summary for tag in ("[/", "[url=", "[img]", "[*]"))
        if cleaned != old or repair_short:
            fields = mod_text(api, source, card["name"], cleaned, cleaned or clean_steam_links(summary))
            if fields:
                _, short, full = fields
                # Never truncate an existing long description just to fix a link.
                if cleaned != old and full == cleaned:
                    changes["description"] = full
                if repair_short and short and short != summary:
                    changes["short_description"] = short
    if manifest and not card.get("git_url") and (repository := manifest_repository(manifest)):
        changes["git_url"] = repository
    return changes


class Importer:
    def __init__(self, api, game, directory, *, mirror_root=None):
        self.api = api
        self.game = game
        self.source = "steam" if game in STEAM_APPS else "factorio"
        self.root = directory
        self.metadata = GameMetadata(self.source, STEAM_APPS.get(game, 0), game, mirror_root or directory)
        self.metadata.preload(api)
        if self.metadata.builtins != self.metadata.local.keys():
            raise RuntimeError("Missing or ambiguous curated DLC cards")
        self.tags = TagManager(api, game, 50, enabled=True, prune=False)
        self.tags.preload()
        self.counters = Counter()
        self.targets = {key: value["id"] for key, value in self.metadata.local.items()}

    def index(self, entries):
        for entry in entries:
            if entry.item not in self.metadata.builtins:
                self.targets[entry.item] = entry.mod
            if self.source == "steam":
                data = manifest_for(self.metadata.game, entry, self.root)
                self.metadata._update_package(entry.item, data.package if data else "", data.aliases if data else ())

    def update_text(self, entry, card, data):
        changes = card_changes(self.api, card, self.source, data)
        if self.source == "factorio" and damaged_description(card.get("description") or ""):
            if not re.fullmatch(r"[\w -]{1,128}", entry.item, re.ASCII):
                return "bad_source_id"
            time.sleep(0.5)
            page = self.loader.load_batch([entry.item]).get(entry.item)
            if not page:
                return "no_page"
            if not page.description:
                return "no_description"
            fields = mod_text(self.api, self.source, card["name"], page.description, page.summary)
            if not fields or not fields[2]:
                return "unresolved_text"
            changes["description"] = fields[2]
        if changes:
            self.api.request("patch", f"/mods/{entry.mod}", json=changes).raise_for_status()
            self.counters["text_or_url"] += 1
        return "reviewed"

    def update_card(self, entry, card, data):
        build = card["builds"][0]
        if data and data.version and build["version_name"] != data.version:
            if not self.api.name_existing_release(
                entry.mod, entry.build, data.version, file_replaced_at=build.get("file_replaced_at")
            ):
                return "stale"
            self.counters["named"] += 1
        groups = build_tags(self.metadata.game, data, [tag["name"] for tag in card.get("tags", [])])
        if groups:
            changed, complete = self.tags.sync_build_tags(entry.mod, groups, build=build)
            self.counters["tag_unresolved"] += int(not complete)
            self.counters["tagged"] += int(changed)
        if data and self.metadata.game == "stormworks":
            # Stormworks has no module ID index or second pass for relations.
            self.metadata.remember_build(entry.item, data, entry.build, build.get("file_replaced_at"))
        changes = card_changes(self.api, card, self.source, data)
        if changes:
            self.api.request("patch", f"/mods/{entry.mod}", json=changes).raise_for_status()
            self.counters["text_or_url"] += 1
        return "reviewed" if data else "no_manifest"

    def update_rules(self, entry, card, data: Manifest | None):
        if not data:
            return "no_manifest"
        build = card["builds"][0]
        self.metadata.remember_build(entry.item, data, entry.build, build.get("file_replaced_at"))
        deps, conflicts = {}, set()
        if not self.metadata.merge_requirements(entry.item, data.requirements, deps, conflicts):
            self.counters["incomplete"] += 1
        desired = {self.targets[t]: d.rule for t, d in deps.items() if t in self.targets}
        bad = {self.targets[t]: "conflict" for t in conflicts if t in self.targets}
        self.counters["unresolved"] += len((deps.keys() | conflicts) - self.targets.keys())
        changes = self.api.relation_changes(entry.mod, build, desired, conflicts=False, prune=False)
        changes.extend(self.api.relation_changes(entry.mod, build, bad, conflicts=True, prune=False))
        if changes:
            self.api.apply_relation_changes(entry.mod, build, changes)
            self.counters["rules"] += len(changes)
        return "reviewed"

    def run(self, entries, stage, journal):
        done = set()
        if journal.exists():
            for line in journal.read_text().splitlines():
                if line.endswith(("\treviewed", "\tno_manifest", "\tstale")):
                    done.add(int(line.split("\t")[0]))
        pending = [row for row in entries if row.build not in done]
        update = {"cards": self.update_card, "rules": self.update_rules, "text": self.update_text}[stage]
        if stage == "text" and self.game == 10:
            self.loader = FactorioModLoader(25)
        with journal.open("a", buffering=1) as out:
            for i in range(0, len(pending), 25):
                batch = pending[i:i+25]
                fields = ["builds", "authors", "dates"]
                if stage == "cards" and self.source == "steam":
                    fields.append("tags")
                if stage in ("text", "cards"):
                    fields.extend(["short_description", "description"])
                response = self.api.request("get", "/mods", params={
                    "ids": [e.mod for e in batch], "include": fields, "page_size": len(batch),
                })
                response.raise_for_status()
                cards = {r["id"]: r for r in response.json()["items"]}
                for e in batch:
                    card = cards.get(e.mod)
                    state = "stale"
                    if card and e.matches(card, self.game, self.source, self.api.user_id):
                        try:
                            data = manifest_for(self.metadata.game, e, self.root) if stage != "text" else None
                            state = update(e, card, data)
                        except requests.HTTPError as error:
                            code = error.response.status_code
                            if code not in {400, 404, 409, 413, 422}:
                                raise
                            state = f"http_{code}"
                            logging.warning("build %d %s %s", e.build, state, error.response.text[:220])
                            self.counters["errors"] += 1
                    self.counters[state] += 1
                    print(e.build, state, sep="\t", file=out)
                    if self.counters["errors"] > max(10, (i+1)//50):
                        raise RuntimeError("Too many rejected changes")
                if i % 250 == 0 or i + 25 >= len(pending):
                    print(stage, len(done) + min(i+25, len(pending)), dict(self.counters), flush=True)
                time.sleep(0.35)


def selected_entries(entries: list[Entry], path: Path) -> list[Entry]:
    """Keep the full index for lookup, but restrict writes to the requested builds."""
    identifiers = {line.strip() for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()}
    if not identifiers or any(not re.fullmatch(r"[1-9][0-9]{0,18}", bid) for bid in identifiers):
        raise ValueError("Expected one positive build ID per line")
    selected = [entry for entry in entries if str(entry.build) in identifiers]
    if len(selected) != len(identifiers) or len({entry.build for entry in selected}) != len(identifiers):
        raise ValueError("Missing or repeated build in the game queue")
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("cards", "rules", "text"))
    parser.add_argument("--game", type=int, required=True, choices=(*STEAM_APPS, 10))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--mirror-root", type=Path, help="Seed the paused mirror's cache during rules import")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--pilot", action="store_true")
    selection.add_argument("--build-ids", type=Path, help="Restrict writes to these builds, one ID per line")
    args = parser.parse_args()
    root = args.root
    entries = []
    with gzip.open(root / "queue.gz", "rt") as queue:
        for line in queue:
            game, mod, bid, _, ts, source, vid, published = line.strip().split("\t")
            if int(game) == args.game:
                entries.append(Entry(int(mod), int(bid), int(ts), bytes.fromhex(source).decode(),
                                     int(vid), int(published)))
    api = OWClient(os.environ["OW_API_BASE"], os.environ["OW_LOGIN"], os.environ["OW_PASSWORD"],
                   timeout=45, retries=2, retry_backoff=3)
    api.login()
    api.load_limits()
    importer = Importer(api, args.game, root, mirror_root=args.mirror_root)
    if args.stage == "rules":
        if not (root / "extracted").exists():
            raise RuntimeError("Wait for the complete package index")
        importer.index(entries)
        api._version_boundary = lru_cache(maxsize=16384)(api._version_boundary)
    if args.build_ids:
        entries = selected_entries(entries, args.build_ids)
    if args.pilot:
        pilot = {99, 316, 1711, 2227, 3216, 107412, 107593}
        pilot.update({73785, 69102, 90175, 75738, 69862, 2345, 2352, 2354, 2404, 2424})
        if args.stage == "text":
            pilot.update({2, 20, 107354, 107434})
        entries = [e for e in entries if e.mod in pilot]
    importer.run(entries, args.stage, root / (args.stage + ".tsv"))


if __name__ == "__main__":
    main()
