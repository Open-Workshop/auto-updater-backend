"""Regression cases for the regular mirror, with only the HTTP transport stubbed."""

import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from zipfile import ZipFile

from factorio.factorio_mod import FactorioMod
from manifests import Manifest, Requirement, read_archive
from sync.game_metadata import GameMetadata, build_tags
from ow.ow_api import OWClient
from steam.steam_mod import SteamMod
from sync.backfill import Entry, clean_steam_links, manifest_for
from sync.state import SyncOptions
from sync.syncer import ModSyncer


class MirrorImportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.api = OWClient("https://example.invalid", "mirror", "unused", 5)
        self.api.user_id = 2
        response = Mock(status_code=200)
        response.json.return_value = {"authors": {"2": {"owner": True}}}
        self.api.request = Mock(return_value=response)

    def syncer(self, mod, **current):
        options = SyncOptions(
            page_size=50, timeout=5, max_pages=1, start_page=1, max_items=1, page_delay=0,
            max_screenshots=0, public_mode=0, without_author=False, sync_tags=False, prune_tags=False,
            sync_dependencies=False, prune_dependencies=False, sync_resources=False, prune_resources=False,
            upload_resource_files=False, scrape_preview_images=False, scrape_required_items=False,
            force_required_item_id=None, language="english",
        )
        steam = isinstance(mod, SteamMod)
        mirror = ModSyncer(
            self.api, 294100 if steam else "factorio", 2 if steam else 10,
            self.root, self.root, self.root, None, options, parser_type="steam-workshop" if steam else "factorio",
        )
        mirror.mod_index.set(mod.item_id, {
            "id": 99, "source_id": mod.item_id, "condition": "published", "build_id": 42,
            "file_published_at": "2026-03-01T10:00:00", **current,
        })
        return mirror

    def send(self, mirror, mod):
        payload = mirror._build_payload(mod, mod.item_id)
        self.assertIsNotNone(payload)
        mirror._process_metadata_update(mod.item_id, payload)
        calls = [c for c in self.api.request.call_args_list if c.args[0] != "get"]
        self.assertEqual([c.args for c in calls], [("patch", "/mods/99")])
        self.api.request.reset_mock()
        return calls[0].kwargs["json"]

    def steam(self, html):
        return SteamMod.from_html("45", '<div class="workshopItemTitle">Combat Extended</div>'
                                  f'<div class="workshopItemDescription">{html}</div>')

    def portal(self, description):
        return FactorioMod.from_api_json("ships_of_fools", {
            "title": "Ships of Fools", "description": description, "summary": "**A ship**",
            "releases": [{"version": "0.17.0", "released_at": "2025-01-01T00:00:00Z",
                          "info_json": {"version": "0.17.0", "factorio_version": "2.0", "dependencies": ["new"]}}],
        })

    def test_untagged_workshop_item_still_has_stats_and_no_changelog_tag(self):
        html = """
          <div class="workshopItemTitle">RimTalk JSON &amp; Color Fix</div>
          <div class="rightDetailsBlock">
            <div class="detailsStatsContainerRight">
              <div class="detailsStatRight">54.404 KB</div>
              <div class="detailsStatRight">9 Jan, 2026 @ 10:14am</div>
              <div class="detailsStatRight">10 Jan, 2026 @ 12:10am</div>
            </div>
            <span class="change_note_link">
              <a href="https://steamcommunity.com/sharedfiles/filedetails/changelog/3642914605">( view )</a>
            </span>
          </div><div class="rightDetailsBlock"><a href="/id/author">Author</a></div>
        """
        mod = SteamMod.from_html("3642914605", html)
        self.assertEqual(mod.tags, [])
        self.assertEqual(mod.tag_groups, [])
        self.assertEqual(mod.size_text, "54.404 KB")
        self.assertGreater(mod.updated_ts, mod.created_ts)
        self.assertGreater(mod.created_ts, 0)
        self.assertEqual(self.syncer(mod)._build_payload(mod, mod.item_id).tags, [])

    def test_only_workshop_tag_filters_count_in_flat_and_grouped_blocks(self):
        html = """
          <div class="rightDetailsBlock">
            <a href="https://steamcommunity.com/workshop/browse/?appid=294100&amp;requiredtags%5B%5D=Mod">Mod</a>
            <a href="/workshop/browse/?appid=294100">Browse all</a>
            <a href="https://example.org/workshop/browse/?requiredtags[]=x">External</a>
            <div class="workshopTags">
              <span class="workshopTagsTitle">Vehicles:</span>
              <a href="/workshop/browse/?requiredtags[]=Vehicle">Vehicle</a>
              <a href="/sharedfiles/filedetails/changelog/45">( посмотреть )</a>
            </div>
          </div>
        """
        mod = SteamMod.from_html("45", html)
        self.assertEqual(mod.tags, ["Mod", "Vehicle"])
        self.assertEqual([(group.name, group.tags) for group in mod.tag_groups], [("Vehicles", ["Vehicle"])])

    def test_workshop_links_through_normal_update_and_reimport(self):
        old = "[url=https%3A%2F%2Fgithub.com%2Ffoo%3Fx%3Da%252Fb]GitHub[/url][github.com]"
        expected = "[url=https://github.com/foo?x=a%2Fb]GitHub[/url]"
        self.assertEqual(clean_steam_links(old), expected)
        for href in (
            "https%3A%2F%2Fgithub.com%2Ffoo%3Fx%3Da%252Fb",
            "https://steamcommunity.com/linkfilter/?u=https%253A%252F%252Fgithub.com%252Ffoo%253Fx%253Da%25252Fb",
            "https://github.com/foo?x=a%2Fb",
        ):
            with self.subTest(href=href):
                mod = self.steam(f'<a href="{href}">GitHub</a><span class="bb_link_host">[github.com]</span>')
                mirror = self.syncer(mod)
                data = self.send(mirror, mod)
                self.assertEqual(data["description"], expected)
                self.assertEqual(data["short_description"], "GitHub")
                self.assertEqual(self.send(mirror, mod), data)

    def test_encoded_plain_text_link_and_malformed_redirect(self):
        mod = self.steam("https://steamcommunity.com/linkfilter/?u=https%253A%252F%252Fdiscord.gg%252Fabc"
                         '<br><a href="https://steamcommunity.com/linkfilter/?u=javascript%3Avoid">label</a>')
        data = self.send(self.syncer(mod), mod)
        self.assertEqual(data["description"], "https://discord.gg/abc\nlabel")

    def test_portal_badge_and_summary_round_trip(self):
        badge = "https://img.shields.io/badge/Discord-%235865F2.svg?style=for-the-badge&logo=discord&logoColor=white"
        mod = self.portal(f"[![Discord]({badge})](https://discord.gg/RTjVKhnPT3)")
        mirror = self.syncer(mod)
        data = self.send(mirror, mod)
        self.assertEqual(data["description"], f"[url=https://discord.gg/RTjVKhnPT3][img]{badge}[/img][/url]")
        self.assertEqual(data["short_description"], "A ship")
        self.assertEqual(self.send(mirror, mod), data)

    def test_regression_does_not_replace_a_good_description(self):
        for mod in (self.portal("@@MDPLACEHOLDER_1@@"), self.steam("[url=https%3A%2F%2Ftest]test[/url]")):
            self.assertIsNone(self.syncer(mod)._build_payload(mod, mod.item_id))
        self.api.request.assert_not_called()
        mod = self.portal("`@@MDPLACEHOLDER_1@@`")
        self.assertIn("`@@MDPLACEHOLDER_1@@`", self.send(self.syncer(mod), mod)["description"])

    def test_only_the_installed_root_describes_a_workshop_item(self):
        entry = Entry(99, 42, 0, "45", 2, 0)
        mod = self.steam("Music Manager")
        mirror = self.syncer(mod)
        root = "<ModMetaData><packageId>root.mod</packageId></ModMetaData>"
        junk = "<ModMetaData><packageId>wrong</packageId><modVersion>9.9</modVersion></ModMetaData>"
        for installed in (True, False):
            with ZipFile(entry.path(self.root), "w") as archive:
                for folder in ("1.3", "1.4", "1.5", "1.6", "Bundled", "Common"):
                    archive.writestr(folder + "/About/About.xml", junk)
                if installed:
                    archive.writestr("About/About.xml", root)
            payload = mirror._build_payload(mod, mod.item_id)
            mirror._apply_manifest(payload, entry.path(self.root))
            self.assertEqual(payload.manifest, manifest_for("rimworld", entry, self.root))
            self.assertEqual(payload.manifest.package if payload.manifest else None, "root.mod" if installed else None)
            self.assertFalse(payload.mod.version)

    def test_old_build_never_inherits_a_new_portal_version_or_dependencies(self):
        mod = self.portal("Updated text")
        mirror = self.syncer(mod)
        old = Manifest(package=mod.item_id, version="0.16.0", requirements=(Requirement("old", "required"),))
        mirror.metadata.remember_build(mod.item_id, old, 42, None)
        payload = mirror._build_payload(mod, mod.item_id)
        self.assertEqual([d.source_id for d in payload.deps], ["old"])
        self.assertEqual(payload.manifest.version, "0.16.0")
        for changed in ({"build_id": 50}, {"file_replaced_at": "2026-04-04T01:02:03"}):
            mod = self.portal("Updated text")
            mirror = self.syncer(mod, **changed)
            payload = mirror._build_payload(mod, mod.item_id)
            self.assertIsNone(payload.manifest)
            self.assertFalse(payload.deps_ok)
            self.assertFalse(payload.deps or payload.build_tags)
            self.send(mirror, mod)

    def test_new_archive_after_old_export_checks_package_and_release(self):
        mod = self.portal("New file")
        mirror = self.syncer(mod, file_published_at="2024-01-01T00:00:00")
        mirror.metadata.remember_build(mod.item_id, Manifest(package=mod.item_id, version="0.16.0"), 42, None)
        payload = mirror._build_payload(mod, mod.item_id)
        self.assertEqual(payload.mod.version, "0.17.0")
        path = self.root / "archive.zip"
        for version in ("0.16.0", "0.17.0"):
            with ZipFile(path, "w") as archive:
                archive.writestr("ships_of_fools_0.17.0/info.json", json.dumps({
                    "name": mod.item_id, "version": version, "dependencies": ["quality"],
                }))
            if version == "0.16.0":
                with self.assertRaises(RuntimeError):
                    mirror._apply_manifest(payload, path)
            else:
                mirror._apply_manifest(payload, path)
                self.assertEqual([d.source_id for d in payload.deps], ["quality"])

    def read_game(self, game, files):
        path = self.root / "multifile.zip"
        with ZipFile(path, "w") as archive:
            for name, value in files.items():
                archive.writestr(name, value)
        return read_archive(game, path)

    def test_zomboid_branches_do_not_turn_game_version_into_release(self):
        # Same module in multiple branches, with independent game constraints.
        base = "id=Combat\nversion=42\nincompatible=\\Other\nrequire=\\Core\n"
        m = self.read_game("zomboid", {
            "mods/A/common/mod.info": "id=Overridden\nrequire=Unused",
            "mods/A/42.12/mod.info": base + "versionMin=42.12\nloadModAfter=Core",
            "mods/A/42.16/mod.info": base + "versionMin=42.16\nrequire=Extras",
            "mods/A/backup/mod.info": "id=Ignore",
        })
        self.assertEqual((m.package, m.aliases, m.version, m.game_versions), ("Combat", (), "", ("Build 42",)))
        self.assertEqual(m.requirements, (Requirement("Core", "required"), Requirement("Other", "conflict")))
        self.assertFalse(m.complete)
        self.assertEqual(build_tags("zomboid", m, ["Build 41"])[0].tags, ["Build 42"])

    def test_zomboid_module_index_after_restart_and_duplicate_target(self):
        game = GameMetadata("steam", 108600, 5, self.root)
        m = self.read_game("zomboid", {
            "mods/A/mod.info": "id=Core\nmodversion=1.1\nrequire=Bridge",
            "mods/A/42/mod.info": "id=Core\nmodversion=1.1",
            "mods/B/common/mod.info": "id=Bridge\nrenamedFromId=Legacy\nmodversion=1.1",
        })
        self.assertEqual(m.version, "1.1")
        self.assertEqual(m.game_versions, ("Build 41", "Build 42"))
        self.assertFalse(m.requirements)
        for _ in range(2):
            game.remember_build("101", m, 35, None)
        game = GameMetadata("steam", 108600, 5, self.root)
        game.preload(self.api)
        self.api.request.assert_not_called()
        for key in ("Bridge", "Core", "Legacy"):
            self.assertEqual(game._target(Requirement(key, "required")), "101")
        game.remember_build("102", Manifest(package="Bridge"), 36, None)
        rule = Requirement("Bridge", "required")
        self.assertEqual(game._target(rule), "")
        game.forget("101")
        self.assertEqual(game._target(rule), "102")
        self.assertEqual(game._target(Requirement("Legacy", "optional")), "")

    def test_zomboid_order_and_inconsistent_release(self):
        rules = "id=A\nrequire=Lib,\\A\nloadModAfter=Lib\nloadModBefore=Extra\n"
        m = self.read_game("zomboid", {
            "mods/A/mod.info": rules + "modversion=1",
            "mods/A/42/mod.info": rules + "modversion=2",
        })
        self.assertFalse(m.version)
        self.assertEqual(m.requirements, (
            Requirement("Extra", "optional", order="after", strength="required"),
            Requirement("Lib", "required", order="before", strength="required"),
        ))

    def test_stormworks_header_types_and_repeated_build_tags(self):
        for path, data, tag in [
            ("vehicle.xml", '<vehicle data_version="3" bodies_id="4">' + " " * 20000, "Vehicle"),
            ("microcontroller.xml", '<microprocessor name="Clock"/>', "Microcontroller"),
            ("language.xml", '<meta name="example"/>', "Language"),
            ("playlist/playlist.xml", '<playlist file_store="3"/>', "Mission"),
            ("mod.xml", '<mod name="Demo" workshop_id="45"/>', "Mod"),
        ]:
            with self.subTest(path=path):
                data = self.read_game("stormworks", {path: data, "script.lua": "ignored"})
                self.assertEqual(data, Manifest(content_tags=(tag,)))
                groups = build_tags("stormworks", data, ["Weapons", "v1.15.10"])
                self.assertEqual([g.tags for g in groups], [["v1.15.10"], [tag]])
        self.api._mirror_build = Mock(return_value={"id": 20, "tag_ids": [32, 621]})
        self.api.sync_build_tags(5, [32, 621], {32})
        self.api.request.assert_not_called()

    def test_multi_manifest_limits(self):
        for game, files in [
            ("zomboid", {"mods/X/mod.info": "name=No ID"}),
            ("zomboid", {"mods/X/mod.info": "id=A\n" + " " * 65536}),
            ("zomboid", {"mods/X/mod.info": "id=A", "mods/x/MOD.INFO": "id=B"}),
            ("zomboid", {"mods/../mod.info": "id=A"}),
            ("stormworks", {"vehicle.xml": "<vehicle "}),
            ("stormworks", {"vehicle.xml": "<other/>"}),
            ("stormworks", {"mod.xml": "<mod>"}),
            ("stormworks", {"mod.xml": "<!DOCTYPE mod><mod/>"}),
            ("stormworks", {"script.lua": "ignored"}),
        ]:
            self.assertIsNone(self.read_game(game, files))

    @unittest.skipUnless(sys.version_info >= (3, 14), "tar.zst needs Python 3.14")
    def test_multifile_export_tar(self):
        path = self.root / "game.tar.zst"
        with tarfile.open(path, "w:zst") as tar:
            for name, raw in [("mods/Demo/42/mod.info", b"id=A"), ("vehicle.xml", b"<vehicle/>")]:
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                tar.addfile(info, io.BytesIO(raw))
        self.assertEqual(read_archive("zomboid", path).package, "A")
        self.assertEqual(read_archive("stormworks", path).content_tags, ("Vehicle",))


if __name__ == "__main__":
    unittest.main()
