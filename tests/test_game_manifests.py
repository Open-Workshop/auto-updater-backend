import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from zipfile import ZipFile

from factorio.factorio_mod import FactorioMod
from manifests import Manifest, Requirement, read_archive
from manifests.factorio import parse_info
from manifests.rimworld import parse
from ow.bbcode import bbcode_to_text, limit_description, markdown_to_bbcode
from steam.steam_mod import SteamMod, _clean_description
from sync.game_metadata import GameMetadata, workshop_id
from sync.state import ModPayload, SourceDependency

RIM = b"""<ModMetaData>
  <packageId>CETeam.CombatExtended</packageId>
  <modVersion>17.8.0.0</modVersion>
  <supportedVersions><li>1.6</li><li>1.7</li><li>1.7</li></supportedVersions>
  <modDependencies>
    <li><packageId>brrainz.harmony</packageId>
      <steamWorkshopUrl>steam://url/CommunityFilePage/2009463077</steamWorkshopUrl></li>
    <li><packageId>Ludeon.RimWorld.Biotech</packageId></li>
  </modDependencies>
  <incompatibleWith><li>Old.Mod</li></incompatibleWith>
  <loadBefore><li>Other.Mod</li></loadBefore>
  <loadAfter><li>Brrainz.Harmony</li><li>Ludeon.RimWorld</li></loadAfter>
  <forceLoadBefore><li>Forced.Mod</li></forceLoadBefore>
</ModMetaData>"""


def payload(mod):
    return ModPayload(
        mod, mod.title, "", "", mod.tags, mod.dependency_items, mod.page_ok, [], False, None, None, True
    )


class ManifestTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def archive(self, files):
        path = self.root / "item.zip"
        with ZipFile(path, "w") as archive:
            for name, value in files.items():
                archive.writestr(name, value)
        return path

    def test_rimworld_file_metadata_and_order(self):
        data = parse(b"\xef\xbb\xbf" + RIM)
        self.assertEqual(data.package, "ceteam.combatextended")
        self.assertEqual(data.version, "17.8.0.0")
        self.assertEqual(data.game_versions, ("1.6", "1.7"))
        rules = {r.package: r for r in data.requirements}
        self.assertNotIn("ludeon.rimworld", rules)
        self.assertEqual(rules["old.mod"].kind, "conflict")
        self.assertEqual(rules["brrainz.harmony"].order, "before")
        self.assertEqual(rules["brrainz.harmony"].kind, "required")
        self.assertEqual(
            rules["other.mod"], Requirement("other.mod", "optional", order="after", strength="recommended")
        )
        self.assertEqual(rules["forced.mod"].strength, "required")
        self.assertEqual(workshop_id(rules["brrainz.harmony"].url), "2009463077")
        self.assertEqual(workshop_id("https://steamcommunity.com/sharedfiles/filedetails/?id=123"), "123")
        self.assertFalse(workshop_id("https://example.com/sharedfiles/filedetails/?id=123"))

    def test_conditional_rules_never_become_global_requirements(self):
        source = b"""<ModMetaData><packageId>foo</packageId>
        <supportedVersions><li>1.5</li><li>1.6</li></supportedVersions>
        <modDependencies><li><packageId>common</packageId></li></modDependencies>
        <modDependenciesByVersion><v1.6>
          <li><packageId>common</packageId></li>
          <li><packageId>new</packageId></li>
        </v1.6></modDependenciesByVersion></ModMetaData>"""
        self.assertEqual([r.package for r in parse(source).requirements], ["common"])
        self.assertFalse(parse(source).complete)
        self.assertEqual(
            [r.package for r in parse(source.replace(b"<li>1.5</li>", b"")).requirements], ["common", "new"]
        )

    def test_factorio_expansion_features(self):
        self.assertEqual(
            parse_info({"quality_required": True}).requirements, (Requirement("space-age", "required"),)
        )
        self.assertFalse(parse_info({"quality_required": "false"}).requirements)
        self.assertFalse(parse_info({"dependencies": ["broken !!!"]}).complete)

    def test_archive_selection_and_limits(self):
        path = self.archive({"wrapper/ABOUT/about.XML": RIM, "wrapper/1.6/About/About.xml": b"wrong"})
        self.assertIsNone(read_archive("rimworld", path))
        self.assertEqual(read_archive("rimworld", path, root_only=False), parse(RIM))
        for files in [
            {"a/About/About.xml": RIM, "b/About/About.xml": RIM},
            {"../About/About.xml": RIM},
            {"About/About.xml": RIM + b" " * (512 * 1024)},
            {"About/About.xml": b"<!DOCTYPE a [<!ENTITY x 'test'>]><ModMetaData>&x;</ModMetaData>"},
            {"About/About.xml": b"<ModMetaData>"},
            {"About/About.xml": b"<unknown/>"},
        ]:
            with self.subTest(paths=list(files)):
                self.assertIsNone(read_archive("rimworld", self.archive(files)))
        self.assertIsNone(read_archive("factorio", self.archive({"info.json": b"[]"})))

    def test_scenario_recommends_installed_mods_but_respects_page_requirements(self):
        data = b"""<savedscenario><meta><gameVersion>1.6.4566 rev607</gameVersion>
        <modIds><li>ludeon.rimworld</li><li>Ludeon.RimWorld.Biotech</li><li>LIB.A</li>
        <li>lib.b</li><li>lib.a</li><li>unavailable</li></modIds>
        <modSteamIds><li>0</li><li>1826140</li><li>0</li><li>125</li><li>0</li><li>123</li></modSteamIds>
        </meta></savedscenario>"""
        game = GameMetadata("steam", 294100, 2, self.root)
        for item, package in (("123", "lib.a"), ("124", "lib.b"), ("125", "lib.b")):
            game.remember_build(item, Manifest(package=package), int(item), None)
        obj = payload(SteamMod("45", page_ok=True, dependency_items=[SourceDependency("123")]))
        game.enrich(obj, self.archive({"My Scenario.RSC": data}))
        self.assertEqual(obj.manifest.game_versions, ("1.6",))
        self.assertFalse(obj.manifest.version or obj.manifest.package or obj.deps_ok)
        self.assertEqual([r.package for r in obj.manifest.requirements],
                         ["ludeon.rimworld.biotech", "lib.a", "lib.b", "unavailable"])
        self.assertTrue(all(r.kind == "optional" and r.order is None for r in obj.manifest.requirements))
        self.assertEqual({dep.source_id: dep.optional for dep in obj.deps},
                         {"123": False, "125": True, "ludeon.rimworld.biotech": True})
        game.remember_build("45", obj.manifest, 300, None)
        cached = payload(obj.mod)
        cached.ow_mod = {"build_id": 300}
        game.enrich(cached)
        self.assertEqual(cached.deps, obj.deps)
        self.assertTrue(game.defer(300, cached))
        self.assertEqual(list(game.resolved_after_scan()), [(300, "45", obj.deps, [], False)])

    def test_legacy_scenario_only_uses_known_workshop_ids_and_never_core(self):
        data = b"""<savedscenario><meta><gameVersion>1.0.2408 rev123</gameVersion>
        <modIds><li>Core</li><li>818773962</li><li>123</li><li>456</li></modIds>
        <modNames><li>Core</li><li>HugsLib</li><li>Unknown</li><li>Self</li></modNames>
        </meta></savedscenario>"""
        game = GameMetadata("steam", 294100, 2, self.root)
        game.remember_build("818773962", Manifest(package="unlimitedhugs.hugslib"), 106, None)
        game.remember_build("456", Manifest(package="self"), 100, None)
        obj = payload(SteamMod("456", page_ok=True))
        game.enrich(obj, self.archive({"legacy.rsc": data}))
        self.assertEqual(obj.manifest.game_versions, ("1.0",))
        self.assertEqual([(d.source_id, d.optional) for d in obj.deps], [("818773962", True)])

    def test_scenario_root_priority_safety_and_unpaired_ids(self):
        data = b"""<savedscenario><meta><modIds><li>lib</li><li>two</li></modIds>
        <modSteamIds><li>123</li></modSteamIds></meta></savedscenario>"""
        expected = Manifest(requirements=(Requirement("lib", "optional"), Requirement("two", "optional")),
                            complete=False)
        for files, wanted in (
            ({"./a.rsc": data}, expected),
            ({"nested/a.rsc": data}, None),
            ({"a.rsc": data, "b.rsc": data}, None),
            ({"a.rsc": data, "About/About.xml": RIM}, parse(RIM)),
            ({"About/About.xml": RIM, "a.rsc": data}, parse(RIM)),
            ({"a.rsc": data, "About/About.xml": b"broken"}, None),
            ({"a.rsc": b"<!DOCTYPE savedscenario>" + data}, None),
            ({"a.rsc": b"<wrong/>"}, None),
            ({"a.rsc": data + b" " * (512 * 1024)}, None),
        ):
            with self.subTest(files=list(files)):
                self.assertEqual(read_archive("rimworld", self.archive(files)), wanted)
                path = self.root / "scenario.tar.zst"
                with tarfile.open(path, "w:zst") as archive:
                    for name, value in files.items():
                        entry = tarfile.TarInfo(name)
                        entry.size = len(value)
                        archive.addfile(entry, io.BytesIO(value))
                self.assertEqual(read_archive("rimworld", path), wanted)

    def test_workshop_does_not_promote_a_lone_nested_about(self):
        game = GameMetadata("steam", 294100, 2, self.root)
        obj = payload(SteamMod("123", page_ok=True))
        for subdir in ("1.5", "Common", "Bundled"):
            game.enrich(obj, self.archive({f"{subdir}/About/About.xml": RIM}))
            self.assertIsNone(obj.manifest)
            self.assertFalse(obj.deps_ok)

    def test_root_precedes_bundled_mods_and_version_overrides_in_any_order(self):
        for root_first in (True, False):
            entries = [("1.6/About/About.xml", b"old"), ("Bundled/About/About.xml", b"other"),
                       ("About/About.xml", RIM)]
            if root_first:
                entries.reverse()
            self.assertEqual(read_archive("rimworld", self.archive(dict(entries))), parse(RIM))
            path = self.root / "root.tar.zst"
            with tarfile.open(path, "w:zst") as archive:
                for name, value in entries:
                    entry = tarfile.TarInfo(name)
                    entry.size = len(value)
                    archive.addfile(entry, io.BytesIO(value))
            self.assertEqual(read_archive("rimworld", path), parse(RIM))
        roots = {"About/About.xml": RIM, "ABOUT/ABOUT.XML": RIM}
        self.assertIsNone(read_archive("rimworld", self.archive(roots)))

    def test_exported_archive(self):
        path = self.root / "101.tar.zst"
        with tarfile.open(path, "w:zst") as archive:
            entry = tarfile.TarInfo("./About/About.xml")
            entry.size = len(RIM)
            archive.addfile(entry, io.BytesIO(RIM))
        self.assertEqual(read_archive("rimworld", path), parse(RIM))

    def test_factorio_rules(self):
        info = parse_info(
            {
                "dependencies": [
                    "base >= 1.0",
                    "core",
                    "+ samples",
                    "(?) hidden",
                    "? opt",
                    "~ quiet > 1.0",
                    "normal <= 2.0.1",
                    "! other >= 1.0",
                ]
            }
        )
        rules = {r.package: r for r in info.requirements}
        self.assertEqual(len(rules), 6)
        for package in ("samples", "hidden", "opt"):
            self.assertEqual(rules[package].kind, "optional")
        self.assertEqual(rules["quiet"], Requirement("quiet", "required", ">", "1.0"))
        self.assertEqual(
            rules["normal"], Requirement("normal", "required", "<=", "2.0.1", "before", "required")
        )
        self.assertEqual(rules["other"], Requirement("other", "conflict"))

    def test_factorio_page_and_archive_same_release(self):
        data = {
            "name": "Mod",
            "version": "1.2.3",
            "factorio_version": "2.0",
            "dependencies": ["base", "quality >= 2.0", "! A", "? B"],
        }
        release = {
            "version": "1.2.3",
            "info_json": {"factorio_version": "2.0"},
            "released_at": "2025-01-01T00:00:00Z",
        }
        mod = FactorioMod.from_api_json("Mod", {"title": "Title", "releases": [release]})
        game = GameMetadata("factorio", 0, 10, self.root)
        obj = payload(mod)
        game.enrich(obj)
        self.assertEqual(obj.build_tags[0].tags, ["2.0"])
        self.assertEqual(mod.released_ts, 1735689600)
        self.assertFalse(FactorioMod.from_api_json("Mod", {"homepage": "https://example.com/wiki"}).git_url)
        game.enrich(obj, self.archive({"Mod_1.2.3/info.json": json.dumps(data)}))
        self.assertEqual(obj.manifest.version, "1.2.3")
        self.assertEqual(obj.deps[0].source_id, "quality")
        self.assertFalse(obj.deps[0].rule.version)
        self.assertTrue(obj.deps[1].optional)
        self.assertEqual(obj.conflicts, ["A"])
        game.remember_build(mod.item_id, obj.manifest, 42, None)
        cached = payload(mod)
        cached.ow_mod = {"build_id": 42}
        game.enrich(cached)
        self.assertEqual(cached.conflicts, ["A"])
        mod.version = "1.2.4"
        fresh = payload(mod)
        fresh.ow_mod = {"build_id": 43}
        game.enrich(fresh)
        self.assertFalse(fresh.conflicts)
        mod.version = "1.2.3"
        for bad in (dict(data, name="Other"), dict(data, version="1.2.4")):
            with self.assertRaises(RuntimeError):
                game.enrich(obj, self.archive({"info.json": json.dumps(bad)}))

    def test_workshop_dlc_page_and_archive_merge_then_cache(self):
        mod = SteamMod.from_html(
            "45",
            """
          <a class="apphub_sectionTab" href="https://steamcommunity.com/app/294100/"></a>
          <div class="requiredDLCItem"><div class="requiredDLCName">
          <a href="https://store.steampowered.com/app/1826140">Biotech</a>
          </div></div>""",
        )
        self.assertEqual(mod.app_id, "294100")
        self.assertEqual(mod.dlc_app_ids, ("1826140",))
        mod.updated_ts = 10
        obj = payload(mod)
        game = GameMetadata("steam", 294100, 2, self.root)
        game.enrich(obj)
        self.assertEqual(obj.deps, [SourceDependency("ludeon.rimworld.biotech")])
        game.enrich(obj, self.archive({"About/About.xml": RIM}))
        self.assertEqual({d.source_id for d in obj.deps}, {"ludeon.rimworld.biotech", "2009463077"})
        self.assertEqual(len(obj.deps), 2)
        self.assertFalse(obj.deps_ok)
        self.assertEqual(obj.build_tags[0].tags, ["1.6", "1.7"])
        game.remember_build(mod.item_id, obj.manifest, 42, None)
        game.defer(23, obj)
        other = payload(SteamMod("123", page_ok=True))
        other.manifest = Manifest(package="old.mod")
        game.remember_build(other.mod.item_id, other.manifest, int(other.mod.item_id), None)
        self.assertEqual(list(game.resolved_after_scan()), [(23, "45", obj.deps, ["123"], False)])
        read = payload(mod)
        read.ow_mod = {"build_id": 42}
        game.enrich(read)
        self.assertEqual(read.conflicts, ["123"])
        other.mod.item_id = "124"
        game.remember_build(other.mod.item_id, other.manifest, int(other.mod.item_id), None)
        game.enrich(read)
        self.assertFalse(read.conflicts)
        mod.updated_ts += 1
        game.enrich(read, use_cache=False)
        self.assertIsNone(read.manifest)
        self.assertFalse(read.build_tags)
        self.assertFalse(read.deps_ok)

    def test_resolved_archive_restores_completeness(self):
        game = GameMetadata("steam", 294100, 2, self.root)
        obj = payload(SteamMod("123", page_ok=True))
        game.enrich(obj)
        self.assertFalse(obj.deps_ok)
        game.enrich(
            obj, self.archive({"About/About.xml": b"<ModMetaData><packageId>foo</packageId></ModMetaData>"})
        )
        self.assertTrue(obj.deps_ok)

    def test_curated_dlc_same_game_only(self):
        game = GameMetadata("factorio", 0, 10, self.root)
        api = Mock()
        api.request.return_value.json.return_value = {"authors": {"1": {"owner": True}}}
        base = {"game_id": 10, "public": 0, "condition": "published", "authors": {"1": {"owner": True}}}
        api.get_mods_by_source_ids.return_value = [
            dict(base, id=1, source_id="quality"),
            dict(base, id=2, source_id="quality", authors={"2": {"owner": True}}),
            dict(base, id=3, source_id="space-age", game_id=3),
            dict(base, id=4, source_id="space-age", public=1),
            dict(base, id=5, source_id="recycler"),
            dict(base, id=6, source_id="recycler"),
        ]
        game.preload(api)
        self.assertEqual({key: value["id"] for key, value in game.local.items()}, {"quality": 1})


class DescriptionTests(unittest.TestCase):
    def test_host_is_ui_label_not_author_text(self):
        rendered = _clean_description("""<div class="workshopItemDescription"><div class="bb_h2">Links</div>
            <a class="bb_link" href="https://steamcommunity.com/linkfilter/?u=https%3A%2F%2Fgithub.com%2Fx%252By">GitHub</a><span class="bb_link_host">[github.com]</span>, [author]
            <br><strong>bold <i>nested</i></strong><br><span class="bb_spoiler">hidden</span>
            <script>bad()</script><a href="javascript:bad()">label</a></div>""")
        self.assertIn("[h2]Links[/h2]", rendered)
        self.assertIn("[url=https://github.com/x%2By]GitHub[/url], [author]", rendered)
        self.assertIn("[b]bold [i]nested[/i][/b]", rendered)
        self.assertIn("[spoiler]hidden[/spoiler]", rendered)
        self.assertNotIn("bad()", rendered)
        self.assertNotIn("[github.com]", rendered)
        self.assertNotIn("[url", bbcode_to_text(rendered))

    def test_linked_heading_and_banner_remain_clickable(self):
        rendered = _clean_description(
            '<a href="https://discord.gg/example"><div class="bb_h1">Mod Discord</div>'
            '<img src="https://example.com/image.png"></a>'
        )
        self.assertEqual(
            rendered,
            "[h1][url=https://discord.gg/example]Mod Discord[/url][/h1]\n"
            "[url=https://discord.gg/example][img]https://example.com/image.png[/img][/url]",
        )

    def test_markdown_assets_code_and_tables(self):
        rendered = markdown_to_bbcode(
            """## Header

[![preview](/logo.png)](/mod/name) and ~~old~~

| Col | Size |
| --- | --- |
| abc | 1 |

~~~py
    x = 1
    y = 2
~~~
""",
            base="https://mods.factorio.com/",
        )
        self.assertIn(
            "[url=https://mods.factorio.com/mod/name][img]https://mods.factorio.com/logo.png[/img][/url]",
            rendered,
        )
        self.assertIn("[strike]old[/strike]", rendered)
        self.assertIn("[td]Size[/td]", rendered)
        self.assertIn("[code]    x = 1\n    y = 2[/code]", rendered)
        self.assertNotIn("logo", bbcode_to_text(rendered))

    def test_truncation_does_not_break_links_or_images(self):
        text = "[list]\n[*] [b][url=https://example.com]hello[/url][/b]\n[*] [img]https://example.com/a.png[/img]\n[/list]\nfoo"
        for size in range(1, len(text)):
            result = limit_description(text, size)
            self.assertLessEqual(len(result), size)
            for tag in ("b", "img", "list", "url"):
                self.assertEqual(result.count("[" + tag), result.count("[/" + tag + "]"), (size, result))
            if "[img]" in result:
                self.assertIn("a.png[/img]", result)
