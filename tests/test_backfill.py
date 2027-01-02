import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from manifests import Manifest, Requirement
from ow.ow_api import OWClient
from sync.backfill import Entry, Importer, card_changes, clean_steam_links, selected_entries


class ArchiveBackfillTests(unittest.TestCase):
    def test_targeted_backfill_never_falls_back_to_all_builds(self):
        entries = [Entry(10, 7, 0, "test", 4, 10), Entry(11, 8, 0, "target", 5, 10)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "builds.txt"
            path.write_text("7\n7\n")
            self.assertEqual(selected_entries(entries, path), entries[:1])
            self.assertEqual(len(entries), 2)
            for content in ("", "7\n0", "7\n9", "8xyz"):
                path.write_text(content)
                with self.assertRaises(ValueError):
                    selected_entries(entries, path)

    def test_only_matching_link_hosts_are_removed(self):
        old = "[url=https://steamcommunity.com/linkfilter/?u=https%3A%2F%2Fdiscord.gg%2Fabc]Discord[/url][discord.gg]"
        fixed = "[url=https://discord.gg/abc]Discord[/url]"
        self.assertEqual(clean_steam_links(old), fixed)
        self.assertEqual(clean_steam_links(fixed), fixed)
        for text in (fixed + "[example.org]", "[code]" + old + "[/code]", "[url=invalid]x[/url][example.org]"):
            self.assertEqual(clean_steam_links(text), text)
        api = Mock()
        api.limit_mod_fields.side_effect = lambda *args: args
        self.assertEqual(card_changes(api, dict(name="Mod", description=old, short_description=old),
                                      "steam", Manifest()), {"description": fixed, "short_description": "Discord"})

    def test_double_escaped_legacy_workshop_link(self):
        old = "[url=https%3A%2F%2Fgithub.com%2Ffoo%2Fbar%3Fq%3Da%252Fb]GitHub[/url][github.com]"
        self.assertEqual(clean_steam_links(old), "[url=https://github.com/foo/bar?q=a%2Fb]GitHub[/url]")
        bad = "[url=https%3A%2F%2Fbad.host%0A%5D]x[/url]"
        self.assertEqual(clean_steam_links(bad), bad)

    @patch("sync.backfill.time.sleep")
    def test_portal_placeholder_refresh_only_patches_description(self, _sleep):
        api = Mock()
        api.limit_mod_fields.side_effect = lambda *args: args
        importer = object.__new__(Importer)
        importer.source, importer.api, importer.loader = "factorio", api, Mock()
        importer.counters = {"text_or_url": 0}
        importer.loader.load_batch.return_value = {
            "test": Mock(summary="", description="[![Discord](https://img.example/b)](https://discord.gg/f)")
        }
        entry = Entry(10, 7, 0, "test", 4, 10)
        state = importer.update_text(entry, {"name": "Mod", "description": "@@MDPLACEHOLDER_1@@"}, None)
        self.assertEqual(state, "reviewed")
        api.request.assert_called_once_with("patch", "/mods/10", json={
            "description": "[url=https://discord.gg/f][img]https://img.example/b[/img][/url]"
        })

    def test_snapshot_matches_owner_build_and_file_generation(self):
        row = Entry(10, 7, 0, "test", 4, 10)
        build = dict(id=7, version_id=4, status="published", published_at="1970-01-01T00:00:10")
        card = dict(id=10, game_id=3, source="factorio", source_id="test", condition="published",
                    public=0, builds=[build], authors={"42": {"owner": True}})
        self.assertTrue(row.matches(card, 3, "factorio", 42))
        for changed in (dict(card, source_id="wrong"), dict(card, game_id=4), dict(card, public=1),
                        dict(card, authors={}), dict(card, builds=[build, build])):
            self.assertFalse(row.matches(changed, 3, "factorio", 42))
        build["file_replaced_at"] = "1970-01-01T00:00:20"
        self.assertFalse(row.matches(card, 3, "factorio", 42))

    def test_load_hint_alone_never_downgrades_required_page_rule(self):
        client = OWClient("https://example.org", "test", "secret", 5)
        build = {"relations": [{"id": 8, "kind": "required", "target_mod_id": 11}]}
        desired = {11: Requirement("m", "optional", order="before", strength="recommended")}
        changes = client.relation_changes(7, build, desired, conflicts=False, prune=False)
        self.assertEqual(changes, [("update", {"id": 8, "target_load_order": "before",
                                               "order_strength": "recommended"})])

    def test_incomplete_input_does_not_contradict_an_existing_rule(self):
        client = OWClient("https://example.org", "test", "secret", 5)
        for kind in ("required", "conflict", "unstable"):
            build = {"relations": [{"id": 8, "kind": kind, "target_mod_id": 11}]}
            conflict = kind == "required"
            wanted = "conflict" if conflict else Requirement("m", "required")
            self.assertEqual(client.relation_changes(7, build, {11: wanted}, conflicts=conflict, prune=False), [])
