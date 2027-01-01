import unittest
from unittest.mock import Mock

from manifests import Manifest, Requirement
from ow.ow_api import OWClient
from sync.backfill import Entry, card_changes, clean_steam_links


class ArchiveBackfillTests(unittest.TestCase):
    def test_only_matching_link_hosts_are_removed(self):
        old = "[url=https://steamcommunity.com/linkfilter/?u=https%3A%2F%2Fdiscord.gg%2Fabc]Discord[/url][discord.gg]"
        fixed = "[url=https://discord.gg/abc]Discord[/url]"
        self.assertEqual(clean_steam_links(old), fixed)
        self.assertEqual(clean_steam_links(fixed), fixed)
        for text in (fixed + "[example.org]", "[code]" + old + "[/code]", "[url=invalid]x[/url][example.org]"):
            self.assertEqual(clean_steam_links(text), text)
        api = Mock()
        api.limit_mod_fields.return_value = ("Mod", "Discord", "")
        self.assertEqual(card_changes(api, dict(name="Mod", description=old, short_description=old),
                                      "steam", Manifest()), {"description": fixed, "short_description": "Discord"})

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
