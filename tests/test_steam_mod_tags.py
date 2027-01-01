import unittest

from steam.steam_mod import SteamMod


class SteamModTagParsingTests(unittest.TestCase):
    def test_from_html_parses_workshop_tag_groups(self) -> None:
        html = """
        <div class="workshopItemTitle">Example Mod</div>
        <div class="rightDetailsBlock">
            <div data-panel='{"type":"PanelGroup"}' class="workshopTags">
                <span class="workshopTagsTitle">Miscellaneous:&nbsp;</span>
                <a href="https://steamcommunity.com/workshop/browse/?appid=431960&amp;requiredtags[]=Approved">Approved</a>,
                <a href="https://steamcommunity.com/workshop/browse/?appid=431960&amp;requiredtags[]=Customizable">Customizable</a>
            </div>
            <div data-panel='{"type":"PanelGroup"}' class="workshopTags">
                <span class="workshopTagsTitle">Type:&nbsp;</span>
                <a href="https://steamcommunity.com/workshop/browse/?appid=431960&amp;requiredtags[]=Scene">Scene</a>
            </div>
            <div data-panel='{"type":"PanelGroup"}' class="workshopTags">
                <span class="workshopTagsTitle">Age Rating:&nbsp;</span>
                <a href="https://steamcommunity.com/workshop/browse/?appid=431960&amp;requiredtags[]=Everyone">Everyone</a>
            </div>
            <div data-panel='{"type":"PanelGroup"}' class="workshopTags">
                <span class="workshopTagsTitle">Genre:&nbsp;</span>
                <a href="https://steamcommunity.com/workshop/browse/?appid=431960&amp;requiredtags[]=Sci-Fi">Sci-Fi</a>
            </div>
            <div data-panel='{"type":"PanelGroup"}' class="workshopTags">
                <span class="workshopTagsTitle">Resolution:&nbsp;</span>
                <a href="https://steamcommunity.com/workshop/browse/?appid=431960&amp;requiredtags[]=1366+x+768">1366 x 768</a>
            </div>
            <div data-panel='{"type":"PanelGroup"}' class="workshopTags">
                <span class="workshopTagsTitle">Category:&nbsp;</span>
                <a href="https://steamcommunity.com/workshop/browse/?appid=431960&amp;requiredtags[]=Wallpaper">Wallpaper</a>
            </div>
        </div>
        """

        mod = SteamMod.from_html("3720384777", html)

        self.assertEqual(
            mod.tags,
            [
                "Approved",
                "Customizable",
                "Scene",
                "Everyone",
                "Sci-Fi",
                "1366 x 768",
                "Wallpaper",
            ],
        )
        self.assertEqual(
            [(group.name, group.tags) for group in mod.tag_groups],
            [
                ("Miscellaneous", ["Approved", "Customizable"]),
                ("Type", ["Scene"]),
                ("Age Rating", ["Everyone"]),
                ("Genre", ["Sci-Fi"]),
                ("Resolution", ["1366 x 768"]),
                ("Category", ["Wallpaper"]),
            ],
        )

    def test_generic_tags_block_is_not_a_group(self) -> None:
        html = """
        <div class="workshopItemTitle">Example Mod</div>
        <div class="rightDetailsBlock">
          <div data-panel='{"type":"PanelGroup"}' class="workshopTags">
            <span class="workshopTagsTitle">Vehicles:</span><a href="/workshop/browse/?requiredtags%5B%5D=Vehicle">Vehicle</a>
          </div>
          <div class="workshopTags">
            <span class="workshopTagsTitle">Tags:</span><a href="/workshop/browse/?requiredtags[]=v1.15.9">v1.15.9</a>
          </div>
        </div>
        """
        mod = SteamMod.from_html("3641064671", html)
        self.assertEqual(mod.tags, ["Vehicle", "v1.15.9"])
        self.assertEqual([(g.name, g.tags) for g in mod.tag_groups], [("Vehicles", ["Vehicle"])])


if __name__ == "__main__":
    unittest.main()
