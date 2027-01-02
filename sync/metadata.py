from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import aiohttp

from core.log_tags import tagged_logger
from core.telemetry import start_span
from ow.bbcode import bbcode_to_text, damaged_description, markdown_to_bbcode
from ow.ow_api import ApiClient
from steam.steam_api import steam_get_app_details
from steam.steam_mod import SteamMod
from sync.state import SourceModProtocol


OW_LOG = tagged_logger("ow")
STEAM_LOG = tagged_logger("steam")
PARSER_LOG = tagged_logger("parser")

RECENT_OW_EDIT_SECONDS = 7 * 24 * 60 * 60
DEPOTDOWNLOADER_MAX_DOWNLOAD_ATTEMPTS = 3
DEPOTDOWNLOADER_RETRY_BACKOFF_SECONDS = 5.0


def mod_text(
    api: ApiClient, source: str, title: str, description: str, summary: str = "",
) -> tuple[str, str, str] | None:
    """Render the same source fields for live imports and verified card repairs."""
    def render(text: str) -> str:
        if source == "factorio":
            return markdown_to_bbcode(text, base="https://mods.factorio.com/")
        return text or ""

    full = render(description)
    short = render(summary) if summary and summary != description else full
    if damaged_description(full) or damaged_description(short):
        return None
    fallback = title if full or source != "factorio" else ""
    return api.limit_mod_fields(title, bbcode_to_text(short) or fallback, full)


def recent_edit_window_label(seconds: int = RECENT_OW_EDIT_SECONDS) -> str:
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


class SteamModLoader:
    def __init__(self, timeout: int, language: str) -> None:
        self.timeout = int(timeout)
        self.language = language

    def load_batch(self, item_ids: List[str]) -> Dict[str, SourceModProtocol]:
        if not item_ids:
            return {}
        STEAM_LOG.info("Steam batch load: items=%s", len(item_ids))
        with start_span(
            "steam.load_batch",
            {
                "steam.items": len(item_ids),
                "steam.language": self.language,
            },
        ):
            return asyncio.run(self._load_sequential(item_ids))

    async def _load_sequential(self, item_ids: List[str]) -> Dict[str, SourceModProtocol]:
        timeout_cfg = aiohttp.ClientTimeout(total=self.timeout)
        results: Dict[str, SourceModProtocol] = {}
        async with aiohttp.ClientSession(timeout=timeout_cfg) as session:
            total = len(item_ids)
            for idx, item_id in enumerate(item_ids, start=1):
                start = time.monotonic()
                STEAM_LOG.info("Steam load %s/%s id=%s", idx, total, item_id)
                mod = SteamMod(item_id)
                ok = await mod.load(
                    timeout=self.timeout,
                    session=session,
                    language=self.language,
                )
                elapsed = time.monotonic() - start
                if not ok:
                    STEAM_LOG.warning(
                        "Steam page parse failed for %s (%.2fs)",
                        item_id,
                        elapsed,
                    )
                    continue
                STEAM_LOG.debug("Steam page loaded %s (%.2fs)", item_id, elapsed)
                results[str(item_id)] = mod
        return results


def _stringify_source_id(source_id: Any) -> str:
    rendered = str(source_id or "").strip()
    return rendered


def ensure_game(
    api: ApiClient,
    game_id: Optional[int],
    source_name: str,
    source_id: Any,
    language: str,
    timeout: int,
    *,
    source_details_loader=None,
) -> int:
    if source_details_loader is None:
        if source_name != "steam":
            raise RuntimeError(f"source_details_loader is required for non-steam source {source_name}")
        source_details_loader = steam_get_app_details
    with start_span(
        "ensure_game.resolve_or_create",
        {
            "ow.game_id": game_id or 0,
            f"{source_name}.source_id": source_id,
            f"{source_name}.language": language,
        },
    ):
        if game_id:
            game = api.get_game(game_id)
            existing_source_id = game.get("source_id")
            if source_name == "steam" and _stringify_source_id(existing_source_id) != _stringify_source_id(source_id):
                OW_LOG.warning(
                    "OW game source_id %s does not match %s source id %s",
                    existing_source_id,
                    source_name,
                    source_id,
                )
            return game_id

        games = api.list_games_by_source(source_name, source_id, 50)
        if games:
            return int(games[0]["id"])

        app_details = source_details_loader(source_id, language, timeout)
        game_id = api.add_game(
            app_details["name"],
            app_details["short"],
            app_details["description"],
        )
        api.edit_game_source(game_id, source_name, source_id)
        return game_id


def parse_ow_datetime(value: str | None) -> int:
    if not value:
        return 0
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def ow_last_edit_ts(ow_mod: Optional[Dict[str, Any]]) -> int:
    if not ow_mod:
        return 0
    latest = max(
        parse_ow_datetime(ow_mod.get(key))
        for key in ("created_at", "updated_at", "file_published_at", "file_replaced_at")
    )
    return latest


def ow_recent_edit(
    ow_mod: Optional[Dict[str, Any]],
    now_ts: int | None = None,
) -> bool:
    last_ts = ow_last_edit_ts(ow_mod)
    if last_ts <= 0:
        return False
    if now_ts is None:
        now_ts = int(time.time())
    return (now_ts - last_ts) < RECENT_OW_EDIT_SECONDS
