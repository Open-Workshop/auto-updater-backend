from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple
from urllib.parse import parse_qs, urlparse

import aiohttp
import requests
from aiohttp_socks import ProxyConnector
from aiohttp_socks._errors import ProxyConnectionError, ProxyError, ProxyTimeoutError
from selectolax.lexbor import LexborHTMLParser as HTMLParser

from ow.bbcode import html_to_bbcode, normalize_link
from core.proxy_catalog import allocator
from core.proxy_stats import proxy_error_type, record_proxy_request
from core.http_utils import ProxyPool, RetryPolicy, is_dns_error, mask_proxy, parse_proxy_url
from core.utils import dedupe_images, ensure_dir, normalize_image_url, extension_from_headers
from sync.state import SourceDependency, SourceTagGroup

DEFAULT_TIMEOUT = 20
DEFAULT_IMAGE_CONCURRENCY = 6
DEFAULT_RETRY_POLICY = RetryPolicy(retries=2, backoff=1.0, request_delay=0.0)
PROXY_RESERVE_SECONDS = 120.0
_STEAM_LINKFILTER_URL_RE = re.compile(
    r"https://steamcommunity\.com/linkfilter/\?[^\s<>'\"\[\]]+",
    flags=re.I,
)

ImageTarget = Tuple[str, str, str]
ImageDownload = Tuple[str, str, Path, str]


class AsyncThrottle:
    def __init__(self, delay: float) -> None:
        self.delay = max(0.0, float(delay))
        self._locks: dict[int, asyncio.Lock] = {}
        self._last_ts: dict[int, float] = {}

    async def wait(self) -> None:
        if self.delay <= 0:
            return
        loop = asyncio.get_running_loop()
        key = id(loop)
        lock = self._locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[key] = lock
        async with lock:
            now = time.monotonic()
            last_ts = self._last_ts.get(key, 0.0)
            wait_for = self.delay - (now - last_ts)
            if wait_for > 0:
                await asyncio.sleep(wait_for)
            self._last_ts[key] = time.monotonic()

    def update_delay(self, delay: float) -> None:
        self.delay = max(0.0, float(delay))


@dataclass
class SteamMod:
    item_id: str
    title: str = ""
    summary: str = ""
    description: str = ""
    git_url: str = ""
    tags: List[str] = field(default_factory=list)
    tag_groups: List[SourceTagGroup] = field(default_factory=list)
    dependencies: List[str] = field(default_factory=list)
    dependency_items: List[SourceDependency] = field(default_factory=list)
    conflicts: List[str] = field(default_factory=list)
    version: str = ""
    dlc_app_ids: tuple[str, ...] = ()
    app_id: str = ""
    logo: str = ""
    screenshots: List[str] = field(default_factory=list)
    size_text: str = ""
    created_at: str = ""
    updated_at: str = ""
    created_ts: int = 0
    updated_ts: int = 0
    page_ok: bool = False

    def __post_init__(self) -> None:
        self.item_id = str(self.item_id)

    async def load(
        self,
        *,
        timeout: int | None = None,
        proxy: str | None = None,
        session: aiohttp.ClientSession | None = None,
        language: str | None = None,
        client: SteamWorkshopClient | None = None,
    ) -> bool:
        client = client or _DEFAULT_CLIENT
        fetched = await client.fetch_mod(
            self.item_id,
            timeout=timeout,
            proxy=proxy,
            session=session,
            language=language,
        )
        if fetched is None:
            return False
        self._apply(fetched)
        return True

    async def download_images(
        self,
        dest_dir: Path,
        targets: List[ImageTarget],
        *,
        timeout: int | None = None,
        proxy: str | None = None,
        session: aiohttp.ClientSession | None = None,
        max_concurrency: int | None = None,
        client: SteamWorkshopClient | None = None,
    ) -> List[ImageDownload]:
        client = client or _DEFAULT_CLIENT
        return await client.download_images(
            dest_dir,
            targets,
            timeout=timeout,
            proxy=proxy,
            session=session,
            max_concurrency=max_concurrency,
        )

    @classmethod
    def from_html(cls, item_id: str, html_text: str) -> "SteamMod":
        parser = HTMLParser(html_text)
        title = _clean_text(
            parser.css_first("div.workshopItemTitle").text()
            if parser.css_first("div.workshopItemTitle")
            else ""
        )
        description_node = parser.css_first("div.workshopItemDescription")
        if description_node is None:
            description = ""
        else:
            raw_html = description_node.html or ""
            if not raw_html:
                raw_html = description_node.text() or ""
            description = _clean_description(raw_html)

        logo_node = parser.css_first(
            "div.col_right.responsive_local_menu div.workshopItemPreviewImageMain a img"
        )
        if logo_node is None:
            logo_node = parser.css_first("img#previewImage")
        logo_url = normalize_image_url(
            logo_node.attributes.get("src") if logo_node else ""
        )

        tag_groups: List[SourceTagGroup] = []
        size_text = ""
        created_at = ""
        updated_at = ""
        created_ts = 0
        updated_ts = 0

        # Steam omits the tag panel entirely for untagged mods. The next panel
        # can contain arbitrary links, e.g. the localized "view" changelog link.
        for block in parser.css("div.rightDetailsBlock div.workshopTags"):
            group_name, group_tags = _parse_workshop_tag_block(block)
            if group_tags and group_name and group_name.casefold() != "tags":
                tag_groups.append(SourceTagGroup(group_name, group_tags))
        tags = _workshop_tags(parser, "div.rightDetailsBlock a[href]")

        stats_block = parser.css_first("div.rightDetailsBlock div.detailsStatsContainerRight")
        if stats_block:
            stats = [_clean_text(node.text()) for node in stats_block.css("div.detailsStatRight")]
            size_text = stats[0] if stats else ""
            created_at = stats[1] if len(stats) > 1 else ""
            updated_at = stats[2] if len(stats) > 2 else ""
            created_ts = _parse_steam_date(created_at)
            updated_ts = _parse_steam_date(updated_at)

        screenshot_nodes = parser.css("div.highlight_strip_screenshot img")
        screenshot_urls: List[str] = []
        for node in screenshot_nodes:
            raw_url = node.attributes.get("src") or node.attributes.get("data-src") or ""
            url = normalize_image_url(raw_url)
            if url:
                screenshot_urls.append(url)
        screenshot_urls = dedupe_images(screenshot_urls)

        if logo_url:
            images = dedupe_images([logo_url] + screenshot_urls)
            logo_url = images[0]
            screenshots = images[1:]
        else:
            screenshots = screenshot_urls

        dependency_items = _extract_dependencies(parser)
        dlc_ids = []
        for node in parser.css(".requiredDLCItem .requiredDLCName a"):
            match = re.match(r"https://store\.steampowered\.com/app/([0-9]+)(?:[/?]|$)", node.attributes.get("href") or "")
            if match:
                dlc_ids.append(match[1])
        tab = parser.css_first("a.apphub_sectionTab")
        app = re.match(r"https://steamcommunity\.com/app/([0-9]+)", tab.attributes.get("href") or "") if tab else None
        dependencies = [dep.source_id for dep in dependency_items]

        return cls(
            item_id=str(item_id),
            title=title,
            description=description,
            tags=tags,
            tag_groups=tag_groups,
            dependencies=dependencies,
            dependency_items=dependency_items,
            dlc_app_ids=tuple(dict.fromkeys(dlc_ids)),
            app_id=app[1] if app else "",
            logo=logo_url,
            screenshots=screenshots,
            size_text=size_text,
            created_at=created_at,
            updated_at=updated_at,
            created_ts=created_ts,
            updated_ts=updated_ts,
            page_ok=True,
        )

    def _apply(self, other: "SteamMod") -> None:
        self.title = other.title
        self.summary = other.summary
        self.description = other.description
        self.git_url = other.git_url
        self.tags = list(other.tags)
        self.tag_groups = list(other.tag_groups)
        self.dependencies = list(other.dependencies)
        self.dependency_items = list(other.dependency_items)
        self.conflicts = list(other.conflicts)
        self.version = other.version
        self.app_id = other.app_id
        self.dlc_app_ids = other.dlc_app_ids
        self.logo = other.logo
        self.screenshots = list(other.screenshots)
        self.size_text = other.size_text
        self.created_at = other.created_at
        self.updated_at = other.updated_at
        self.created_ts = other.created_ts
        self.updated_ts = other.updated_ts
        self.page_ok = other.page_ok


class SteamWorkshopClient:
    def __init__(
        self,
        *,
        policy: RetryPolicy | None = None,
        proxies: List[str] | None = None,
        timeout: int = DEFAULT_TIMEOUT,
        image_concurrency: int = DEFAULT_IMAGE_CONCURRENCY,
        proxy_images: bool = True,
    ) -> None:
        self.policy = policy or RetryPolicy(
            retries=DEFAULT_RETRY_POLICY.retries,
            backoff=DEFAULT_RETRY_POLICY.backoff,
            request_delay=DEFAULT_RETRY_POLICY.request_delay,
            retry_statuses=set(DEFAULT_RETRY_POLICY.retry_statuses),
        )
        self.proxy_pool = ProxyPool(proxies)
        self.timeout = int(timeout)
        self.image_concurrency = max(1, int(image_concurrency))
        self.proxy_images = bool(proxy_images)
        self._throttle = AsyncThrottle(self.policy.request_delay)

    def set_policy(self, retries: int, backoff: float, request_delay: float) -> None:
        self.policy = RetryPolicy(
            retries=retries,
            backoff=backoff,
            request_delay=request_delay,
            retry_statuses=set(self.policy.retry_statuses),
        )
        self._throttle.update_delay(self.policy.request_delay)

    def set_proxy_pool(self, proxies: List[str]) -> None:
        self.proxy_pool.set(proxies)

    def set_proxy_images(self, enabled: bool) -> None:
        self.proxy_images = bool(enabled)

    def _reserve_proxy(
        self,
        proxy: str | None,
        exc: Exception,
        *,
        url: str,
    ) -> None:
        if not proxy:
            return
        self.proxy_pool.reserve(proxy, PROXY_RESERVE_SECONDS)
        logging.warning(
            "Steam proxy reserved for %.0fs after %s via %s url=%s",
            PROXY_RESERVE_SECONDS,
            type(exc).__name__,
            mask_proxy(proxy),
            url,
        )

    @asynccontextmanager
    async def _session_for_request(
        self,
        timeout_value: int,
        chosen_proxy: str | None,
        session: aiohttp.ClientSession | None,
    ):
        if chosen_proxy:
            parsed_proxy = parse_proxy_url(chosen_proxy)
            if parsed_proxy.is_socks:
                timeout_cfg = aiohttp.ClientTimeout(total=timeout_value)
                connector = ProxyConnector.from_url(chosen_proxy)
                async with aiohttp.ClientSession(
                    timeout=timeout_cfg,
                    connector=connector,
                ) as proxied_session:
                    yield proxied_session, None
                return
        if session is not None:
            yield session, chosen_proxy
            return
        timeout_cfg = aiohttp.ClientTimeout(total=timeout_value)
        async with aiohttp.ClientSession(timeout=timeout_cfg) as direct_session:
            yield direct_session, chosen_proxy

    async def fetch_mod(
        self,
        item_id: str,
        *,
        timeout: int | None = None,
        proxy: str | None = None,
        session: aiohttp.ClientSession | None = None,
        language: str | None = None,
    ) -> SteamMod | None:
        url = f"https://steamcommunity.com/sharedfiles/filedetails/?id={item_id}&requireditems=1"
        if language:
            url = f"{url}&l={language}"
        timeout_value = self._coerce_timeout(timeout)

        html_text: str | None = None
        attempts = self.policy.retries + 1
        last_exc: Exception | None = None
        last_proxy: str | None = None
        for attempt in range(1, attempts + 1):
            chosen_proxy = proxy if proxy is not None else self.proxy_pool.next()
            last_proxy = chosen_proxy
            await self._throttle.wait()
            start = time.monotonic()
            try:
                async with allocator.async_lease(chosen_proxy) as allocation:
                    chosen_proxy = allocation.url
                    last_proxy = chosen_proxy
                    async with self._session_for_request(
                        timeout_value,
                        chosen_proxy,
                        session,
                    ) as (active_session, request_proxy):
                        async with active_session.get(
                            url,
                            headers={"User-Agent": "Mozilla/5.0"},
                            proxy=request_proxy,
                            timeout=timeout_value,
                        ) as response:
                            if response.status in self.policy.retry_statuses and attempt < attempts:
                                if chosen_proxy:
                                    record_proxy_request(
                                        proxy=chosen_proxy,
                                        success=False,
                                        elapsed_seconds=time.monotonic() - start,
                                        error_type=proxy_error_type(status_code=response.status),
                                    )
                                retry_after = response.headers.get("retry-after")
                                if retry_after:
                                    try:
                                        await asyncio.sleep(float(retry_after))
                                    except ValueError:
                                        pass
                                await self._sleep_backoff(
                                    attempt,
                                    RuntimeError(f"HTTP {response.status}"),
                                    url=url,
                                    proxy=chosen_proxy,
                                )
                                continue
                            if response.status != 200:
                                if chosen_proxy:
                                    record_proxy_request(
                                        proxy=chosen_proxy,
                                        success=False,
                                        elapsed_seconds=time.monotonic() - start,
                                        error_type=proxy_error_type(status_code=response.status),
                                    )
                                logging.warning(
                                    "Steam page fetch failed for %s: HTTP %s",
                                    item_id,
                                    response.status,
                                )
                                return None
                            html_text = await response.text()
                            if chosen_proxy:
                                record_proxy_request(
                                    proxy=chosen_proxy,
                                    success=True,
                                    elapsed_seconds=time.monotonic() - start,
                                )
                            break
            except (
                aiohttp.ClientError,
                requests.RequestException,
                asyncio.TimeoutError,
                asyncio.IncompleteReadError,
                ProxyConnectionError,
                ProxyError,
                ProxyTimeoutError,
            ) as exc:
                last_exc = exc
                if chosen_proxy:
                    record_proxy_request(
                        proxy=chosen_proxy,
                        success=False,
                        elapsed_seconds=time.monotonic() - start,
                        error_type=proxy_error_type(exc),
                    )
                if isinstance(
                    exc,
                    (ProxyTimeoutError, ProxyConnectionError, asyncio.IncompleteReadError),
                ):
                    self._reserve_proxy(chosen_proxy, exc, url=url)
                if chosen_proxy and is_dns_error(exc) and attempt < attempts:
                    logging.warning(
                        "Steam proxy DNS error for url=%s via %s: %s",
                        url,
                        mask_proxy(chosen_proxy),
                        exc,
                    )
                if attempt >= attempts:
                    if chosen_proxy and is_dns_error(exc):
                        logging.warning(
                            "Steam page fetch failed for %s url=%s via %s: %s",
                            item_id,
                            url,
                            mask_proxy(chosen_proxy),
                            exc,
                        )
                    else:
                        logging.warning(
                            "Steam page fetch failed for %s: %s", item_id, exc
                        )
                    return None
                await self._sleep_backoff(
                    attempt,
                    exc,
                    url=url,
                    proxy=chosen_proxy,
                )
                continue
        if html_text is None:
            if last_exc:
                if last_proxy and is_dns_error(last_exc):
                    logging.warning(
                        "Steam page fetch failed for %s url=%s via %s: %s",
                        item_id,
                        url,
                        mask_proxy(last_proxy),
                        last_exc,
                    )
                else:
                    logging.warning(
                        "Steam page fetch failed for %s: %s", item_id, last_exc
                    )
            return None
        return SteamMod.from_html(str(item_id), html_text)

    async def fetch_mods(
        self,
        item_ids: List[str],
        *,
        timeout: int | None = None,
        language: str | None = None,
    ) -> dict[str, SteamMod]:
        if not item_ids:
            return {}
        timeout_value = self._coerce_timeout(timeout)
        timeout_cfg = aiohttp.ClientTimeout(total=timeout_value)
        results: dict[str, SteamMod] = {}
        async with aiohttp.ClientSession(timeout=timeout_cfg) as session:
            for item_id in item_ids:
                mod = await self.fetch_mod(
                    item_id,
                    timeout=timeout_value,
                    session=session,
                    language=language,
                )
                if mod is None:
                    logging.warning("Steam page parse failed for %s", item_id)
                    continue
                results[str(item_id)] = mod
        return results

    async def download_images(
        self,
        dest_dir: Path,
        targets: List[ImageTarget],
        *,
        timeout: int | None = None,
        proxy: str | None = None,
        session: aiohttp.ClientSession | None = None,
        max_concurrency: int | None = None,
    ) -> List[ImageDownload]:
        if not targets:
            return []
        ensure_dir(dest_dir)
        timeout_value = self._coerce_timeout(timeout)
        concurrency = (
            self.image_concurrency if max_concurrency is None else int(max_concurrency)
        )
        concurrency = max(1, concurrency)

        semaphore = asyncio.Semaphore(concurrency)

        async def fetch_one(target: ImageTarget) -> ImageDownload | None:
            res_type, url, basename = target
            if not url:
                return None
            temp_path: Path | None = None
            async with semaphore:
                try:
                    attempts = self.policy.retries + 1
                    last_exc: Exception | None = None
                    last_proxy: str | None = None
                    for attempt in range(1, attempts + 1):
                        if _is_openworkshop_url(url):
                            chosen_proxy = None
                        elif proxy is not None:
                            chosen_proxy = proxy
                        elif self.proxy_images:
                            chosen_proxy = self.proxy_pool.next()
                        else:
                            chosen_proxy = None
                        last_proxy = chosen_proxy
                        await self._throttle.wait()
                        start = time.monotonic()
                        try:
                            async with allocator.async_lease(chosen_proxy, direct=_is_openworkshop_url(url)) as allocation:
                                chosen_proxy = allocation.url
                                last_proxy = chosen_proxy
                                async with self._session_for_request(
                                    timeout_value,
                                    chosen_proxy,
                                    session,
                                ) as (active_session, request_proxy):
                                    async with active_session.get(
                                        url,
                                        headers={"User-Agent": "Mozilla/5.0"},
                                        proxy=request_proxy,
                                        timeout=timeout_value,
                                    ) as response:
                                        if (
                                            response.status in self.policy.retry_statuses
                                            and attempt < attempts
                                        ):
                                            if chosen_proxy:
                                                record_proxy_request(
                                                    proxy=chosen_proxy,
                                                    success=False,
                                                    elapsed_seconds=time.monotonic() - start,
                                                    error_type=proxy_error_type(
                                                        status_code=response.status
                                                    ),
                                                )
                                            retry_after = response.headers.get("retry-after")
                                            if retry_after:
                                                try:
                                                    await asyncio.sleep(float(retry_after))
                                                except ValueError:
                                                    pass
                                            await self._sleep_backoff(
                                                attempt,
                                                RuntimeError(f"HTTP {response.status}"),
                                                url=url,
                                                proxy=chosen_proxy,
                                            )
                                            continue
                                        if response.status != 200:
                                            if chosen_proxy:
                                                record_proxy_request(
                                                    proxy=chosen_proxy,
                                                    success=False,
                                                    elapsed_seconds=time.monotonic() - start,
                                                    error_type=proxy_error_type(
                                                        status_code=response.status
                                                    ),
                                                )
                                            logging.warning(
                                                "Steam image fetch failed for %s: HTTP %s",
                                                url,
                                                response.status,
                                            )
                                            return None
                                        ext = extension_from_headers(response.headers) or ".bin"
                                        path = dest_dir / f"{basename}{ext}"
                                        temp_path = path.with_suffix(f"{path.suffix}.part")
                                        digest = hashlib.sha256()
                                        with temp_path.open("wb") as handle:
                                            async for chunk in response.content.iter_chunked(
                                                1024 * 1024
                                            ):
                                                if not chunk:
                                                    continue
                                                handle.write(chunk)
                                                digest.update(chunk)
                                        temp_path.replace(path)
                                        temp_path = None
                                        if chosen_proxy:
                                            record_proxy_request(
                                                proxy=chosen_proxy,
                                                success=True,
                                                elapsed_seconds=time.monotonic() - start,
                                            )
                                        return (res_type, url, path, digest.hexdigest())
                        except (
                            aiohttp.ClientError,
                            requests.RequestException,
                            asyncio.TimeoutError,
                            asyncio.IncompleteReadError,
                            ProxyConnectionError,
                            ProxyError,
                            ProxyTimeoutError,
                        ) as exc:
                            last_exc = exc
                            if chosen_proxy:
                                record_proxy_request(
                                    proxy=chosen_proxy,
                                    success=False,
                                    elapsed_seconds=time.monotonic() - start,
                                    error_type=proxy_error_type(exc),
                                )
                            if isinstance(
                                exc,
                                (
                                    ProxyTimeoutError,
                                    ProxyConnectionError,
                                    asyncio.IncompleteReadError,
                                ),
                            ):
                                self._reserve_proxy(chosen_proxy, exc, url=url)
                            if chosen_proxy and is_dns_error(exc) and attempt < attempts:
                                logging.warning(
                                    "Steam proxy DNS error for %s via %s: %s",
                                    url,
                                    mask_proxy(chosen_proxy),
                                    exc,
                                )
                            if attempt >= attempts:
                                if chosen_proxy and is_dns_error(exc):
                                    logging.warning(
                                        "Steam image fetch failed for %s via %s: %s",
                                        url,
                                        mask_proxy(chosen_proxy),
                                        exc,
                                    )
                                else:
                                    logging.warning(
                                        "Steam image fetch failed for %s: %s", url, exc
                                    )
                                return None
                            await self._sleep_backoff(
                                attempt,
                                exc,
                                url=url,
                                proxy=chosen_proxy,
                            )
                            continue
                    if last_exc:
                        if last_proxy and is_dns_error(last_exc):
                            logging.warning(
                                "Steam image fetch failed for %s via %s: %s",
                                url,
                                mask_proxy(last_proxy),
                                last_exc,
                            )
                        else:
                            logging.warning(
                                "Steam image fetch failed for %s: %s", url, last_exc
                            )
                    return None
                finally:
                    if temp_path and temp_path.exists():
                        try:
                            temp_path.unlink()
                        except FileNotFoundError:
                            pass

        tasks = [asyncio.create_task(fetch_one(target)) for target in targets]
        raw_results = await asyncio.gather(*tasks)
        results: List[ImageDownload] = []
        for entry in raw_results:
            if entry is not None:
                results.append(entry)
        return results

    def _coerce_timeout(self, timeout: int | None) -> int:
        if timeout is None:
            return int(self.timeout)
        return int(timeout)

    async def _sleep_backoff(
        self,
        attempt: int,
        exc: Exception,
        *,
        url: str | None = None,
        proxy: str | None = None,
    ) -> None:
        delay = self.policy.delay_for_attempt(attempt)
        if delay <= 0:
            return
        if url or proxy:
            logging.warning(
                "Steam retry %s/%s after error: %s (sleep %.1fs) url=%s proxy=%s",
                attempt,
                self.policy.retries,
                exc,
                delay,
                url or "-",
                mask_proxy(proxy),
            )
        else:
            logging.warning(
                "Steam retry %s/%s after error: %s (sleep %.1fs)",
                attempt,
                self.policy.retries,
                exc,
                delay,
            )
        await asyncio.sleep(delay)


_DEFAULT_CLIENT = SteamWorkshopClient()


def set_steam_mod_proxy_pool(proxies: List[str]) -> None:
    _DEFAULT_CLIENT.set_proxy_pool(proxies)


def set_steam_mod_proxy_images(enabled: bool) -> None:
    _DEFAULT_CLIENT.set_proxy_images(enabled)


def set_steam_mod_request_policy(retries: int, backoff: float, request_delay: float) -> None:
    _DEFAULT_CLIENT.set_policy(retries, backoff, request_delay)


def _clean_text(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"\s+", " ", value).strip()


def _clean_description(value: str | None) -> str:
    if not value:
        return ""
    return html_to_bbcode(value, base="https://steamcommunity.com/", steam_link=_normalize_steam_linkfilter_urls)


def _normalize_steam_linkfilter_urls(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return normalize_link(match.group(0), steam_link=_unwrap_steam_linkfilter_url)

    return _STEAM_LINKFILTER_URL_RE.sub(replace, value)


def _unwrap_steam_linkfilter_url(url: str) -> str:
    parsed = urlparse(url)
    if (parsed.netloc or "").lower() != "steamcommunity.com":
        return url
    if parsed.path != "/linkfilter/":
        return url

    params = parse_qs(parsed.query)
    target = params.get("u", [""])[0].strip()
    if not target:
        return url
    return target


def _is_openworkshop_url(url: str) -> bool:
    if not url:
        return False
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    host = (parsed.netloc or "").lower()
    return "openworkshop" in host


def _dedupe_keep_order(values: List[str]) -> List[str]:
    seen = set()
    result: List[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _clean_tag_group_name(value: str | None) -> str:
    rendered = _clean_text(value)
    if not rendered:
        return ""
    rendered = re.sub(r"[:：]\s*$", "", rendered).strip()
    return rendered


def _workshop_tags(node, selector: str) -> List[str]:
    values = []
    for link in node.css(selector):
        try:
            url = urlparse(link.attributes["href"])
        except (ValueError, KeyError):
            continue
        if url.scheme not in {"", "http", "https"} or url.hostname not in {None, "steamcommunity.com"}:
            continue
        if url.path.rstrip("/") != "/workshop/browse":
            continue
        if not parse_qs(url.query).get("requiredtags[]"):
            continue
        if value := _clean_text(link.text()):
            values.append(value)
    return _dedupe_keep_order(values)


def _parse_workshop_tag_block(node) -> tuple[str, List[str]]:
    title_node = node.css_first("span.workshopTagsTitle")
    group_name = _clean_tag_group_name(title_node.text() if title_node else "")
    return group_name, _workshop_tags(node, "a[href]")


def _parse_steam_date(value: str | None) -> int:
    if not value:
        return 0
    cleaned = _clean_text(value)
    if not cleaned:
        return 0
    cleaned = re.sub(r"^(posted|updated|created)\s*[:\-]\s*", "", cleaned, flags=re.I)
    cleaned = cleaned.replace("@", " ")
    cleaned = cleaned.replace("AM", "am").replace("PM", "pm")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    patterns = [
        "%d %b, %Y %I:%M%p",
        "%d %b, %Y %I:%M %p",
        "%d %b, %Y %H:%M",
        "%b %d, %Y %I:%M%p",
        "%b %d, %Y %I:%M %p",
        "%b %d, %Y %H:%M",
        "%d %b %Y %I:%M%p",
        "%d %b %Y %I:%M %p",
        "%d %b %Y %H:%M",
        "%b %d %Y %I:%M%p",
        "%b %d %Y %I:%M %p",
        "%b %d %Y %H:%M",
        "%d %b, %Y",
        "%b %d, %Y",
        "%d %b %Y",
        "%b %d %Y",
        "%d %b",
        "%b %d",
    ]
    for fmt in patterns:
        try:
            dt = datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
        if "%Y" not in fmt:
            dt = dt.replace(year=datetime.now(timezone.utc).year)
        dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    return 0


def _extract_dependencies(parser: HTMLParser) -> List[SourceDependency]:
    ids: List[SourceDependency] = []
    seen = set()
    for node in parser.css("div#RequiredItems a"):
        href = node.attributes.get("href") or ""
        if not href:
            continue
        parsed = urlparse(href)
        query = parse_qs(parsed.query)
        item_ids = query.get("id") or []
        for item_id in item_ids:
            if not re.fullmatch(r"[1-9][0-9]{0,19}", item_id) or item_id in seen:
                continue
            seen.add(item_id)
            ids.append(SourceDependency(item_id))
    return ids
