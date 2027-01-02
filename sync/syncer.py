from __future__ import annotations

import re
import shutil
import threading
import time
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol

import requests
from core.log_tags import tagged_logger
from core.telemetry import start_span
from core.parser_registry import default_parser_type
from core.utils import (
    dedupe_images,
)
from factorio.factorio_mod import (
    FactorioModLoader,
    download_factorio_mod_archive,
    list_factorio_mod_names,
)
from kube.workload_auth import ARCHIVE_TOKEN, authorization_header
from ow.ow_api import ApiClient
from steam.depot_downloader import download_mod_archive
from steam.steam_api import (
    steam_fetch_workshop_page_ids_html,
    steam_stats_reset,
    steam_stats_snapshot,
)
from sync.game_metadata import GameMetadata, manifest_repository
from sync.metadata import mod_text
from sync.state import (
    DownloadTask,
    ModIndex,
    ModPayload,
    ReadyTask,
    SourceDependency,
    SourceModProtocol,
    SyncOptions,
    WorkQueue,
)
from sync.support import (
    ConflictManager,
    DEPOTDOWNLOADER_MAX_DOWNLOAD_ATTEMPTS,
    DEPOTDOWNLOADER_RETRY_BACKOFF_SECONDS,
    OW_LOG,
    PARSER_LOG,
    STEAM_LOG,
    DependencyManager,
    ResourceSyncer,
    SteamModLoader,
    TagManager,
    ensure_game as ensure_game,
    ow_recent_edit as _ow_recent_edit,
    parse_ow_datetime,
    recent_edit_window_label as _recent_edit_window_label,
)
CATALOG_BACKPRESSURE_HIGH_WATERMARK = 10
CATALOG_BACKPRESSURE_LOW_WATERMARK = 5
CATALOG_BACKPRESSURE_POLL_SECONDS = 0.2
STEAM_DOWNLOADER_WORKER_COUNT = 2
OW_WORKER_COUNT = 3


class ParserSyncAdapter(Protocol):
    parser_type: str
    source_name: str
    source_label: str

    def create_mod_loader(self, timeout: int, language: str) -> Any:
        ...

    def reset_stats(self) -> None:
        ...

    def snapshot_stats(self) -> Dict[str, Any]:
        ...

    def source_git_url(self, mod: SourceModProtocol) -> str | None:
        ...

    def download_worker_count(self, runner_url: str | None) -> int:
        ...

    def fetch_page_ids(
        self,
        source_id: Any,
        page: int,
        language: str,
        timeout: int,
    ) -> List[str]:
        ...

    def download_archive(
        self,
        source_id: Any,
        mod: SourceModProtocol,
        mirror_root: Path,
        source_root: Path,
        downloader_path: Path,
        runner_url: str | None,
        timeout: int,
    ) -> Path | None:
        ...

    def notify_archive_done(
        self,
        source_id: Any,
        item_id: str,
        runner_url: str | None,
    ) -> None:
        ...

    def clear_local_caches(self, mirror_root: Path, source_root: Path, source_id: Any) -> None:
        ...


class SteamWorkshopSyncAdapter:
    parser_type = default_parser_type()
    source_name = "steam"
    source_label = "Steam"

    def create_mod_loader(self, timeout: int, language: str) -> Any:
        return SteamModLoader(timeout, language)

    def reset_stats(self) -> None:
        steam_stats_reset()

    def snapshot_stats(self) -> Dict[str, Any]:
        return steam_stats_snapshot()

    def source_git_url(self, mod: SourceModProtocol) -> str | None:
        return getattr(mod, "git_url", "") or None

    def download_worker_count(self, runner_url: str | None) -> int:
        return STEAM_DOWNLOADER_WORKER_COUNT if runner_url else 1

    def fetch_page_ids(
        self,
        source_id: Any,
        page: int,
        language: str,
        timeout: int,
    ) -> List[str]:
        return steam_fetch_workshop_page_ids_html(source_id, page, language, timeout)

    def download_archive(
        self,
        source_id: Any,
        mod: SourceModProtocol,
        mirror_root: Path,
        source_root: Path,
        downloader_path: Path,
        runner_url: str | None,
        timeout: int,
    ) -> Path | None:
        item_id = str(mod.item_id)
        for attempt in range(1, DEPOTDOWNLOADER_MAX_DOWNLOAD_ATTEMPTS + 1):
            download_result = download_mod_archive(
                downloader_path,
                source_root,
                int(source_id),
                int(item_id),
                mirror_root / "steam_archives" / f"{item_id}.zip",
                runner_url,
            )
            if download_result.ok:
                return download_result.archive_path
            reason = download_result.reason or "unknown reason"
            STEAM_LOG.error(
                "SteamCMD download attempt %s/%s failed for %s: %s",
                attempt,
                DEPOTDOWNLOADER_MAX_DOWNLOAD_ATTEMPTS,
                item_id,
                reason,
            )
            if attempt >= DEPOTDOWNLOADER_MAX_DOWNLOAD_ATTEMPTS or not download_result.retryable:
                return None
            delay = DEPOTDOWNLOADER_RETRY_BACKOFF_SECONDS * (2 ** (attempt - 1))
            STEAM_LOG.warning(
                "Retrying SteamCMD download for %s in %.1fs",
                item_id,
                delay,
            )
            time.sleep(delay)
        return None

    def notify_archive_done(
        self,
        source_id: Any,
        item_id: str,
        runner_url: str | None,
    ) -> None:
        if not runner_url:
            return
        response: requests.Response | None = None
        try:
            endpoint = runner_url.rstrip("/") + "/api/v1/archive/done"
            response = requests.post(
                endpoint,
                json={"appId": source_id, "workshopId": int(item_id)},
                headers=authorization_header(ARCHIVE_TOKEN),
                allow_redirects=False,
                timeout=10,
            )
            if response.status_code != 200:
                raise requests.HTTPError(f"Runner returned HTTP {response.status_code}")
        except OSError as exc:
            details = ""
            if response is not None:
                details = f" status={response.status_code} body={(response.text or '')[:200]!r}"
            PARSER_LOG.warning("Failed to notify archive done: %s%s", exc, details)
        finally:
            if response is not None:
                response.close()

    def clear_local_caches(self, mirror_root: Path, source_root: Path, source_id: Any) -> None:
        appworkshop_acf = source_root / "steamapps" / "workshop" / f"appworkshop_{source_id}.acf"
        self._safe_unlink(appworkshop_acf)
        cache_dirs = (
            mirror_root / "steam_archives",
            source_root / "steamapps" / "workshop" / "downloads",
            source_root / "steamapps" / "workshop" / "content",
        )
        for cache_dir in cache_dirs:
            self._clear_directory_contents(cache_dir, "startup")

    def _clear_directory_contents(self, path: Path, reason: str) -> None:
        if not path.exists():
            return
        if not path.is_dir():
            PARSER_LOG.warning(
                "Skip cache cleanup for %s (%s): path is not a directory",
                path,
                reason,
            )
            return
        removed = 0
        for child in path.iterdir():
            try:
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
                removed += 1
            except FileNotFoundError:
                continue
            except Exception as exc:
                PARSER_LOG.warning(
                    "Failed to delete cache entry %s (%s): %s",
                    child,
                    reason,
                    exc,
                )
        if removed:
            PARSER_LOG.info("Cache cleanup %s (%s): removed=%s", path, reason, removed)

    @staticmethod
    def _safe_unlink(path: Path) -> None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except Exception as exc:
            PARSER_LOG.warning("Failed to remove archive %s: %s", path, exc)


class FactorioSyncAdapter:
    parser_type = "factorio"
    source_name = "factorio"
    source_label = "Factorio"

    def create_mod_loader(self, timeout: int, language: str) -> Any:
        return FactorioModLoader(timeout)

    def reset_stats(self) -> None:
        return None

    def snapshot_stats(self) -> Dict[str, Any]:
        return {}

    def source_git_url(self, mod: SourceModProtocol) -> str | None:
        git_url = str(getattr(mod, "git_url", "") or "").strip()
        return git_url or None

    def download_worker_count(self, runner_url: str | None) -> int:
        return 2

    def fetch_page_ids(
        self,
        source_id: Any,
        page: int,
        language: str,
        timeout: int,
    ) -> List[str]:
        return list_factorio_mod_names(page, timeout=timeout)

    def download_archive(
        self,
        source_id: Any,
        mod: SourceModProtocol,
        mirror_root: Path,
        source_root: Path,
        downloader_path: Path,
        runner_url: str | None,
        timeout: int,
    ) -> Path | None:
        version = str(getattr(mod, "version", "") or "").strip()
        if not version:
            PARSER_LOG.warning(
                "Skipping Factorio archive download for %s: missing version",
                mod.item_id,
            )
            return None
        if (not re.fullmatch(r"[\w -]{1,128}", str(mod.item_id), re.ASCII)
                or not re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", version)):
            PARSER_LOG.warning("Ignoring invalid Factorio package or version %r %r", mod.item_id, version)
            return None
        archive_path = mirror_root / "factorio_archives" / f"{mod.item_id}-{version}.zip"
        return download_factorio_mod_archive(
            mod.item_id,
            version,
            archive_path,
            timeout=timeout,
        )

    def notify_archive_done(
        self,
        source_id: Any,
        item_id: str,
        runner_url: str | None,
    ) -> None:
        return None

    def clear_local_caches(self, mirror_root: Path, source_root: Path, source_id: Any) -> None:
        cache_dir = mirror_root / "factorio_archives"
        self._clear_directory_contents(cache_dir, "startup")

    def _clear_directory_contents(self, path: Path, reason: str) -> None:
        if not path.exists():
            return
        if not path.is_dir():
            PARSER_LOG.warning(
                "Skip cache cleanup for %s (%s): path is not a directory",
                path,
                reason,
            )
            return
        removed = 0
        for child in path.iterdir():
            try:
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
                removed += 1
            except FileNotFoundError:
                continue
            except Exception as exc:
                PARSER_LOG.warning(
                    "Failed to delete cache entry %s (%s): %s",
                    child,
                    reason,
                    exc,
                )
        if removed:
            PARSER_LOG.info("Cache cleanup %s (%s): removed=%s", path, reason, removed)

    @staticmethod
    def _safe_unlink(path: Path) -> None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except Exception as exc:
            PARSER_LOG.warning("Failed to remove archive %s: %s", path, exc)


_SYNC_ADAPTERS: dict[str, ParserSyncAdapter] = {
    default_parser_type(): SteamWorkshopSyncAdapter(),
    "factorio": FactorioSyncAdapter(),
}


def get_sync_adapter(parser_type: str | None) -> ParserSyncAdapter:
    normalized = str(parser_type or "").strip() or default_parser_type()
    try:
        return _SYNC_ADAPTERS[normalized]
    except KeyError as exc:
        raise KeyError(f"unknown parser sync adapter: {normalized}") from exc


class ModSyncer:
    def __init__(
        self,
        api: ApiClient,
        source_id: Any,
        game_id: int,
        mirror_root: Path,
        steam_root: Path,
        depotdownloader_path: Path,
        steamcmd_runner_url: str | None,
        options: SyncOptions,
        parser_type: str | None = None,
    ) -> None:
        self.api = api
        self.source_id = source_id
        try:
            self.steam_app_id = int(source_id)
        except (TypeError, ValueError):
            self.steam_app_id = 0
        self.game_id = game_id
        self.mirror_root = mirror_root
        self.source_root = steam_root
        self.steam_root = self.source_root
        self.depotdownloader_path = depotdownloader_path
        self.runner_url = steamcmd_runner_url
        self.steamcmd_runner_url = self.runner_url
        self.options = options
        self.adapter = get_sync_adapter(parser_type)
        self.source_name = self.adapter.source_name
        self.source_label = self.adapter.source_label
        self.metadata = GameMetadata(self.source_name, self.steam_app_id, game_id, mirror_root)
        self.source_log = tagged_logger(self.source_name)

        self.queue = WorkQueue()
        self.stop_requested = threading.Event()
        self._worker_error: Exception | None = None
        self._worker_error_lock = threading.Lock()
        self.lookup_api: ApiClient | None = None
        self.start_page = max(1, int(options.start_page))
        self.page = self.start_page
        self.listed_count = 0
        self.mod_index = ModIndex()
        self.source_mod_cache: Dict[str, SourceModProtocol] = {}
        self.catalog_backpressure_high_watermark = CATALOG_BACKPRESSURE_HIGH_WATERMARK
        self.catalog_backpressure_low_watermark = CATALOG_BACKPRESSURE_LOW_WATERMARK
        self.download_worker_count = self.adapter.download_worker_count(self.runner_url)
        self.ow_worker_count = OW_WORKER_COUNT
        self._catalog_backpressure_active = False
        self._ow_worker_state = threading.local()
        self.tag_manager = TagManager(
            api,
            game_id,
            options.page_size,
            enabled=options.sync_tags,
            prune=options.prune_tags,
        )
        self.dependency_manager = DependencyManager(
            api,
            enabled=options.sync_dependencies,
            prune=options.prune_dependencies,
            scrape_required_items=options.scrape_required_items,
            enqueue_metadata=self._queue_related,
            lookup_mod=self._lookup_related,
        )
        self.conflict_manager = ConflictManager(
            api,
            enabled=options.sync_dependencies,
            prune=options.prune_dependencies,
            enqueue_metadata=self._queue_related,
            lookup_mod=self._lookup_related,
        )
        self.resource_syncer = ResourceSyncer(
            api,
            mirror_root,
            timeout=options.timeout,
            enabled=options.sync_resources,
            prune=options.prune_resources,
            upload_files=options.upload_resource_files,
        )
        self.mod_loader = self.adapter.create_mod_loader(options.timeout, options.language)

    def run(self) -> None:
        with start_span(
            "sync.run",
            {
                f"{self.source_name}.source_id": self.source_id,
                "ow.game_id": self.game_id,
                "sync.max_items": self.options.max_items,
                "sync.max_pages": self.options.max_pages,
                "sync.forced_item": bool(self.options.force_required_item_id),
            },
        ):
            self._clear_local_caches("startup")
            self.adapter.reset_stats()
            self.tag_manager.preload()
            self.metadata.preload(self.api)
            self.lookup_api = self._create_lookup_api()
            self.queue.configure_downloaders(self.download_worker_count)
            producer = threading.Thread(
                target=self._run_producer,
                name=f"{self.source_name}-producer",
            )
            downloaders = [
                threading.Thread(
                    target=self._run_downloader,
                    name=f"{self.source_name}-downloader-{index + 1}",
                )
                for index in range(self.download_worker_count)
            ]
            ow_worker = threading.Thread(
                target=self._run_ow_worker,
                name="ow-worker-1",
            )
            ow_workers = [ow_worker]
            for index in range(1, self.ow_worker_count):
                ow_workers.append(
                    threading.Thread(
                        target=self._run_ow_worker,
                        name=f"ow-worker-{index + 1}",
                    )
                )
            try:
                producer.start()
                for downloader in downloaders:
                    downloader.start()
                for worker in ow_workers:
                    worker.start()
                producer.join()
                for downloader in downloaders:
                    downloader.join()
                for worker in ow_workers:
                    worker.join()
            finally:
                if self.lookup_api is not None:
                    self.lookup_api.session.close()
                    self.lookup_api = None
            # An individual failed upload leaves the previous published archive in
            # place. Only a stopped scan lacks the final package index.
            if not self.stop_requested.is_set():
                self._sync_deferred_rules()
            self.dependency_manager.retry_pending()
            self.conflict_manager.retry_pending()
            if self._worker_error is not None:
                raise self._worker_error

            stats = self.adapter.snapshot_stats()
            if stats.get("total"):
                self.source_log.info(
                    "%s requests: total=%s ok=%s failed=%s endpoints=%s",
                    self.source_label,
                    stats.get("total"),
                    stats.get("success"),
                    stats.get("failed"),
                    stats.get("by_endpoint"),
                )

    def _create_lookup_api(self) -> ApiClient:
        lookup_api = ApiClient(
            self.api.base_url,
            self.api.login_name,
            self.api.password,
            self.api.timeout,
            retries=self.api.retries,
            retry_backoff=self.api.retry_backoff,
            limits=self.api.limits,
        )
        lookup_api.login()
        return lookup_api

    def _record_worker_error(self, exc: Exception) -> None:
        with self._worker_error_lock:
            if self._worker_error is None:
                self._worker_error = exc
        self.stop_requested.set()

    def _wait_for_catalog_capacity(self) -> None:
        high_watermark = max(1, int(self.catalog_backpressure_high_watermark))
        low_watermark = min(
            max(0, int(self.catalog_backpressure_low_watermark)),
            high_watermark - 1,
        )
        while not self.stop_requested.is_set():
            backlog = self.queue.downstream_backlog()
            if self._catalog_backpressure_active:
                if backlog <= low_watermark:
                    self.source_log.info(
                        "Catalog producer resumed: downstream_backlog=%s low_watermark=%s",
                        backlog,
                        low_watermark,
                    )
                    self._catalog_backpressure_active = False
                    return
                time.sleep(CATALOG_BACKPRESSURE_POLL_SECONDS)
                continue
            if backlog >= high_watermark:
                self._catalog_backpressure_active = True
                self.source_log.info(
                    "Catalog producer paused: downstream_backlog=%s high_watermark=%s",
                    backlog,
                    high_watermark,
                )
                time.sleep(CATALOG_BACKPRESSURE_POLL_SECONDS)
                continue
            return

    def _run_producer(self) -> None:
        try:
            if self.options.force_required_item_id:
                self.queue.enqueue_metadata(str(self.options.force_required_item_id))
                self.source_log.info("%s items: 1 (forced)", self.source_label)
            else:
                self.source_log.info(
                    "%s listing: start_page=%s max_items=%s max_pages=%s",
                    self.source_label,
                    self.start_page,
                    self.options.max_items or "unlimited",
                    self.options.max_pages or "unlimited",
                )

            while not self.stop_requested.is_set():
                self._wait_for_catalog_capacity()
                if self.stop_requested.is_set():
                    break
                batch_ids = self.queue.pop_meta_batch(30)
                if batch_ids:
                    self._process_metadata_batch(batch_ids)
                    continue
                if self.options.force_required_item_id:
                    break
                if (
                    self.options.max_items > 0
                    and self.listed_count >= self.options.max_items
                ):
                    break
                if not self._fetch_next_page():
                    break
        except Exception as exc:
            self.source_log.exception("%s producer failed", self.source_label)
            self._record_worker_error(exc)
        finally:
            self.queue.finish_producer()

    def _run_downloader(self) -> None:
        try:
            while not self.stop_requested.is_set():
                task = self.queue.pop_download()
                if task is not None:
                    self._process_download_task(task)
                    continue
                if self.queue.producer_finished():
                    break
        except Exception as exc:
            self.source_log.exception("%s downloader failed", self.source_label)
            self._record_worker_error(exc)
        finally:
            self.queue.finish_downloader()

    def _run_ow_worker(self) -> None:
        worker_api: ApiClient | None = None
        try:
            worker_api = self._create_lookup_api()
            self._ow_worker_state.api = worker_api
            self._ow_worker_state.tag_manager = self.tag_manager.clone(worker_api)
            self._ow_worker_state.dependency_manager = self.dependency_manager.clone(
                worker_api
            )
            self._ow_worker_state.conflict_manager = self.conflict_manager.clone(
                worker_api
            )
            self._ow_worker_state.resource_syncer = self.resource_syncer.clone(
                worker_api
            )
            while not self.stop_requested.is_set():
                task = self.queue.pop_ready()
                if task is not None:
                    try:
                        self._process_ready_task(task)
                    except (RuntimeError, requests.RequestException) as exc:
                        OW_LOG.exception("Failed to synchronize mod %s", task.item_id)
                        with self._worker_error_lock:
                            if self._worker_error is None:
                                self._worker_error = exc
                    continue
                if self.queue.downloader_finished():
                    break
        except Exception as exc:
            OW_LOG.exception("OW worker failed")
            self._record_worker_error(exc)
        finally:
            if worker_api is not None:
                worker_api.session.close()
            self._ow_worker_state.__dict__.clear()

    def _worker_api(self) -> ApiClient:
        api = getattr(self._ow_worker_state, "api", None)
        return api if api is not None else self.api

    def _worker_tag_manager(self) -> TagManager:
        manager = getattr(self._ow_worker_state, "tag_manager", None)
        return manager if manager is not None else self.tag_manager

    def _worker_dependency_manager(self) -> DependencyManager:
        manager = getattr(self._ow_worker_state, "dependency_manager", None)
        return manager if manager is not None else self.dependency_manager

    def _worker_conflict_manager(self) -> ConflictManager:
        manager = getattr(self._ow_worker_state, "conflict_manager", None)
        return manager if manager is not None else self.conflict_manager

    def _worker_resource_syncer(self) -> ResourceSyncer:
        syncer = getattr(self._ow_worker_state, "resource_syncer", None)
        return syncer if syncer is not None else self.resource_syncer

    def _fetch_next_page(self) -> bool:
        with start_span(
            f"{self.source_name}.list_page",
            {
                f"{self.source_name}.source_id": self.source_id,
                f"{self.source_name}.page": self.page,
                "sync.max_pages": self.options.max_pages,
                "sync.max_items": self.options.max_items,
            },
        ):
            if self.options.max_pages > 0:
                last_page = self.start_page + self.options.max_pages - 1
                if self.page > last_page:
                    return False
            self.source_log.info(
                "%s page fetch: page=%s max_pages=%s",
                self.source_label,
                self.page,
                self.options.max_pages or "unlimited",
            )
            page_ids = self.adapter.fetch_page_ids(
                self.source_id,
                self.page,
                self.options.language,
                self.options.timeout,
            )
            if not page_ids:
                return False
            for item_id in page_ids:
                if (
                    self.options.max_items > 0
                    and self.listed_count >= self.options.max_items
                ):
                    break
                self.queue.enqueue_metadata(str(item_id))
                self.listed_count += 1
            self.page += 1
            if self.options.page_delay > 0:
                time.sleep(self.options.page_delay)
            return True

    def _lookup_related(self, item: str) -> dict | None:
        if item in self.metadata.builtins:
            return self.metadata.local.get(item)
        row = self.mod_index.get(item)
        if row and (row.get("game_id", self.game_id) != self.game_id or row.get("condition") == "draft"):
            return None
        return row

    def _queue_related(self, item: str) -> None:
        if item not in self.metadata.builtins:
            self.queue.enqueue_metadata(item)

    def _fetch_existing_ow_mods(
        self,
        source_ids: List[str],
    ) -> Dict[str, Optional[Dict[str, Any]]]:
        requested = [str(item) for item in source_ids]
        if not requested:
            return {}
        if self.lookup_api is None:
            return {item: self.mod_index.get(item) for item in requested}
        missing: List[str] = []
        for source_id in requested:
            if self.mod_index.has(source_id):
                continue
            missing.append(source_id)
        found: Dict[str, Dict[str, Any]] = {}
        if missing:
            results = self.lookup_api.get_mods_by_source_ids(
                self.source_name,
                missing,
                page_size=len(missing),
            )
            for mod in results:
                source_id = mod.get("source_id")
                if source_id is None:
                    continue
                found[str(source_id)] = mod
        return self.mod_index.remember_many(requested, found)

    def _process_metadata_batch(self, batch_ids: List[str]) -> None:
        if not batch_ids:
            return
        with start_span(
            "metadata.batch",
            {"metadata.batch_size": len(batch_ids)},
        ):
            self.source_log.info("Process metadata batch: size=%s", len(batch_ids))
            now_ts = int(time.time())
            window_label = _recent_edit_window_label()
            ow_mod_map = self._fetch_existing_ow_mods(batch_ids)
            lookup_api = self.lookup_api or self.api
            fetch_ids: List[str] = []
            skipped_recent = 0
            for workshop_id in batch_ids:
                ow_mod = ow_mod_map.get(str(workshop_id))
                if ow_mod is not None and not lookup_api.is_mod_author(ow_mod):
                    OW_LOG.info("Skipping OW mod %s: bot is not listed as an author", ow_mod["id"])
                    continue
                if ow_mod and _ow_recent_edit(ow_mod, now_ts):
                    skipped_recent += 1
                    self.source_log.info(
                        "Skipping %s fetch for %s (recent OW edit within %s)",
                        self.source_label,
                        ow_mod.get("id") or workshop_id,
                        window_label,
                    )
                    continue
                fetch_ids.append(str(workshop_id))
            if not fetch_ids:
                self.source_log.info(
                    "Skipped %s mods from %s fetch due to recent edits",
                    skipped_recent,
                    self.source_label,
                )
                return
            if skipped_recent:
                self.source_log.info(
                    "Skipped %s mods from %s fetch due to recent edits",
                    skipped_recent,
                    self.source_label,
                )
            mod_map = self.mod_loader.load_batch(fetch_ids)
            self.source_mod_cache.update(mod_map)

            for workshop_id in fetch_ids:
                mod = self.source_mod_cache.get(str(workshop_id))
                if mod and self.source_name == "steam" and getattr(mod, "app_id", ""):
                    if mod.app_id != str(self.steam_app_id):
                        self.source_log.warning("Skipping item %s from another game", workshop_id)
                        continue
                if not mod:
                    self.source_log.warning("%s page missing for %s", self.source_label, workshop_id)
                    continue
                with start_span(
                    "mod.payload_build",
                    {f"{self.source_name}.item_id": str(workshop_id)},
                ):
                    payload = self._build_payload(mod, workshop_id)
                if payload is None:
                    continue
                if payload.ow_mod_id is not None and _ow_recent_edit(payload.ow_mod):
                    OW_LOG.info(
                        "Skipping OW mod %s (recent edit within %s)",
                        payload.ow_mod_id,
                        _recent_edit_window_label(),
                    )
                    continue
                if self._needs_file_update(mod, payload.ow_mod):
                    self.source_log.info(
                        "Queue %s download for %s (new=%s)",
                        self.source_label,
                        workshop_id,
                        payload.ow_mod_id is None,
                    )
                    self.queue.enqueue_download(str(workshop_id), payload)
                    continue

                if payload.ow_mod_id is None:
                    continue

                OW_LOG.info("Queue OW metadata update for %s", payload.ow_mod_id)
                self.queue.enqueue_ready(str(workshop_id), payload)

    def _process_download_task(self, task: DownloadTask) -> None:
        item_id = task.item_id
        payload = task.payload
        self.source_log.info(
            "Downloading %s mod %s (payload_new=%s)",
            self.source_label,
            item_id,
            payload.is_new,
        )
        archive_path = self._download_mod_archive(payload.mod)
        if not archive_path:
            self.source_log.error("%s download failed for %s", self.source_label, item_id)
            return
        self.queue.enqueue_ready(item_id, payload, archive_path=archive_path)

    def _process_ready_task(self, task: ReadyTask) -> None:
        if task.archive_path is None:
            self._process_metadata_update(task.item_id, task.payload)
        else:
            self._process_file_update(task.item_id, task.payload, task.archive_path)

    def _sync_related(self, mod_id: int, payload: ModPayload) -> None:
        tag_manager = self._worker_tag_manager()
        tag_manager.sync_mod_tags(mod_id, payload.tags, payload.tag_groups)
        if payload.build_tags:
            tag_manager.sync_build_tags(mod_id, payload.build_tags)
        conflicts = payload.conflicts if payload.conflicts is not None else getattr(payload.mod, "conflicts", [])
        if not (self.options.sync_dependencies and self.metadata.defer(mod_id, payload)):
            self._sync_rules(mod_id, payload.deps, conflicts, complete=payload.deps_ok)
        self._worker_resource_syncer().sync_resources(mod_id, payload.mod, payload.images, payload.images_incomplete)

    def _sync_deferred_rules(self) -> None:
        # A long scan can outlive a file replacement or an authorship change.
        pending = self.metadata.resolved_after_scan()
        while batch := list(islice(pending, 50)):
            rows = self.api.get_mods_by_source_ids(self.source_name, [row[1] for row in batch])
            current = {row["id"]: row for row in rows}
            for mod_id, item, deps, conflicts, complete in batch:
                row = current.get(mod_id)
                expected = self.mod_index.get(item)
                if (not row or not expected or not expected.get("build_id") or not self.api.is_mod_author(row)
                        or row.get("condition") != "published" or str(row["source_id"]) != item
                        or row.get("build_id") != expected["build_id"]
                        or row.get("file_replaced_at") != expected.get("file_replaced_at")):
                    OW_LOG.warning("Skipping deferred relations for changed OW mod %s", mod_id)
                    continue
                try:
                    self._sync_rules(mod_id, deps, conflicts, complete=complete)
                except (RuntimeError, requests.RequestException) as exc:
                    OW_LOG.exception("Failed to synchronize relations for OW mod %s", mod_id)
                    if self._worker_error is None:
                        self._worker_error = exc

    def _sync_rules(self, mod_id: int, deps: list[SourceDependency], conflicts: list[str], *, complete: bool) -> None:
        # Dependencies first discovered in the archive may arrive after the producer exits.
        if self.options.sync_dependencies and self.metadata.game:
            targets = {dep.source_id for dep in deps} | set(conflicts)
            missing = sorted(item for item in targets - self.metadata.builtins if not self.mod_index.has(item))
            for start in range(0, len(missing), 50):
                batch = missing[start:start + 50]
                rows = self._worker_api().get_mods_by_source_ids(self.source_name, batch)
                self.mod_index.remember_many(batch, {str(row["source_id"]): row for row in rows})
        self._worker_dependency_manager().sync_dependencies(mod_id, deps, complete)
        self._worker_conflict_manager().sync_conflicts(
            mod_id, conflicts, **({} if complete else {"complete": False}),
        )

    def _apply_manifest(self, payload: ModPayload, archive: Path) -> None:
        if self.metadata.game in {"rimworld", "zomboid"}:
            payload.mod.version = ""
        self.metadata.enrich(payload, archive)
        self._apply_manifest_fields(payload)

    def _apply_manifest_fields(self, payload: ModPayload) -> None:
        manifest = payload.manifest
        if not manifest:
            return
        if manifest.description and (not payload.description or payload.description == payload.title) and (
            self.source_name != "factorio" or payload.is_new
        ):
            fields = mod_text(self.api, self.source_name, payload.title, manifest.description,
                              getattr(payload.mod, "summary", ""))
            if fields and fields[2]:
                payload.title, payload.short_desc, payload.description = fields
        if not getattr(payload.mod, "git_url", "") and (repository := manifest_repository(manifest)):
            payload.mod.git_url = repository
        if manifest.version and self.metadata.game in {"rimworld", "zomboid"}:
            payload.mod.version = manifest.version

    def _process_metadata_update(self, item_id: str, payload: ModPayload) -> None:
        if payload.ow_mod_id is None:
            return
        api = self._worker_api()
        # Historical version names are only assigned by the verified archive import.
        OW_LOG.info("Updating OW mod %s metadata", payload.ow_mod_id)
        git_url = self.adapter.source_git_url(payload.mod)
        with start_span(
            "ow.mod_upsert",
            {
                "ow.mod_id": payload.ow_mod_id,
                f"{self.source_name}.item_id": str(item_id),
                "ow.mode": "metadata_update",
            },
        ):
            updated = api.edit_mod(
                payload.ow_mod_id,
                payload.title,
                payload.short_desc,
                payload.description,
                self.source_name,
                item_id,
                self.game_id,
                self.options.public_mode,
                set_source=False,
                **({"git_url": git_url} if git_url is not None else {}),
            )
        if not updated:
            return
        self._sync_related(payload.ow_mod_id, payload)

    def _process_file_update(
        self,
        item_id: str,
        payload: ModPayload,
        archive_path: Path,
    ) -> None:
        api = self._worker_api()
        ow_mod = payload.ow_mod
        ow_mod_id = payload.ow_mod_id
        if ow_mod is None:
            ow_mod = api.get_mod_by_source(self.source_name, item_id)
            if ow_mod is not None:
                mod_id = ow_mod.get("id")
                try:
                    ow_mod_id = int(mod_id) if mod_id is not None else None
                except (TypeError, ValueError):
                    ow_mod_id = None
                if ow_mod_id is not None:
                    self.mod_index.set(str(item_id), ow_mod)
        if ow_mod is not None and _ow_recent_edit(ow_mod):
            OW_LOG.info(
                "Skipping OW mod %s download (recent edit within %s)",
                ow_mod_id,
                _recent_edit_window_label(),
            )
            self._notify_archive_done(item_id)
            self._safe_unlink(archive_path)
            return

        try:
            self._apply_manifest(payload, archive_path)
            git_url = self.adapter.source_git_url(payload.mod)
            with start_span(
                "ow.mod_upsert",
                {
                    "ow.mod_id": int(payload.ow_mod_id) if payload.ow_mod_id else None,
                    f"{self.source_name}.item_id": str(item_id),
                    "ow.mode": "upsert_with_file",
                },
            ):
                result = api.upsert_mod_with_file(
                    payload.title,
                    payload.short_desc,
                    payload.description,
                    self.source_name,
                    item_id,
                    self.game_id,
                    self.options.public_mode,
                    self.options.without_author,
                    archive_path,
                    existing_id=ow_mod_id,
                    version_name=getattr(payload.mod, "version", ""),
                    **({"git_url": git_url} if git_url is not None else {}),
                )
            if result is None:
                return
            ow_mod_id, created_now = result
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
            mod_index_entry = {
                **(ow_mod or {}),
                "id": int(ow_mod_id),
                "condition": "published",
                "source_id": item_id,
                ("file_published_at" if created_now else "file_replaced_at"): now_iso,
            }
            if created_now or "authors" not in mod_index_entry:
                mod_index_entry["authors"] = (
                    {} if created_now and self.options.without_author else {str(self.api.user_id): {}}
                )
            self.mod_index.set(str(item_id), mod_index_entry)
            if created_now:
                OW_LOG.info("Created OW mod %s for %s", int(ow_mod_id), item_id)
            else:
                OW_LOG.info("Updated OW mod %s file", int(ow_mod_id))
                if not api.can_sync_mod(ow_mod_id):
                    return

            if self.metadata.game and payload.manifest:
                current = api.get_mod_by_source(self.source_name, item_id)
                if not current or current.get("id") != ow_mod_id or not current.get("build_id"):
                    OW_LOG.warning("Cannot confirm published build for %s", ow_mod_id)
                    return
                self.mod_index.set(str(item_id), current)
                self.metadata.remember_build(
                    item_id, payload.manifest, current["build_id"], current.get("file_replaced_at")
                )
            elif self.metadata.game:
                self.metadata.forget(item_id)
            self._sync_related(int(ow_mod_id), payload)
        finally:
            self._notify_archive_done(item_id)
            self._safe_unlink(archive_path)

    def _clear_local_caches(self, reason: str) -> None:
        self.mod_index.clear()
        self.source_mod_cache.clear()
        self.adapter.clear_local_caches(self.mirror_root, self.source_root, self.source_id)
        resources_dir = self.mirror_root / "resources"
        if resources_dir.exists():
            if not resources_dir.is_dir():
                PARSER_LOG.warning(
                    "Skip cache cleanup for %s (%s): path is not a directory",
                    resources_dir,
                    reason,
                )
                return
            removed = 0
            for child in resources_dir.iterdir():
                try:
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                    removed += 1
                except FileNotFoundError:
                    continue
                except Exception as exc:
                    PARSER_LOG.warning(
                        "Failed to delete cache entry %s (%s): %s",
                        child,
                        reason,
                        exc,
                    )
            if removed:
                PARSER_LOG.info("Cache cleanup %s (%s): removed=%s", resources_dir, reason, removed)

    @staticmethod
    def _safe_unlink(path: Path) -> None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except Exception as exc:
            PARSER_LOG.warning("Failed to remove archive %s: %s", path, exc)

    def _build_payload(self, mod: SourceModProtocol, workshop_id: str) -> Optional[ModPayload]:
        title = mod.title
        if not title:
            title = f"{self.source_label} Mod {workshop_id}"
            self.source_log.warning("%s %s missing title, using fallback", self.source_label, workshop_id)
        raw_description = mod.description
        summary = str(getattr(mod, "summary", "") or "").strip()
        tags = mod.tags
        tag_groups = list(getattr(mod, "tag_groups", []) or [])
        self.source_log.debug("%s %s tags: %s", self.source_label, workshop_id, tags)
        if tag_groups:
            self.source_log.debug(
                "%s %s tag groups: %s",
                self.source_label,
                workshop_id,
                [(getattr(group, "name", ""), list(getattr(group, "tags", []) or [])) for group in tag_groups],
            )

        fields = mod_text(self.api, self.source_name, title, raw_description, summary)
        if fields is None:
            self.source_log.warning("Skipping %s with damaged description markup", workshop_id)
            return None
        title, short_desc, description = fields

        ow_mod = self.mod_index.get(str(workshop_id))
        ow_mod_id = int(ow_mod.get("id")) if ow_mod else None
        is_existing_mod = ow_mod_id is not None

        allow_image_scrape = (not is_existing_mod) or self.options.scrape_preview_images
        images_incomplete = is_existing_mod and not allow_image_scrape

        page_deps = [
            dep
            for dep in self._dependency_items(mod)
            if dep.source_id and dep.source_id != str(workshop_id)
        ]
        page_conflicts = [str(conflict) for conflict in getattr(mod, "conflicts", []) if conflict]
        page_conflicts = [conflict for conflict in page_conflicts if conflict != str(workshop_id)]
        page_ok = mod.page_ok

        with start_span(
            "images.prepare_payload",
            {
                f"{self.source_name}.item_id": str(workshop_id),
                "images.scrape_enabled": allow_image_scrape,
                "images.max_screenshots": self.options.max_screenshots,
            },
        ):
            images = self._collect_images(mod, allow_image_scrape)
            if not allow_image_scrape and mod.logo:
                images = [mod.logo]
            images = dedupe_images(images)
            if self.options.max_screenshots > 0 and images:
                logo = images[0]
                screenshots = images[1:]
                if len(screenshots) > self.options.max_screenshots:
                    screenshots = screenshots[: self.options.max_screenshots]
                images = [logo] + screenshots
        self.source_log.debug(
            "%s %s images: %s (logo=%s extra=%s)",
            self.source_label,
            workshop_id,
            len(images),
            bool(mod.logo),
            "on" if allow_image_scrape else "off",
        )

        payload = ModPayload(
            mod=mod,
            title=title,
            short_desc=short_desc,
            description=description,
            tags=tags,
            tag_groups=tag_groups,
            deps=page_deps,
            deps_ok=page_ok,
            images=images,
            images_incomplete=images_incomplete,
            ow_mod=ow_mod,
            ow_mod_id=ow_mod_id,
            is_new=ow_mod_id is None,
            conflicts=page_conflicts,
        )
        if self.metadata.game:
            self.metadata.enrich(payload, use_cache=not self._needs_file_update(mod, ow_mod))
        if payload.manifest:
            self._apply_manifest_fields(payload)
        # Optional packages from a save can number in the thousands. Resolve them
        # against the mirror after the scan, without crawling the author's library.
        self.dependency_manager.queue_missing_sources([
            dep.source_id for dep in payload.deps if not dep.recommendation_only
        ])
        self.conflict_manager.queue_missing_sources(payload.conflicts or [])
        return payload

    def _collect_images(self, mod: SourceModProtocol, allow_image_scrape: bool) -> List[str]:
        images: List[str] = []
        if mod.logo:
            images.append(mod.logo)
        if allow_image_scrape:
            images.extend(mod.screenshots)
        return [url for url in images if url]

    @staticmethod
    def _dependency_items(mod: SourceModProtocol) -> List[SourceDependency]:
        raw_items = getattr(mod, "dependency_items", None)
        normalized: List[SourceDependency] = []
        if raw_items is not None:
            for item in raw_items:
                source_id = str(getattr(item, "source_id", item) or "").strip()
                if not source_id:
                    continue
                normalized.append(
                    SourceDependency(
                        source_id,
                        bool(getattr(item, "optional", False)),
                        getattr(item, "rule", None),
                    )
                )
            return normalized

        for dep in getattr(mod, "dependencies", []) or []:
            source_id = str(dep or "").strip()
            if not source_id:
                continue
            normalized.append(SourceDependency(source_id, False))
        return normalized

    def _needs_file_update(
        self,
        mod: SourceModProtocol,
        ow_mod: Optional[Dict[str, Any]],
    ) -> bool:
        with start_span("mod.file_update_decision"):
            if ow_mod is None:
                return True
            if ow_mod.get("condition") == "draft":
                return True
            latest = getattr(mod, "released_ts", 0) or max(mod.updated_ts, mod.created_ts)
            file_ts = max(parse_ow_datetime(ow_mod.get(key)) for key in ("file_published_at", "file_replaced_at"))
            return latest > (file_ts or parse_ow_datetime(ow_mod.get("created_at")))

    def _download_mod_archive(self, mod: SourceModProtocol) -> Optional[Path]:
        item_id = str(mod.item_id)
        with start_span(
            "mod.download_archive",
            {
                f"{self.source_name}.item_id": str(item_id),
                f"{self.source_name}.source_id": self.source_id,
            },
        ):
            return self.adapter.download_archive(
                self.source_id,
                mod,
                self.mirror_root,
                self.source_root,
                self.depotdownloader_path,
                self.runner_url,
                self.options.timeout,
            )

    def _notify_archive_done(self, item_id: str) -> None:
        self.adapter.notify_archive_done(self.source_id, item_id, self.runner_url)

def sync_mods(
    api: ApiClient,
    source_id: Any,
    game_id: int,
    mirror_root: Path,
    steam_root: Path,
    page_size: int,
    timeout: int,
    max_pages: int,
    start_page: int,
    max_items: int,
    page_delay: float,
    max_screenshots: int,
    public_mode: int,
    without_author: bool,
    sync_tags: bool,
    prune_tags: bool,
    sync_dependencies: bool,
    prune_dependencies: bool,
    sync_resources: bool,
    prune_resources: bool,
    upload_resource_files: bool,
    scrape_preview_images: bool,
    scrape_required_items: bool,
    force_required_item_id: Optional[str],
    language: str,
    depotdownloader_path: Path,
    steamcmd_runner_url: Optional[str] = None,
    parser_type: Optional[str] = None,
) -> None:
    options = SyncOptions(
        page_size=page_size,
        timeout=timeout,
        max_pages=max_pages,
        start_page=start_page,
        max_items=max_items,
        page_delay=page_delay,
        max_screenshots=max_screenshots,
        public_mode=public_mode,
        without_author=without_author,
        sync_tags=sync_tags,
        prune_tags=prune_tags,
        sync_dependencies=sync_dependencies,
        prune_dependencies=prune_dependencies,
        sync_resources=sync_resources,
        prune_resources=prune_resources,
        upload_resource_files=upload_resource_files,
        scrape_preview_images=scrape_preview_images,
        scrape_required_items=scrape_required_items,
        force_required_item_id=force_required_item_id,
        language=language,
    )
    ModSyncer(
        api,
        source_id,
        game_id,
        mirror_root,
        steam_root,
        depotdownloader_path,
        steamcmd_runner_url,
        options,
        parser_type=parser_type,
    ).run()
