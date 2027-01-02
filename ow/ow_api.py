from __future__ import annotations

import base64
import hashlib
import json
import logging
import random
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests

from core.utils import truncate
from ow.bbcode import limit_description
from manifests import Requirement

_DEFAULT_LIMITS: Dict[str, int] = {
    "game_name": 128,
    "game_short_desc": 256,
    "game_desc": 10000,
    "mod_name": 128,
    "mod_short_description": 256,
    "mod_description": 10000,
    "tag_name": 128,
}

_UPLOAD_QUEUE_TIMEOUT_SECONDS = 7200
_UPLOAD_RETRY_SECONDS = 3
_UPLOAD_TRANSIENT_STATUSES = {408, 429, 500, 502, 503, 504}


@dataclass(frozen=True)
class StorageTransfer:
    transfer_url: str
    ws_url: str | None = None


@dataclass(frozen=True)
class StorageUploadResponse:
    status_code: int
    text: str
    headers: Dict[str, str]


@dataclass(frozen=True)
class StorageProgressUpdate:
    stage: str
    percent: int | None
    sent_bytes: int | None
    total_bytes: int | None
    explicit_percent: bool


class OWLimits:
    def __init__(self, defaults: Dict[str, int]) -> None:
        self._defaults = dict(defaults)
        self._limits = dict(defaults)

    def limit(self, key: str, fallback: int | None = None) -> int:
        if fallback is None:
            fallback = self._defaults.get(key, 0)
        try:
            value = int(self._limits.get(key, fallback))
        except (TypeError, ValueError):
            return fallback
        return value if value > 0 else fallback

    def update_from_openapi(self, openapi: Dict[str, Any]) -> bool:
        limits = _extract_limits(openapi)
        if not limits:
            return False
        self._limits = {**self._limits, **limits}
        return True

    def limit_mod_fields(
        self,
        name: str,
        short_desc: str,
        description: str,
    ) -> tuple[str, str, str]:
        name = truncate(name, self.limit("mod_name", _DEFAULT_LIMITS["mod_name"]))
        short_desc = truncate(
            short_desc,
            self.limit("mod_short_description", _DEFAULT_LIMITS["mod_short_description"]),
        )
        description = limit_description(
            description,
            self.limit("mod_description", _DEFAULT_LIMITS["mod_description"]),
        )
        return name, short_desc, description

    def limit_game_fields(self, name: str, short_desc: str, desc: str) -> tuple[str, str, str]:
        return (
            truncate(name, self.limit("game_name", _DEFAULT_LIMITS["game_name"])),
            truncate(short_desc, self.limit("game_short_desc", _DEFAULT_LIMITS["game_short_desc"])),
            truncate(desc, self.limit("game_desc", _DEFAULT_LIMITS["game_desc"])),
        )

    def limit_tag_name(self, name: str) -> str:
        return truncate(name, self.limit("tag_name", _DEFAULT_LIMITS["tag_name"]))

    def cap_limit(self, key: str, value: int) -> None:
        try:
            new_limit = int(value)
        except (TypeError, ValueError):
            return
        if new_limit <= 0:
            return
        current = self._limits.get(key, self._defaults.get(key))
        if current is None or new_limit < int(current):
            self._limits[key] = new_limit


_GLOBAL_LIMITS = OWLimits(_DEFAULT_LIMITS)


def _extract_limits(openapi: Dict[str, Any]) -> Dict[str, int]:
    found: Dict[str, int] = {}
    schemas = openapi.get("components", {}).get("schemas", {})
    if not isinstance(schemas, dict):
        return found
    for schema_name, schema in schemas.items():
        if not isinstance(schema, dict):
            continue
        props = schema.get("properties", {})
        if not isinstance(props, dict):
            continue
        for key, prop in props.items():
            if not isinstance(prop, dict):
                continue
            limit = prop.get("maxLength")
            try:
                limit_value = int(limit)
            except (TypeError, ValueError):
                continue
            if limit_value <= 0:
                continue

            mapped_key: str | None = None
            if schema_name.startswith("Game"):
                if key == "name":
                    mapped_key = "game_name"
                elif key == "short_description":
                    mapped_key = "game_short_desc"
                elif key == "description":
                    mapped_key = "game_desc"
            elif schema_name.startswith("Mod"):
                if key == "name":
                    mapped_key = "mod_name"
                elif key == "short_description":
                    mapped_key = "mod_short_description"
                elif key == "description":
                    mapped_key = "mod_description"
            elif schema_name.startswith("Tag") and key == "name":
                mapped_key = "tag_name"

            if mapped_key is None:
                continue
            current = found.get(mapped_key)
            if current is None or limit_value < current:
                found[mapped_key] = limit_value
    return found


def _response_items(payload: Any) -> list[Any]:
    if isinstance(payload, dict):
        items = payload.get("items")
        if isinstance(items, list):
            return items
        results = payload.get("results")
        if isinstance(results, list):
            return results
    if isinstance(payload, list):
        return payload
    return []


def _response_total(payload: Any) -> int | None:
    if not isinstance(payload, dict):
        return None
    pagination = payload.get("pagination")
    if isinstance(pagination, dict):
        total = pagination.get("total")
        try:
            if total is None:
                return None
            return int(total)
        except (TypeError, ValueError):
            return None
    total = payload.get("database_size")
    try:
        if total is None:
            return None
        return int(total)
    except (TypeError, ValueError):
        return None


def _clamp_page_size(page_size: int) -> int:
    try:
        value = int(page_size)
    except (TypeError, ValueError):
        value = 1
    return max(1, min(value, 50))


_UNSET = object()


class OWClient:
    def __init__(
        self,
        base_url: str,
        login: str,
        password: str,
        timeout: int,
        *,
        retries: int = 3,
        retry_backoff: float = 1.0,
        limits: OWLimits | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.login_name = login
        self.password = password
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self.retry_backoff = max(0.0, float(retry_backoff))
        self.limits = limits or _GLOBAL_LIMITS
        self.user_id: int | None = None
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "openworkshop-mirror/2.0"})
        self._retry_statuses = {500, 502, 503, 504}

    def login(self) -> None:
        self.user_id = None
        if not self.login_name or not self.password:
            raise RuntimeError("Missing OW_LOGIN or OW_PASSWORD environment variables")
        url = f"{self.base_url}/sessions"
        response = self.session.post(
            url,
            json={"method": "password", "login": self.login_name, "password": self.password},
            timeout=self.timeout,
        )
        if response.status_code not in {200, 201}:
            raise RuntimeError(
                f"Login failed: {response.status_code} {response.text[:200]}"
            )
        try:
            user_id = response.json()["user_id"]
        except (ValueError, KeyError, TypeError) as exc:
            raise RuntimeError("Manager session response lacks a valid user_id") from exc
        if type(user_id) is not int or user_id < 1:
            raise RuntimeError("Manager session response lacks a valid user_id")
        self.user_id = user_id

    def is_mod_author(self, mod: Dict[str, Any]) -> bool:
        authors = mod.get("authors")
        return (
            self.user_id is not None
            and isinstance(authors, dict)
            and str(self.user_id) in authors
        )

    def can_sync_mod(self, mod_id: int) -> bool:
        response = self.request("get", f"/mods/{mod_id}", params={"include": ["authors"]})
        if response.status_code not in (403, 404):
            response.raise_for_status()
            if self.is_mod_author(response.json()):
                return True
        logging.info("Skipping OW mod %s: bot authorship could not be confirmed", mod_id)
        return False

    @staticmethod
    def _is_name_too_long_message(message: str | None) -> bool:
        if not message:
            return False
        lower = message.lower()
        if "name" in lower and "too long" in lower:
            return True
        if "назв" in lower and "длин" in lower:
            return True
        return False

    def _fallback_name_limits(self, current_limit: int) -> List[int]:
        candidates = [
            int(current_limit * 0.8),
            int(current_limit * 0.6),
            64,
            48,
            32,
        ]
        result: List[int] = []
        for value in candidates:
            if value <= 0 or value >= current_limit:
                continue
            if value not in result:
                result.append(value)
        return result

    def _retry_mod_name(
        self,
        request_fn: Callable[[str], requests.Response],
        name: str,
        response: requests.Response,
    ) -> requests.Response:
        if response.status_code != 413 or not self._is_name_too_long_message(response.text):
            return response
        current_limit = self.limits.limit("mod_name", _DEFAULT_LIMITS["mod_name"])
        for new_limit in self._fallback_name_limits(current_limit):
            truncated = truncate(name, new_limit)
            if not truncated or truncated == name:
                continue
            logging.warning(
                "OW mod_name too long, retrying with limit %s (was %s)",
                new_limit,
                current_limit,
            )
            new_response = request_fn(truncated)
            if (
                new_response.status_code == 413
                and self._is_name_too_long_message(new_response.text)
            ):
                response = new_response
                continue
            if self.is_success(new_response):
                self.limits.cap_limit("mod_name", new_limit)
            return new_response
        return response

    def request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        url = f"{self.base_url}{path}"
        files = kwargs.get("files")

        def reset_files() -> None:
            if not files:
                return
            for value in files.values():
                file_obj = None
                if isinstance(value, tuple):
                    if len(value) >= 2:
                        file_obj = value[1]
                else:
                    file_obj = value
                if file_obj is None:
                    continue
                seek = getattr(file_obj, "seek", None)
                if callable(seek):
                    try:
                        seek(0)
                    except (OSError, ValueError):
                        pass

        attempts = self.retries + 1
        last_exc: Exception | None = None
        for attempt in range(1, attempts + 1):
            if attempt > 1:
                reset_files()
            try:
                response = self.session.request(
                    method, url, timeout=self.timeout, **kwargs
                )
            except requests.RequestException as exc:
                last_exc = exc
                if attempt >= attempts:
                    raise
                self._sleep_backoff(attempt, method, url, exc)
                continue

            if response.status_code in (401, 403):
                response.close()
                logging.warning("Session expired, re-authenticating")
                self.login()
                if attempt > 1:
                    reset_files()
                response = self.session.request(
                    method, url, timeout=self.timeout, **kwargs
                )

            if response.status_code in self._retry_statuses and attempt < attempts:
                response.close()
                self._sleep_backoff(
                    attempt,
                    method,
                    url,
                    RuntimeError(f"HTTP {response.status_code}"),
                )
                continue

            return response

        if last_exc:
            raise last_exc
        return response

    def load_limits(self) -> bool:
        try:
            response = self.request("get", "/openapi.json")
        except (requests.RequestException, RuntimeError) as exc:
            logging.warning("Failed to load OW OpenAPI limits: %s", exc)
            return False
        if not self.is_success(response):
            logging.warning(
                "Failed to load OW OpenAPI limits: %s %s",
                response.status_code,
                (response.text or "")[:200],
            )
            return False
        try:
            payload = response.json()
        except ValueError as exc:
            logging.warning("Failed to parse OW OpenAPI limits: %s", exc)
            return False
        if not self.limits.update_from_openapi(payload):
            logging.warning("OW OpenAPI limits not found, using defaults")
            return False
        logging.info(
            "Loaded OW limits: mod_name=%s short_desc=%s desc=%s",
            self.limits.limit("mod_name"),
            self.limits.limit("mod_short_description"),
            self.limits.limit("mod_description"),
        )
        return True

    def limit_mod_fields(
        self, name: str, short_desc: str, description: str
    ) -> tuple[str, str, str]:
        return self.limits.limit_mod_fields(name, short_desc, description)

    def list_mods(self, game_id: int, page_size: int) -> List[Dict[str, Any]]:
        def fetch(page: int) -> Dict[str, Any]:
            params = {
                "page_size": _clamp_page_size(page_size),
                "page": page,
                "game_id": game_id,
                "include": ["dates"],
            }
            response = self.request("get", "/mods", params=params)
            response.raise_for_status()
            return response.json()

        return [item for item in list_all_pages(fetch) if isinstance(item, dict)]

    def get_mod_by_source(self, source: str, source_id: Any) -> Optional[Dict[str, Any]]:
        for item in self.get_mods_by_source_ids(source, [source_id], page_size=1):
            if str(item.get("source_id")) == str(source_id):
                return item
        return None

    def get_mods_by_source_ids(
        self, source: str, source_ids: List[Any], page_size: int = 50
    ) -> List[Dict[str, Any]]:
        if not source_ids:
            return []
        size = _clamp_page_size(max(page_size, len(source_ids)))

        def find(ids: List[Any], *, include_own_hidden: bool = False) -> List[Dict[str, Any]]:
            def fetch(page: int) -> Dict[str, Any]:
                params = {
                    "page_size": size,
                    "page": page,
                    "sources": [source],
                    "source_ids": ids,
                    "include": ["dates", "authors"],
                }
                if include_own_hidden:
                    params.update(author_id=self.user_id, show_not_public=True)
                response = self.request("get", "/mods", params=params)
                response.raise_for_status()
                return response.json()

            return [item for item in list_all_pages(fetch) if isinstance(item, dict)]

        mods = find(source_ids)
        found = {str(mod.get("source_id")) for mod in mods}
        missing = [source_id for source_id in source_ids if str(source_id) not in found]
        if missing and self.user_id is not None:
            mods.extend(find(missing, include_own_hidden=True))
        return mods

    def find_mod_by_source(self, source: str, source_id: Any) -> Optional[int]:
        mod = self.get_mod_by_source(source, source_id)
        if mod is None:
            return None
        mod_id = mod.get("id")
        if mod_id is None:
            return None
        try:
            return int(mod_id)
        except (TypeError, ValueError):
            return None

    def list_games_by_source(
        self,
        source: str,
        source_id: Any,
        page_size: int,
    ) -> List[Dict[str, Any]]:
        def fetch(page: int) -> Dict[str, Any]:
            response = self.request(
                "get",
                "/games",
                params={
                    "page_size": _clamp_page_size(page_size),
                    "page": page,
                    "sources": [source],
                    "source_ids": [source_id],
                },
            )
            response.raise_for_status()
            return response.json()

        return [item for item in list_all_pages(fetch) if isinstance(item, dict)]

    def get_game(self, game_id: int) -> Dict[str, Any]:
        response = self.request("get", f"/games/{game_id}")
        if response.status_code == 404:
            raise RuntimeError("Game not found")
        response.raise_for_status()
        return response.json()

    def add_game(self, name: str, short_desc: str, desc: str) -> int:
        name, short_desc, desc = self.limits.limit_game_fields(name, short_desc, desc)
        response = self.request(
            "post",
            "/games",
            json={
                "name": name,
                "short_description": short_desc,
                "description": desc,
                "type": "game",
            },
        )
        if not self.is_success(response):
            raise RuntimeError(
                f"Failed to add game: {response.status_code} {response.text}"
            )
        game_id = self.extract_id(response)
        if game_id is not None:
            return game_id
        raise RuntimeError("Failed to parse game id from response")

    def edit_game_source(self, game_id: int, source: str, source_id: Any) -> None:
        response = self.request(
            "patch",
            f"/games/{game_id}",
            json={
                "source": source,
                "source_id": source_id,
            },
        )
        if not self.is_success(response):
            logging.warning(
                "Failed to update game source: %s %s",
                response.status_code,
                (response.text or "")[:200],
            )

    def get_mod_details(self, mod_id: int) -> Dict[str, Any]:
        response = self.request(
            "get",
            f"/mods/{mod_id}",
            params={
                "include": [
                    "short_description",
                    "description",
                    "dates",
                    "game",
                ],
            },
        )
        response.raise_for_status()
        return response.json()

    @staticmethod
    def _redirect_location(response: requests.Response) -> Optional[str]:
        location = response.headers.get("Location") or response.headers.get("location")
        if not location:
            return None
        return urljoin(response.url, location)

    @staticmethod
    def _json_payload(response: requests.Response) -> Dict[str, Any] | None:
        try:
            payload = response.json()
        except ValueError:
            return None
        if isinstance(payload, dict):
            return payload
        return None

    @staticmethod
    def _parse_transfer_token_payload(token: str | None) -> Dict[str, Any] | None:
        raw = str(token or "").strip()
        if not raw:
            return None
        parts = raw.split(".")
        if len(parts) < 2:
            return None
        payload = parts[1].replace("-", "+").replace("_", "/")
        padding = len(payload) % 4
        if padding:
            payload += "=" * (4 - padding)
        try:
            decoded = base64.b64decode(payload)
            parsed = json.loads(decoded.decode("utf-8"))
        except (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        if isinstance(parsed, dict):
            return parsed
        return None

    @staticmethod
    def _job_id_from_transfer_token(transfer_url: str) -> str | None:
        token = urlparse(transfer_url).query
        if token:
            token_value = dict(parse_qsl(token, keep_blank_values=True)).get("token")
        else:
            token_value = None
        payload = OWClient._parse_transfer_token_payload(token_value)
        if not isinstance(payload, dict):
            return None
        job_id = payload.get("job_id")
        if job_id is None:
            return None
        rendered = str(job_id).strip()
        return rendered or None

    @staticmethod
    def _derive_transfer_ws_url(transfer_url: str, payload: Dict[str, Any] | None) -> str | None:
        if payload:
            ws_url = payload.get("ws_url")
            if isinstance(ws_url, str) and ws_url.strip():
                return ws_url.strip()
        parsed_upload = urlparse(transfer_url)
        token = dict(parse_qsl(parsed_upload.query, keep_blank_values=True)).get("token")
        if not token:
            return None
        job_id = None
        if payload:
            payload_job_id = payload.get("job_id")
            if payload_job_id is not None:
                job_id = str(payload_job_id).strip() or None
        if not job_id:
            job_id = OWClient._job_id_from_transfer_token(transfer_url)
        if not job_id:
            return None
        ws_scheme = "wss" if parsed_upload.scheme == "https" else "ws"
        ws_query = urlencode({"token": token})
        return urlunparse(
            (
                ws_scheme,
                parsed_upload.netloc,
                f"/transfer/ws/{job_id}",
                "",
                ws_query,
                "",
            )
        )

    @staticmethod
    def _normalize_ws_url(ws_url: str | None) -> str | None:
        raw = str(ws_url or "").strip()
        if not raw:
            return None
        if raw.startswith("http://"):
            return "ws://" + raw[len("http://") :]
        if raw.startswith("https://"):
            return "wss://" + raw[len("https://") :]
        return raw

    def _transfer_from_init(self, response: requests.Response) -> StorageTransfer | None:
        payload = self._json_payload(response)
        transfer_url = None
        if payload:
            candidate = payload.get("transfer_url")
            if isinstance(candidate, str) and candidate.strip():
                transfer_url = urljoin(response.url, candidate.strip())
        if not transfer_url:
            transfer_url = self._redirect_location(response)
        if not transfer_url:
            return None
        ws_url = self._normalize_ws_url(self._derive_transfer_ws_url(transfer_url, payload))
        return StorageTransfer(transfer_url=transfer_url, ws_url=ws_url)

    @staticmethod
    def _storage_progress_update(payload: Dict[str, Any]) -> StorageProgressUpdate:
        stage = str(payload.get("stage") or "").strip().lower()

        explicit_percent = payload.get("percent")
        try:
            percent_value = int(explicit_percent) if explicit_percent is not None else None
        except (TypeError, ValueError):
            percent_value = None
        if percent_value is not None:
            percent_value = max(0, min(100, percent_value))

        total = payload.get("total")
        sent = payload.get("bytes")
        try:
            total_value = int(total) if total is not None else None
        except (TypeError, ValueError):
            total_value = None
        try:
            sent_value = int(sent) if sent is not None else None
        except (TypeError, ValueError):
            sent_value = None

        if percent_value is None and total_value and total_value > 0 and sent_value is not None:
            percent_value = min(100, int((sent_value * 100) / total_value))

        return StorageProgressUpdate(
            stage=stage,
            percent=percent_value,
            sent_bytes=sent_value,
            total_bytes=total_value,
            explicit_percent=explicit_percent is not None,
        )

    def _upload_file_to_storage(
        self, redirect_response: requests.Response, file_path,
    ) -> StorageUploadResponse:
        """Keep the same job ID while waiting, sending and reconciling a transfer."""
        payload = self._json_payload(redirect_response) or {}
        transfer = self._transfer_from_init(redirect_response)
        if transfer is None:
            raise RuntimeError("Storage init does not contain transfer URL")
        job_id = str(payload.get("id") or self._job_id_from_transfer_token(transfer.transfer_url) or "")
        if not job_id:
            raise RuntimeError("Storage init does not contain job ID")
        path = Path(file_path)
        size = path.stat().st_size
        started_at = time.monotonic()
        deadline = started_at + _UPLOAD_QUEUE_TIMEOUT_SECONDS
        token = dict(parse_qsl(urlparse(transfer.transfer_url).query)).get("token")
        expires_at = (self._parse_transfer_token_payload(token) or {}).get("exp")
        renew_at = time.monotonic() + max(0.0, (float(expires_at) - time.time()) / 2) if expires_at else 0.0
        accepted = False
        retry_seconds = _UPLOAD_RETRY_SECONDS
        status_path = f"/uploads/{job_id}"
        stage = "manager_status"
        last_http_status = None
        manager_status = None
        admission_status = None
        upload_http_status = None

        def failure(status_code: int, reason: str) -> StorageUploadResponse:
            elapsed = round(time.monotonic() - started_at, 1)
            logging.warning(
                "%s: job_id=%s stage=%s status_code=%s last_http_status=%s "
                "manager_status=%s admission_status=%s upload_http_status=%s "
                "size_bytes=%s elapsed_seconds=%s",
                reason, job_id, stage, status_code, last_http_status,
                manager_status, admission_status, upload_http_status, size, elapsed,
                extra={
                    "ow.storage.job.id": job_id,
                    "ow.storage.transfer.stage": stage,
                    "ow.storage.transfer.result_code": status_code,
                    "ow.storage.transfer.elapsed_seconds": elapsed,
                },
            )
            return StorageUploadResponse(status_code, reason, {})

        while time.monotonic() < deadline:
            try:
                stage = "manager_confirmation" if accepted else "manager_status"
                last_http_status = None
                with self.request("get", status_path) as response:
                    last_http_status = response.status_code
                    if response.ok:
                        status = response.json().get("status")
                        manager_status = status
                        if status == "completed":
                            return StorageUploadResponse(200, "", {})
                        if status == "failed":
                            return failure(409, "Storage processing failed")
                    elif response.status_code not in _UPLOAD_TRANSIENT_STATUSES:
                        return failure(response.status_code, "Upload status unavailable")
                if accepted:
                    time.sleep(retry_seconds)
                    continue
                if time.monotonic() >= renew_at:
                    stage = "credential_renewal"
                    last_http_status = None
                    with self.request("post", status_path + "/credential") as response:
                        last_http_status = response.status_code
                        if response.status_code == 409:  # Manager may just have committed.
                            time.sleep(retry_seconds)
                            continue
                        if response.status_code in _UPLOAD_TRANSIENT_STATUSES:
                            time.sleep(retry_seconds)
                            continue
                        response.raise_for_status()
                        renewed = self._transfer_from_init(response)
                        if renewed is None:
                            raise RuntimeError("Storage credential renewal did not return a transfer URL")
                        transfer = renewed
                        token = dict(parse_qsl(urlparse(transfer.transfer_url).query)).get("token")
                        claims = self._parse_transfer_token_payload(token) or {}
                        expires = float(claims.get("exp") or time.time() + 60)
                        renew_at = time.monotonic() + max(1.0, (expires - time.time()) / 2)
                parsed = urlparse(transfer.transfer_url)
                if not parsed.path.endswith("/transfer/upload"):
                    raise RuntimeError("Unexpected Storage transfer endpoint")
                prepare_url = urlunparse(parsed._replace(path=parsed.path[:-len("upload")] + "prepare"))
                # Prepare is idempotent and refreshes the same waiting ticket. This
                # also recovers a lost POST response without sending the bytes again.
                stage = "storage_admission"
                last_http_status = None
                with requests.post(prepare_url, json={"size": size}, timeout=self.timeout) as response:
                    last_http_status = response.status_code
                    if response.status_code == 409:
                        # An upload may have completed and released its ticket between polls.
                        accepted = True
                        continue
                    if response.status_code in _UPLOAD_TRANSIENT_STATUSES:
                        time.sleep(retry_seconds)
                        continue
                    if not response.ok:
                        return failure(response.status_code, "Storage admission rejected")
                    data = response.json()
                    retry_seconds = max(1.0, min(10.0, int(data.get("retry_interval_ms", 3000)) / 1000))
                    state = data.get("status")
                    admission_status = state
                if state == "stored":
                    accepted = True
                    continue
                if state == "expired":
                    return failure(409, "Storage reservation expired")
                if state != "ready":
                    time.sleep(retry_seconds)
                    continue
                stage = "storage_upload"
                last_http_status = None
                with path.open("rb") as handle:
                    with requests.post(transfer.transfer_url, data=handle,
                                       headers={"Content-Type": "application/octet-stream"},
                                       timeout=(self.timeout, 3600), allow_redirects=False) as response:
                        last_http_status = response.status_code
                        upload_http_status = response.status_code
                        if response.ok:
                            accepted = True
                        elif response.status_code not in _UPLOAD_TRANSIENT_STATUSES | {409}:
                            return failure(response.status_code, "Storage upload rejected")
                # On conflict or an uncertain HTTP response, recheck the same ticket.
            except requests.HTTPError as exc:
                if exc.response is not None and exc.response.status_code not in _UPLOAD_TRANSIENT_STATUSES:
                    return failure(exc.response.status_code, "Upload credentials unavailable")
                logging.warning("Storage transfer %s temporarily unavailable (%s)", job_id, type(exc).__name__)
            except requests.RequestException as exc:
                logging.warning("Storage transfer %s temporarily unavailable (%s)", job_id, type(exc).__name__)
            time.sleep(retry_seconds)
        return failure(504, "Storage transfer did not finish within the deadline")

    def _find_mod_by_source_with_wait(
        self,
        source: str,
        source_id: Any,
        *,
        attempts: int = 6,
        delay: float = 1.0,
    ) -> Optional[int]:
        attempts = max(1, int(attempts))
        for idx in range(attempts):
            mod_id = self.find_mod_by_source(source, source_id)
            if mod_id is not None:
                return mod_id
            if idx + 1 < attempts:
                time.sleep(max(0.0, float(delay)))
        return None

    def add_mod(
        self,
        name: str,
        short_desc: str,
        desc: str,
        source: str,
        source_id: Any,
        game_id: int,
        public_mode: int,
        without_author: bool,
        file_path,
        *,
        return_created: bool = False,
        git_url: Any = _UNSET,
        version_name: str = "",
    ) -> int | tuple[int, bool]:
        name, short_desc, desc = self.limits.limit_mod_fields(name, short_desc, desc)

        def _result(mod_id: int, created: bool) -> int | tuple[int, bool]:
            if return_created:
                return mod_id, created
            return mod_id

        def send(mod_name: str) -> requests.Response:
            data = {
                "name": mod_name,
                "short_description": short_desc,
                "description": desc,
                "source": source,
                "source_id": source_id,
                "game_id": game_id,
                "public": public_mode,
                "without_author": bool(without_author),
            }
            if git_url is not _UNSET:
                data["git_url"] = git_url
            return self.request(
                "post",
                "/mods",
                json=data,
            )

        response = send(name)
        if response.status_code in (409, 412):
            existing_id = self._find_mod_by_source_with_wait(source, source_id)
            if existing_id is not None:
                return _result(existing_id, False)
            raise RuntimeError(
                f"Failed to add mod: {response.status_code} {response.text}"
            )
        response = self._retry_mod_name(send, name, response)
        if response.status_code in (409, 412):
            existing_id = self._find_mod_by_source_with_wait(source, source_id)
            if existing_id is not None:
                return _result(existing_id, False)
            raise RuntimeError(
                f"Failed to add mod: {response.status_code} {response.text}"
            )
        if not self.is_success(response):
            raise RuntimeError(
                f"Failed to add mod: {response.status_code} {response.text}"
            )
        mod_id = self.extract_id(response)
        if mod_id is not None:
            self._upload_archive(mod_id, file_path, None, version_name)
            return _result(mod_id, True)
        mod_id = self._find_mod_by_source_with_wait(source, source_id)
        if mod_id is not None:
            return _result(mod_id, False)
        raise RuntimeError("Failed to parse mod id from response")

    @staticmethod
    def _is_mod_source_conflict_error(exc: RuntimeError) -> bool:
        message = str(exc)
        return "MOD_SOURCE_ALREADY_EXISTS" in message

    def upsert_mod_with_file(
        self,
        name: str,
        short_desc: str,
        desc: str,
        source: str,
        source_id: Any,
        game_id: int,
        public_mode: int,
        without_author: bool,
        file_path,
        *,
        existing_id: int | None = None,
        git_url: Any = _UNSET,
        version_name: str = "",
    ) -> tuple[int, bool] | None:
        mod_id = existing_id if existing_id is not None else self.find_mod_by_source(source, source_id)
        if mod_id is None:
            try:
                add_result = self.add_mod(
                    name,
                    short_desc,
                    desc,
                    source,
                    source_id,
                    game_id,
                    public_mode,
                    without_author,
                    file_path,
                    return_created=True,
                    git_url=git_url,
                    version_name=version_name,
                )
            except RuntimeError as exc:
                if not self._is_mod_source_conflict_error(exc):
                    raise
                mod_id = self._find_mod_by_source_with_wait(source, source_id, attempts=12, delay=1.5)
                if mod_id is None:
                    logging.info("Skipping OW source %s/%s: existing mod is not visible", source, source_id)
                    return None
            else:
                mod_id, created = add_result
                if created:
                    return mod_id, True

        if not self.edit_mod(
            mod_id,
            name,
            short_desc,
            desc,
            source,
            source_id,
            game_id,
            public_mode,
            file_path,
            set_source=False,
            git_url=git_url,
            version_name=version_name,
        ):
            return None
        return mod_id, False

    def edit_mod(
        self,
        mod_id: int,
        name: str,
        short_desc: str,
        desc: str,
        source: str,
        source_id: Any,
        game_id: int,
        public_mode: int,
        file_path=None,
        *,
        set_source: bool = True,
        git_url: Any = _UNSET,
        version_name: str = "",
    ) -> bool:
        if not self.can_sync_mod(mod_id):
            return False
        name, short_desc, desc = self.limits.limit_mod_fields(name, short_desc, desc)

        def send(mod_name: str) -> requests.Response:
            data = {
                "name": mod_name,
                "game_id": game_id,
                "public": public_mode,
            }
            # The portal can withdraw either description independently of a release.
            if short_desc or source != "factorio":
                data["short_description"] = short_desc
            if desc or source != "factorio":
                data["description"] = desc
            if set_source:
                data["source"] = source
                data["source_id"] = source_id
            if git_url is not _UNSET:
                data["git_url"] = git_url
            return self.request("patch", f"/mods/{mod_id}", json=data)

        response = send(name)
        response = self._retry_mod_name(send, name, response)
        if not self.is_success(response):
            raise RuntimeError(
                f"Failed to edit mod {mod_id}: {response.status_code} {response.text}"
            )
        if file_path:
            self._upload_archive(mod_id, file_path, self._mirror_build(mod_id, version_name), version_name)
        return True

    def list_tags(
        self,
        game_id: int,
        page_size: int,
        *,
        include: List[str] | None = None,
    ) -> List[Dict[str, Any]]:
        def fetch(page: int) -> Dict[str, Any]:
            params: Dict[str, Any] = {
                "game_id": game_id,
                "page_size": _clamp_page_size(page_size),
                "page": page,
            }
            if include:
                params["include"] = list(include)
            response = self.request("get", "/tags", params=params)
            response.raise_for_status()
            return response.json()

        return [item for item in list_all_pages(fetch) if isinstance(item, dict)]

    def list_tag_groups(self, game_id: int, page_size: int) -> List[Dict[str, Any]]:
        def fetch(page: int) -> Dict[str, Any]:
            response = self.request(
                "get", "/tag-groups",
                params={"game_id": game_id, "page_size": _clamp_page_size(page_size), "page": page},
            )
            response.raise_for_status()
            return response.json()

        return [item for item in list_all_pages(fetch) if isinstance(item, dict)]

    def add_tag(self, name: str, *, game_id: int, group_id: int | None = None) -> int:
        payload: Dict[str, Any] = {"name": self.limits.limit_tag_name(name), "game_id": game_id, "language": "all"}
        if group_id is not None:
            payload["group_id"] = int(group_id)
        response = self.request(
            "post",
            "/tags",
            json=payload,
        )
        if not self.is_success(response):
            raise RuntimeError(
                f"Failed to add tag: {response.status_code} {response.text}"
            )
        tag_id = self.extract_id(response)
        if tag_id is not None:
            return tag_id
        raise RuntimeError("Failed to parse tag id from response")

    def add_tag_group(self, name: str, *, game_id: int) -> int:
        response = self.request(
            "post",
            "/tag-groups",
            json={"name": self.limits.limit_tag_name(name), "game_id": game_id, "language": "all"},
        )
        if not self.is_success(response):
            raise RuntimeError(
                f"Failed to add tag group: {response.status_code} {response.text}"
            )
        group_id = self.extract_id(response)
        if group_id is not None:
            return group_id
        raise RuntimeError("Failed to parse tag group id from response")

    def patch_tag(
        self,
        tag_id: int,
        *,
        name: str | None = None,
        group_id: int | None = None,
    ) -> None:
        payload: Dict[str, Any] = {}
        if name is not None:
            payload["name"] = self.limits.limit_tag_name(name)
        payload["group_id"] = group_id
        response = self.request("patch", f"/tags/{tag_id}", json=payload)
        if not self.is_success(response):
            raise RuntimeError(
                f"Failed to patch tag {tag_id}: {response.status_code} {(response.text or '')[:200]}"
            )

    def get_mod_tags(self, mod_id: int) -> List[int]:
        def fetch(page: int) -> Dict[str, Any]:
            response = self.request(
                "get",
                f"/mods/{mod_id}/tags",
                params={"page_size": 50, "page": page},
            )
            if response.status_code == 404:
                return {"items": []}
            response.raise_for_status()
            return response.json()

        tag_ids: List[int] = []
        for item in list_all_pages(fetch):
            if isinstance(item, dict):
                tag_id = item.get("id") or item.get("tag_id")
            else:
                tag_id = item
            if tag_id is None:
                continue
            tag_ids.append(int(tag_id))
        return tag_ids

    def add_mod_tag(self, mod_id: int, tag_id: int) -> None:
        response = self.request("post", f"/mods/{mod_id}/tags/{tag_id}")
        if not self.is_success(response):
            raise RuntimeError(
                f"Failed to add tag {tag_id} to mod {mod_id}: "
                f"{response.status_code} {(response.text or '')[:200]}"
            )

    def delete_mod_tag(self, mod_id: int, tag_id: int) -> None:
        response = self.request("delete", f"/mods/{mod_id}/tags/{tag_id}")
        if not self.is_success(response):
            logging.warning(
                "Failed to delete tag %s from mod %s: %s %s",
                tag_id,
                mod_id,
                response.status_code,
                (response.text or "")[:200],
            )

    def _mirror_build(self, mod_id: int, version_name: str | None = None) -> dict | None:
        # Manager returns drafts first, then releases by version_order (newest first).
        response = self.request("get", f"/mods/{mod_id}/versions", params={"editor": True, "limit": 2})
        response.raise_for_status()
        versions = response.json()["items"]
        if not versions:
            return None
        current = versions[0]
        builds = current["builds"]
        if current.get("status") == "draft" and not builds and version_name is not None:
            if current.get("name") == (version_name or "Без номера"):
                return None  # create_version replays the original request key
        if (len(builds) != 1 or builds[0]["status"] != "published"
                or current.get("status", "published") != "published"):
            raise RuntimeError(f"Ambiguous or unpublished mirror build for mod {mod_id}")
        if version_name is not None:
            if not version_name and current.get("name", "Без номера") != "Без номера":
                raise RuntimeError(f"Cannot replace named release without a version for mod {mod_id}")
            if version_name and current["name"] != version_name:
                return None
        return builds[0]

    def name_existing_release(
        self, mod_id: int, build_id: int, name: str, *, file_replaced_at: str | None = None,
    ) -> bool:
        """Enrich a legacy card only when the expected build is still current."""
        build = self._mirror_build(mod_id)
        if not build or build["id"] != build_id:
            return False
        path = f"/mods/{mod_id}/versions/{build['version_id']}"
        result = self.request("get", path, params={"editor": True})
        result.raise_for_status()
        current = result.json()
        if (len(current["builds"]) != 1 or current["builds"][0]["id"] != build_id
                or current["builds"][0].get("file_replaced_at") != file_replaced_at):
            return False
        if current["name"] == name:
            return True
        if current["name"] != "Без номера":
            return False
        self.request("patch", path, json={"name": name}).raise_for_status()
        return True

    def _upload_archive(self, mod_id: int, file_path, build: dict | None, version_name: str = "") -> None:
        path = Path(file_path)
        data = {
            "kind": "mod_archive", "owner_type": "mod", "owner_id": mod_id,
            "request_id": uuid.uuid4().hex, "format": path.suffix[1:].lower(),
            "filename": path.name,
        }
        if build is None:
            key = (hashlib.sha256(f"{mod_id}:{version_name}".encode()).hexdigest()
                   if version_name else f"mirror-initial-{mod_id}")
            version = self.request(
                "post", f"/mods/{mod_id}/versions",
                json={"name": version_name or "Без номера", "request_id": key},
            )
            version.raise_for_status()
            release = version.json()
            if release.get("status", "draft") != "draft":
                raise RuntimeError(f"Refusing to overwrite an older or withdrawn release of mod {mod_id}")
            data.update(mode="create", version_id=release["id"])
        else:
            data.update(mode="replace", build_id=build["id"])
        job = self.request("post", "/uploads", json=data, allow_redirects=False)
        if not self.is_success(job):
            raise RuntimeError(f"Failed to prepare archive for {mod_id}: {job.status_code}")
        build_id = job.json()["build_id"]
        if build is not None and build_id != build["id"]:
            raise RuntimeError(f"Unexpected upload target for mod {mod_id}")
        result = self._upload_file_to_storage(job, path)
        if not self.is_success(result):
            raise RuntimeError(f"Failed to upload archive for {mod_id}: {result.status_code}")
        if build is None:
            self.request("post", f"/mods/{mod_id}/builds/{build_id}/publish", json={}).raise_for_status()

    def sync_build_tags(
        self, mod_id: int, tags: list[int], managed: set[int], *, build: dict | None = None,
    ) -> bool:
        if build is None:
            build = self._mirror_build(mod_id)
        if not build:
            return False
        desired = set(tags)
        for attempt in range(2):
            current = set(build["tag_ids"])
            add = desired - current
            remove = (current & managed) - desired
            if not (add or remove):
                return False
            if len(current | add) - len(remove) > 90:
                logging.warning("Build tag limit exceeded for %s", mod_id)
                return False
            response = self.request("patch", f"/mods/{mod_id}/builds/{build['id']}", json={
                "revision": build["edit_revision"],
                "tag_ids": {"add": sorted(add), "remove": sorted(remove)},
            })
            if attempt == 0 and response.status_code == 409:
                try:
                    error = response.json()
                except ValueError:
                    error = None
                if not isinstance(error, dict) or error.get("code") != "STALE_EDIT":
                    response.raise_for_status()
                # The first PATCH may have committed even if its response was lost.
                # Recalculate only for the same published file, retaining concurrent edits.
                latest = self._mirror_build(mod_id)
                if latest and all(latest.get(k) == build.get(k) for k in (
                    "id", "version_id", "published_at", "file_replaced_at",
                )):
                    build = latest
                    continue
            response.raise_for_status()
            return True

    def _version_boundary(self, mod_id: int, name: str) -> int | None:
        params = {"limit": 50, "relation_limit": 1}
        matches = []
        while True:
            result = self.request("get", f"/mods/{mod_id}/versions", params=params)
            if result.status_code in {403, 404}:
                return None
            result.raise_for_status()
            page = result.json()
            matches.extend(row["id"] for row in page["items"] if row["name"] == name)
            if not page["pagination"]["has_next"] or len(matches) > 1:
                break
            params["before_id"] = page["pagination"]["next"]
        return matches[0] if len(matches) == 1 else None

    def _relation_fields(self, target: int, wanted: str | Requirement) -> dict:
        if isinstance(wanted, str):
            return {"kind": wanted}
        fields = {"kind": wanted.kind}
        if wanted.order:
            fields.update(target_load_order=wanted.order, order_strength=wanted.strength)
        if wanted.version:
            boundary = self._version_boundary(target, wanted.version)
            if boundary is None:
                logging.info("No unique version %s for mod %s, retaining dependency without bound",
                             wanted.version, target)
            else:
                inclusive = "=" in wanted.operator
                if wanted.operator in {">", ">=", "="}:
                    fields.update(lower_version_id=boundary, lower_inclusive=inclusive)
                if wanted.operator in {"<", "<=", "="}:
                    fields.update(upper_version_id=boundary, upper_inclusive=inclusive)
        return fields

    def sync_build_relations(
        self, mod_id: int, desired: dict[int, str | Requirement], *, conflicts: bool, prune: bool,
    ) -> None:
        if not desired and not prune:
            return
        build = self._mirror_build(mod_id)
        if build is None:
            raise RuntimeError(f"No published build for mod {mod_id}")
        changes = self.relation_changes(mod_id, build, desired, conflicts=conflicts, prune=prune)
        self.apply_relation_changes(mod_id, build, changes)

    def relation_changes(
        self, mod_id: int, build: dict, desired: dict[int, str | Requirement], *, conflicts: bool, prune: bool,
    ) -> list[tuple[str, Any]]:
        kinds = {"conflict", "unstable"} if conflicts else {"required", "optional"}
        pending = {key: value for key, value in desired.items() if key != mod_id}
        if not prune:
            # Incomplete input cannot contradict an existing requirement or conflict.
            protected = {"required"} if conflicts else {"conflict", "unstable"}
            for rule in build["relations"]:
                if rule.get("kind") in protected:
                    pending.pop(rule.get("target_mod_id"), None)
        changes = []
        for rule in build["relations"]:
            if rule.get("kind") not in kinds or rule.get("warning"):
                continue
            target = rule["target_mod_id"]
            wanted = pending.pop(target, None)
            # Preserve editor-only rules even when the source has no equivalent.
            if rule["kind"] == "unstable" or any(rule.get(key) for key in (
                "any_of_group_id", "target_build_id", "lower_version_id", "upper_version_id",
                "target_build_tag_ids",
            )):
                continue
            if rule.get("target_load_order") and (
                not isinstance(wanted, Requirement)
                or (wanted.order, wanted.strength) != (rule["target_load_order"], rule.get("order_strength"))
            ):
                continue
            if wanted is None:
                if prune:
                    changes.append(("remove", rule["id"]))
            else:
                fields = self._relation_fields(target, wanted)
                delta = {key: value for key, value in fields.items() if rule.get(key) != value}
                if not prune and delta.get("kind") == "optional" and rule["kind"] == "required":
                    # Incomplete input may not weaken a requirement present on the platform.
                    delta.pop("kind", None)
                if delta:
                    changes.append(("update", {"id": rule["id"], **delta}))
        for key, wanted in pending.items():
            changes.append(("add", {"target_mod_id": key, **self._relation_fields(key, wanted)}))
        return changes

    def apply_relation_changes(self, mod_id: int, build: dict, changes: list[tuple[str, Any]]) -> None:
        revision = build["edit_revision"]
        for start in range(0, len(changes), 256):
            delta = {}
            for action, value in changes[start:start + 256]:
                delta.setdefault(action, []).append(value)
            response = self.request(
                "patch", f"/mods/{mod_id}/builds/{build['id']}",
                json={"revision": revision, "relations": delta},
            )
            response.raise_for_status()
            revision = response.json()["revision"]

    def get_mod_resources(self, mod_id: int) -> List[Dict[str, Any]]:
        def fetch(page: int) -> Dict[str, Any]:
            response = self.request(
                "get",
                "/resources",
                params={
                    "owner_type": "mods",
                    "owner_id": mod_id,
                    "page_size": 50,
                    "page": page,
                },
            )
            if response.status_code == 404:
                return {"items": []}
            response.raise_for_status()
            payload = response.json()
            if isinstance(payload, dict):
                return payload
            if isinstance(payload, list):
                return {"items": payload, "pagination": {"total": len(payload)}}
            return {"items": []}

        results = list_all_pages(fetch)
        return [item for item in results if isinstance(item, dict)]

    def add_resource(
        self, owner_type: str, owner_id: int, res_type: str, url: str
    ) -> None:
        response = self.request(
            "post",
            "/resources",
            json={
                "owner_type": owner_type,
                "type": res_type,
                "url": url,
                "owner_id": owner_id,
            },
        )
        if not self.is_success(response):
            logging.warning(
                "Failed to add resource %s to %s %s: %s %s",
                url,
                owner_type,
                owner_id,
                response.status_code,
                (response.text or "")[:200],
            )

    def add_resource_file(
        self,
        owner_type: str,
        owner_id: int,
        res_type: str,
        file_path,
    ) -> bool:
        init_response = self.request(
            "post",
            "/uploads",
            json={
                "kind": "resource_image",
                "owner_type": "resource",
                "mode": "create",
                "resource_owner_type": owner_type,
                "resource_owner_id": owner_id,
                "resource_type": res_type,
            },
            allow_redirects=False,
        )
        if self.is_success(init_response):
            try:
                upload_response = self._upload_file_to_storage(init_response, file_path)
            except Exception as exc:
                logging.warning(
                    "Failed to start resource file upload %s to %s %s: %s",
                    file_path,
                    owner_type,
                    owner_id,
                    exc,
                )
                return False
            if self.is_success(upload_response):
                return True
            logging.warning(
                "Failed to upload resource file %s to %s %s: %s %s",
                file_path,
                owner_type,
                owner_id,
                upload_response.status_code,
                (upload_response.text or "")[:200],
            )
            return False
        logging.warning(
            "Failed to add resource file %s to %s %s: %s %s",
            file_path,
            owner_type,
            owner_id,
            init_response.status_code,
            (init_response.text or "")[:200],
        )
        return False

    def delete_resource(self, resource_id: int) -> None:
        response = self.request("delete", f"/resources/{resource_id}")
        if not self.is_success(response):
            logging.warning(
                "Failed to delete resource %s: %s %s",
                resource_id,
                response.status_code,
                (response.text or "")[:200],
            )

    @staticmethod
    def extract_id(response: requests.Response) -> Optional[int]:
        try:
            payload = response.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            for key in ("id", "tag_id", "mod_id", "game_id", "resource_id"):
                if key in payload and payload[key] is not None:
                    try:
                        return int(payload[key])
                    except (TypeError, ValueError):
                        continue
        if isinstance(payload, int):
            return int(payload)
        if isinstance(payload, str):
            text = payload.strip()
        else:
            text = (response.text or "").strip()
        if text.isdigit():
            return int(text)
        return None

    @staticmethod
    def is_success(response: requests.Response) -> bool:
        return 200 <= response.status_code < 300

    def _sleep_backoff(self, attempt: int, method: str, url: str, exc: Exception) -> None:
        if self.retry_backoff <= 0:
            return
        delay = self.retry_backoff * (2 ** (attempt - 1))
        delay += random.uniform(0.0, self.retry_backoff)
        logging.warning(
            "HTTP retry %s/%s after error for %s %s: %s (sleep %.1fs)",
            attempt,
            self.retries,
            method.upper(),
            url,
            exc,
            delay,
        )
        time.sleep(delay)


class ApiClient(OWClient):
    pass


def load_api_limits(api: OWClient) -> None:
    api.load_limits()


def ow_limit_mod_fields(
    name: str,
    short_desc: str,
    description: str,
) -> tuple[str, str, str]:
    return _GLOBAL_LIMITS.limit_mod_fields(name, short_desc, description)


def list_all_pages(fetch_page: Callable[[int], Dict[str, Any]]) -> List[Any]:
    results: List[Any] = []
    page = 0
    while True:
        payload = fetch_page(page)
        page_results = _response_items(payload)
        results.extend(page_results)
        total = _response_total(payload)
        if not page_results:
            break
        if total is not None and len(results) >= int(total):
            break
        page += 1
    return results


def ow_list_mods(api: OWClient, game_id: int, page_size: int) -> List[Dict[str, Any]]:
    return api.list_mods(game_id, page_size)


def ow_find_mod_by_source(api: OWClient, source: str, source_id: Any) -> Optional[int]:
    return api.find_mod_by_source(source, source_id)


def ow_get_mod_by_source(
    api: OWClient, source: str, source_id: Any
) -> Optional[Dict[str, Any]]:
    return api.get_mod_by_source(source, source_id)


def ow_list_games_by_source(
    api: OWClient, source: str, source_id: Any, page_size: int
) -> List[Dict[str, Any]]:
    return api.list_games_by_source(source, source_id, page_size)


def ow_get_game(api: OWClient, game_id: int) -> Dict[str, Any]:
    return api.get_game(game_id)


def ow_add_game(api: OWClient, name: str, short_desc: str, desc: str) -> int:
    return api.add_game(name, short_desc, desc)


def ow_edit_game_source(api: OWClient, game_id: int, source: str, source_id: Any) -> None:
    api.edit_game_source(game_id, source, source_id)


def ow_get_mod_details(api: OWClient, mod_id: int) -> Dict[str, Any]:
    return api.get_mod_details(mod_id)


def ow_add_mod(
    api: OWClient,
    name: str,
    short_desc: str,
    desc: str,
    source: str,
    source_id: Any,
    game_id: int,
    public_mode: int,
    without_author: bool,
    file_path,
) -> int:
    return api.add_mod(
        name,
        short_desc,
        desc,
        source,
        source_id,
        game_id,
        public_mode,
        without_author,
        file_path,
    )


def ow_edit_mod(
    api: OWClient,
    mod_id: int,
    name: str,
    short_desc: str,
    desc: str,
    source: str,
    source_id: Any,
    game_id: int,
    public_mode: int,
    file_path=None,
    set_source: bool = True,
) -> None:
    api.edit_mod(
        mod_id,
        name,
        short_desc,
        desc,
        source,
        source_id,
        game_id,
        public_mode,
        file_path,
        set_source=set_source,
    )


def ow_list_tags(api: OWClient, game_id: int, page_size: int) -> List[Dict[str, Any]]:
    return api.list_tags(game_id, page_size)


def ow_add_tag(api: OWClient, name: str, game_id: int, group_id: int | None = None) -> int:
    return api.add_tag(name, game_id=game_id, group_id=group_id)


def ow_add_tag_group(api: OWClient, name: str, game_id: int) -> int:
    return api.add_tag_group(name, game_id=game_id)


def ow_patch_tag(
    api: OWClient,
    tag_id: int,
    *,
    name: str | None = None,
    group_id: int | None = None,
) -> None:
    api.patch_tag(tag_id, name=name, group_id=group_id)


def ow_get_mod_tags(api: OWClient, mod_id: int) -> List[int]:
    return api.get_mod_tags(mod_id)


def ow_add_mod_tag(api: OWClient, mod_id: int, tag_id: int) -> None:
    api.add_mod_tag(mod_id, tag_id)


def ow_delete_mod_tag(api: OWClient, mod_id: int, tag_id: int) -> None:
    api.delete_mod_tag(mod_id, tag_id)


def ow_get_mod_resources(api: OWClient, mod_id: int) -> List[Dict[str, Any]]:
    return api.get_mod_resources(mod_id)


def ow_add_resource(
    api: OWClient, owner_type: str, owner_id: int, res_type: str, url: str
) -> None:
    api.add_resource(owner_type, owner_id, res_type, url)


def ow_add_resource_file(
    api: OWClient,
    owner_type: str,
    owner_id: int,
    res_type: str,
    file_path,
) -> bool:
    return api.add_resource_file(owner_type, owner_id, res_type, file_path)


def ow_delete_resource(api: OWClient, resource_id: int) -> None:
    api.delete_resource(resource_id)
