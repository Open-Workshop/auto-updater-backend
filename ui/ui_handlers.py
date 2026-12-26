"""HTTP request handlers for UI service."""
from __future__ import annotations

import asyncio
import hmac
import logging
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import requests
from aiohttp import BasicAuth, web
from kubernetes.client.rest import ApiException
from kubernetes import config

from core.instance_schema import (
    MirrorInstanceSpecModel,
    build_parser_config_from_form,
    build_parser_workloads_from_form,
    default_spec,
    default_parser_type,
    get_parser_contract,
)
from core.log_tags import format_log_tag_options
from kube.kube_client import (
    delete_instance,
    delete_secret,
    get_instance,
    patch_instance,
    read_secret_value,
    replace_or_create_instance,
    upsert_secret,
)
from kube.mirror_instance import (
    API_VERSION,
    KIND,
    common_labels,
    managed_credentials_secret_name,
    managed_secret_name,
    managed_secret_names,
    managed_secret_specs,
    normalize_instance,
    parser_service_url,
)
from kube.kube_resources import build_runner_config_secret
from kube.workload_auth import SYNC_TOKEN, authorization_header
from ui.ui_assets import STATIC_DIR
from ui.ui_common import UISettings, _bool_from_form, _url
from ui.ui_forms import (
    _editor_context,
    _settings_form,
    _validation_errors,
)
from ui.ui_http import (
    _action_response,
    _flash_from_request,
    _flash_redirect,
    _json_response,
    _wants_json,
)
from ui.ui_instance import _dashboard_resource_totals, _load_instance_summary, _load_instance_summaries
from ui.ui_logs import (
    _load_resource_entries,
    _log_tag_from_request,
    _pod_log_snapshot,
    _tail_lines_from_request,
)
from ui.ui_pages import (
    _dashboard,
    _dashboard_counts,
    _detail_page,
    _new_instance_page,
    _proxy_stats_detail_page,
    _proxy_stats_page,
)
from ui.ui_proxy_broker import proxy_broker
from ui.ui_proxy_stats import _load_proxy_detail, _load_proxy_statistics
from core.proxy_stats import DEFAULT_PROXY_WINDOW_SPEC, PROXY_WINDOW_PRESETS, parse_proxy_window_spec


async def _run_blocking(func: Any, /, *args: Any, **kwargs: Any) -> Any:
    """Run synchronous control-plane I/O away from the aiohttp event loop."""
    return await asyncio.to_thread(func, *args, **kwargs)


def _proxy_window_from_request(request: web.Request) -> str:
    raw = str(request.query.get("window") or "").strip()
    _, selected = parse_proxy_window_spec(raw or DEFAULT_PROXY_WINDOW_SPEC)
    valid = {spec for spec, _seconds in PROXY_WINDOW_PRESETS}
    return selected if selected in valid else DEFAULT_PROXY_WINDOW_SPEC


async def healthz(_: web.Request) -> web.Response:
    """Health check endpoint."""
    return web.json_response({"status": "ok"})


def _public_health_paths(settings: UISettings) -> set[str]:
    """Return health endpoints that must stay public."""
    return {
        _url(settings, "/healthz"),
        _url(settings, "/healthz/workers"),
    }


async def workers_healthz(request: web.Request) -> web.Response:
    """Report whether all enabled worker workloads are healthy."""
    settings: UISettings = request.app["settings"]
    summaries = await _run_blocking(_load_instance_summaries, settings)

    skipped_instances = 0
    skipped_workers = 0
    checked_workers = 0
    healthy_workers = 0
    for summary in summaries:
        workload_items = list(summary.get("workloads") or [])
        if not bool(summary.get("enabled")):
            skipped_instances += 1
            skipped_workers += len(workload_items)
            continue
        for workload in workload_items:
            checked_workers += 1
            if bool(workload.get("ready")):
                healthy_workers += 1

    unhealthy_workers = checked_workers - healthy_workers
    status = "ok" if unhealthy_workers == 0 else "degraded"
    return web.json_response(
        {
            "status": status,
            "counts": {
                "checkedInstances": len(summaries) - skipped_instances,
                "skippedInstances": skipped_instances,
                "checkedWorkers": checked_workers,
                "skippedWorkers": skipped_workers,
                "healthyWorkers": healthy_workers,
                "unhealthyWorkers": unhealthy_workers,
            },
        },
        status=200 if unhealthy_workers == 0 else 503,
    )


async def dashboard(request: web.Request) -> web.Response:
    """Dashboard page handler."""
    settings: UISettings = request.app["settings"]
    flash, flash_kind = _flash_from_request(request)
    items = await _run_blocking(_load_instance_summaries, settings)
    resource_totals = _dashboard_resource_totals(items)
    return web.Response(
        text=_dashboard(settings, items, flash, flash_kind, resource_totals),
        content_type="text/html",
    )


async def instances_api(request: web.Request) -> web.Response:
    """Instances API endpoint."""
    settings: UISettings = request.app["settings"]
    items = await _run_blocking(_load_instance_summaries, settings)
    return web.json_response(
        {
            "items": items,
            "counts": _dashboard_counts(items),
            "resources": _dashboard_resource_totals(items),
        }
    )


async def proxy_stats_page(request: web.Request) -> web.Response:
    """Proxy statistics page handler."""
    settings: UISettings = request.app["settings"]
    flash, flash_kind = _flash_from_request(request)
    selected_window = _proxy_window_from_request(request)
    payload = await _run_blocking(_load_proxy_statistics, settings, window_spec=selected_window)
    return web.Response(
        text=_proxy_stats_page(settings, payload, flash, flash_kind, selected_window=selected_window),
        content_type="text/html",
    )


async def proxy_stats_api(request: web.Request) -> web.Response:
    """Proxy statistics API endpoint."""
    settings: UISettings = request.app["settings"]
    try:
        selected_window = _proxy_window_from_request(request)
        payload = await _run_blocking(_load_proxy_statistics, settings, window_spec=selected_window)
    except web.HTTPException:
        raise
    except Exception as exc:
        return web.json_response({"error": str(exc)}, status=502)
    return web.json_response(payload)


async def proxy_stats_detail_page(request: web.Request) -> web.Response:
    """Proxy detail page handler."""
    settings: UISettings = request.app["settings"]
    flash, flash_kind = _flash_from_request(request)
    proxy = str(request.query.get("proxy") or "").strip()
    selected_window = _proxy_window_from_request(request)
    if not proxy:
        raise web.HTTPBadRequest(text="proxy query parameter is required")
    payload = await _run_blocking(_load_proxy_detail, settings, proxy_key=proxy, window_spec=selected_window)
    return web.Response(
        text=_proxy_stats_detail_page(settings, payload, flash, flash_kind, selected_window=selected_window),
        content_type="text/html",
    )


async def proxy_stats_detail_api(request: web.Request) -> web.Response:
    """Proxy detail API endpoint."""
    settings: UISettings = request.app["settings"]
    try:
        proxy = str(request.query.get("proxy") or "").strip()
        selected_window = _proxy_window_from_request(request)
        if not proxy:
            return web.json_response({"error": "proxy query parameter is required"}, status=400)
        payload = await _run_blocking(_load_proxy_detail, settings, proxy_key=proxy, window_spec=selected_window)
    except web.HTTPException:
        raise
    except Exception as exc:
        return web.json_response({"error": str(exc)}, status=502)
    return web.json_response(payload)


async def instance_summary_api(request: web.Request) -> web.Response:
    """Instance summary API endpoint."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    try:
        payload = await _run_blocking(_load_instance_summary, settings, name)
    except web.HTTPException:
        raise
    except Exception as exc:
        return web.json_response({"error": str(exc)}, status=502)
    return web.json_response(payload)


async def new_instance_page(request: web.Request) -> web.Response:
    """New instance page handler."""
    settings: UISettings = request.app["settings"]
    flash, flash_kind = _flash_from_request(request)
    parser_type = str(request.query.get("parser_type") or default_parser_type())
    context = _editor_context(settings, None, parser_type=parser_type)
    return web.Response(text=_new_instance_page(settings, context, flash, flash_kind), content_type="text/html")


async def edit_instance_page(request: web.Request) -> web.StreamResponse:
    """Edit instance page handler (redirects to settings tab)."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    raise web.HTTPFound(_url(settings, f"/instances/{quote(name)}?tab=settings"))


async def instance_detail_page(request: web.Request) -> web.Response:
    """Instance detail page handler."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    tab = str(request.query.get("tab", "overview")).strip().lower() or "overview"
    target = str(request.query.get("target", "parser")).strip().lower() or "parser"
    log_tag = _log_tag_from_request(request)
    tail_lines = _tail_lines_from_request(request)
    flash, flash_kind = _flash_from_request(request)
    summary = await _run_blocking(_load_instance_summary, settings, name)
    resources = await _run_blocking(_load_resource_entries, settings, name) if tab == "resources" else []
    instance = await _run_blocking(get_instance, settings.namespace, name) if tab == "settings" else None
    settings_form = ""
    if tab == "settings":
        context = await _run_blocking(_editor_context, settings, instance)
        settings_form = _settings_form(
            settings,
            context,
            return_path=f"/instances/{quote(name)}?tab=overview",
            embedded=True,
        )
    return web.Response(
        text=_detail_page(
            settings,
            summary,
            active_tab=tab,
            resources=resources,
            settings_form=settings_form,
            flash=flash,
            flash_kind=flash_kind,
            target=target,
            log_tag=log_tag,
            tail_lines=tail_lines,
        ),
        content_type="text/html",
    )


async def resource_page(request: web.Request) -> web.Response:
    """Resource page handler (redirects to resources tab)."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    query = dict(request.query)
    query["tab"] = "resources"
    raise web.HTTPFound(_url(settings, f"/instances/{quote(name)}?{urlencode(query)}"))


async def pod_logs_api(request: web.Request) -> web.Response:
    """Pod logs API endpoint."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    target = request.match_info["target"]
    tail_lines = _tail_lines_from_request(request)
    selected_tag = _log_tag_from_request(request)
    try:
        payload = await _run_blocking(
            _pod_log_snapshot,
            settings,
            name,
            target,
            tail_lines,
            selected_tag,
        )
    except web.HTTPException as exc:
        return web.json_response(
            {
                "instance": name,
                "target": target,
                "tailLines": tail_lines,
                "selectedTag": selected_tag,
                "availableTags": [],
                "tagOptions": format_log_tag_options(()),
                "error": exc.text or exc.reason,
            },
            status=exc.status,
        )
    except Exception as exc:
        return web.json_response(
            {
                "instance": name,
                "target": target,
                "tailLines": tail_lines,
                "selectedTag": selected_tag,
                "availableTags": [],
                "tagOptions": format_log_tag_options(()),
                "error": str(exc),
            },
            status=502,
        )
    return web.json_response(payload)


async def pod_logs_page(request: web.Request) -> web.Response:
    """Pod logs page handler (redirects to logs tab)."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    target = request.match_info["target"]
    query = dict(request.query)
    query["tab"] = "logs"
    query["target"] = target
    raise web.HTTPFound(_url(settings, f"/instances/{quote(name)}?{urlencode(query)}"))


async def save_instance(request: web.Request) -> web.StreamResponse:
    """Save instance handler."""
    settings: UISettings = request.app["settings"]
    form = await request.post()
    submitted = {key: value for key, value in form.items()}
    original_name = str(form.get("original_name", "")).strip()
    name = str(form.get("name", "")).strip()
    return_path = str(form.get("return_path", "")).strip() or (
        f"/instances/{quote(original_name)}?tab=settings" if original_name else "/"
    )
    instance = None
    existing_password = ""
    if original_name:
        try:
            instance = await _run_blocking(get_instance, settings.namespace, original_name)
            credentials_ref = normalize_instance(instance)["spec"]["credentials"]["secretRef"]
            existing_password = await _run_blocking(read_secret_value, settings.namespace, credentials_ref, "password")
        except (ApiException, KeyError, ValueError) as exc:
            logging.debug("Failed to load existing credentials for %s: %s", original_name, exc)
            instance = None
    model = (
        MirrorInstanceSpecModel.from_instance_dict(instance)
        if instance is not None
        else MirrorInstanceSpecModel.from_spec_dict(default_spec())
    )
    parser_type = str(form.get("parser_type", model.parser_type)).strip() or model.parser_type
    runner_proxy_url = str(form.get("runner_proxy_url", "")).strip()
    password = str(form.get("ow_password", "")).strip()
    login = str(form.get("ow_login", "")).strip()
    sync_json_patch = str(form.get("sync_json_patch", form.get("sync_json", ""))).strip()
    errors = _validation_errors(
        name=name,
        login=login,
        password=password,
        existing_password=existing_password,
        parser_type=parser_type,
        form=submitted,
        sync_json_patch=sync_json_patch,
    )
    if errors:
        logging.warning(
            "Validation failed while saving instance %s: %s",
            original_name or name or "<unnamed>",
            errors,
        )
        context = await _run_blocking(
            _editor_context,
            settings,
            instance,
            form_data=submitted,
            errors=errors,
            sync_patch_value=sync_json_patch,
        )
        if _wants_json(request):
            return _json_response("Please correct the highlighted fields", kind="error", status=400, errors=errors)
        if instance is None:
            body = _new_instance_page(settings, context, "", "info")
        else:
            summary = await _run_blocking(_load_instance_summary, settings, original_name or name)
            body = _detail_page(
                settings,
                summary,
                active_tab="settings",
                settings_form=_settings_form(settings, context, return_path=return_path, embedded=True),
                flash="",
                flash_kind="info",
            )
        return web.Response(text=body, content_type="text/html", status=400)

    contract = get_parser_contract(parser_type)
    raw_patch = _parse_sync_json(sync_json_patch) if sync_json_patch else {}
    base_parser_config = dict(model.parser_config)
    base_parser_config.update(model.parser_config_extras)
    parser_config_rendered = build_parser_config_from_form(
        parser_type,
        base_parser_config,
        submitted,
        raw_patch,
    )
    parser_config = {
        key: value
        for key, value in parser_config_rendered.items()
        if key in contract.config_fields_by_key
    }
    parser_config_extras = {
        key: value
        for key, value in parser_config_rendered.items()
        if key not in contract.config_fields_by_key
    }
    parser_workloads = build_parser_workloads_from_form(
        parser_type,
        model.parser_workloads,
        submitted,
    )
    credentials_secret = managed_credentials_secret_name(name)
    final_password = password or existing_password
    parser_secret_values: dict[str, str] = {}
    parser_secret_refs: dict[str, str] = {}
    for secret_spec in contract.secret_specs:
        if secret_spec.form_field not in form and original_name:
            old_ref = model.parser_secret_refs.get(secret_spec.key)
            raw_value = await _run_blocking(read_secret_value, settings.namespace, old_ref, secret_spec.secret_data_key) if old_ref else ""
        else:
            raw_value = str(form.get(secret_spec.form_field) or "").strip()
        parser_secret_values[secret_spec.key] = raw_value
        parser_secret_refs[secret_spec.key] = (
            managed_secret_name(name, parser_type, secret_spec.key) if raw_value else ""
        )
    runner_proxy_url = parser_secret_values.get("runnerProxySecretRef", "")
    updated_model = MirrorInstanceSpecModel(
        raw_spec=dict(model.raw_spec),
        enabled=_bool_from_form(form.get("enabled")),
        credentials_secret_ref=credentials_secret,
        parser_type=parser_type,
        parser_config=parser_config,
        parser_config_extras=parser_config_extras,
        parser_secret_refs=parser_secret_refs,
        parser_workloads=parser_workloads,
    )
    body = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "metadata": {
            "name": name,
            "namespace": settings.namespace,
            "labels": common_labels(name, "instance"),
        },
        "spec": updated_model.to_compat_spec_dict(),
    }
    await _run_blocking(replace_or_create_instance, settings.namespace, name, body)
    saved_instance = await _run_blocking(get_instance, settings.namespace, name)
    secret_specs = managed_secret_specs(saved_instance)
    credentials_metadata = secret_specs["credentials"]

    await _run_blocking(
        upsert_secret,
        settings.namespace,
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": credentials_metadata.name,
                "namespace": credentials_metadata.namespace,
                "labels": credentials_metadata.labels,
                "ownerReferences": credentials_metadata.owner_references,
            },
            "type": "Opaque",
            "stringData": {
                "login": login,
                "password": final_password,
            },
        },
    )
    for secret_spec in contract.secret_specs:
        metadata = secret_specs[secret_spec.key]
        raw_value = parser_secret_values.get(secret_spec.key, "")
        if raw_value:
            await _run_blocking(
                upsert_secret,
                settings.namespace,
                {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": metadata.name,
                        "namespace": metadata.namespace,
                        "labels": metadata.labels,
                        "ownerReferences": metadata.owner_references,
                    },
                    "type": "Opaque",
                    "stringData": {
                        secret_spec.secret_data_key: raw_value,
                    },
                },
            )
        else:
            await _run_blocking(delete_secret, settings.namespace, metadata.name)
    if runner_proxy_url and (not original_name or original_name != name):
        await _run_blocking(
            upsert_secret,
            settings.namespace,
            build_runner_config_secret(saved_instance, runner_proxy_url),
        )
    if original_name and (original_name != name or model.parser_type != parser_type):
        old_secret_names = managed_secret_names(original_name, model.parser_type)
        new_secret_names = managed_secret_names(name, parser_type)
        if original_name != name:
            await _run_blocking(delete_instance, settings.namespace, original_name)
        for secret_name in sorted(old_secret_names - new_secret_names):
            await _run_blocking(delete_secret, settings.namespace, secret_name)
    return _action_response(
        request,
        settings,
        message=f"Instance {name} saved",
        redirect_path=f"/instances/{quote(name)}?tab=overview",
        kind="success",
    )


async def sync_now(request: web.Request) -> web.StreamResponse:
    """Sync now handler."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    instance = normalize_instance(await _run_blocking(get_instance, settings.namespace, name))
    parser_type = MirrorInstanceSpecModel.from_instance_dict(instance).parser_type
    url = parser_service_url(name, settings.namespace, parser_type) + "/api/v1/sync"
    form = await request.post() if request.can_read_body else {}
    return_path = str(form.get("return_path", "")).strip() if form else ""
    redirect_path = return_path or f"/instances/{quote(name)}?tab=overview"
    try:
        headers = await _run_blocking(authorization_header, SYNC_TOKEN)
        with await _run_blocking(
            requests.post, url, headers=headers, allow_redirects=False, timeout=8
        ) as response:
            if response.status_code != 200:
                raise requests.HTTPError(f"Parser returned HTTP {response.status_code}")
    except OSError as exc:
        logging.warning("Could not request synchronization for %s: %s", name, exc)
        message = "Could not request synchronization"
        if _wants_json(request):
            return _json_response(message, kind="error", status=502)
        raise _flash_redirect(settings, redirect_path, message, "error")
    return _action_response(
        request,
        settings,
        message=f"Sync requested for {name}",
        redirect_path=redirect_path,
        kind="success",
    )


async def toggle_instance(request: web.Request) -> web.StreamResponse:
    """Toggle instance handler."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    form = await request.post()
    return_path = str(form.get("return_path", "")).strip() or f"/instances/{quote(name)}?tab=overview"
    instance = normalize_instance(await _run_blocking(get_instance, settings.namespace, name))
    enabled = not bool(instance["spec"].get("enabled", True))
    await _run_blocking(patch_instance, settings.namespace, name, {"spec": {"enabled": enabled}})
    return _action_response(
        request,
        settings,
        message=f"{name} is now {'enabled' if enabled else 'paused'}",
        redirect_path=return_path,
        kind="success",
    )


async def delete_instance_route(request: web.Request) -> web.StreamResponse:
    """Delete instance handler."""
    settings: UISettings = request.app["settings"]
    name = request.match_info["name"]
    form = await request.post()
    parser_type = str(form.get("parser_type") or "").strip()
    if not parser_type:
        try:
            instance = normalize_instance(await _run_blocking(get_instance, settings.namespace, name))
        except (ApiException, config.ConfigException, KeyError, ValueError) as exc:
            logging.debug("Failed to load instance metadata for delete %s: %s", name, exc)
            parser_type = default_parser_type()
        else:
            parser_type = MirrorInstanceSpecModel.from_instance_dict(instance).parser_type
    await _run_blocking(delete_instance, settings.namespace, name)
    for secret_name in managed_secret_names(name, parser_type):
        await _run_blocking(delete_secret, settings.namespace, secret_name)
    return _action_response(
        request,
        settings,
        message=f"{name} deleted",
        redirect_path="/",
        kind="warning",
    )


def _matches_origin(origin: str, host: str) -> bool:
    try:
        parsed = urlsplit(origin)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and parsed.netloc.lower() == host.lower()


@web.middleware
async def _basic_auth(request: web.Request, handler: Any) -> web.StreamResponse:
    """Basic authentication middleware."""
    settings: UISettings = request.app["settings"]
    if request.path in _public_health_paths(settings):
        return await handler(request)
    if request.match_info.handler is proxy_broker:
        return await handler(request)
    if settings.username and settings.password:
        try:
            auth = BasicAuth.decode(request.headers.get("Authorization", ""), encoding="utf-8")
        except ValueError:
            pass
        else:
            if hmac.compare_digest(auth.login.encode(), settings.username.encode()) and hmac.compare_digest(
                auth.password.encode(), settings.password.encode()
            ):
                if request.method == "POST":
                    origin = request.headers.get("Origin")
                    cross_site = request.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}
                    if cross_site or (origin is not None and not _matches_origin(origin, request.host)):
                        raise web.HTTPForbidden()
                return await handler(request)
    return web.Response(
        status=401,
        text="authentication required",
        headers={"WWW-Authenticate": 'Basic realm="auto-updater", charset="UTF-8"'},
    )
