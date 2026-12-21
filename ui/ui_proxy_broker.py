"""Internal allocator endpoint, authenticated with pod-bound Kubernetes tokens."""

from __future__ import annotations

import asyncio
import re
import os
import threading
import time
from aiohttp import web
from kubernetes import client
from kubernetes.client.rest import ApiException
from core.proxy_catalog import ProxyCatalog
from core.instance_schema import MirrorInstanceSpecModel, get_parser_contract
from kube.kube_client import get_instance, get_kube_clients


class DirectRequestLimiter:
    """Pace direct request starts for each source across all instances."""

    def __init__(
        self, steam_interval: float, factorio_interval: float, runner_interval: float
    ):
        self.intervals = {
            "steam-workshop": steam_interval,
            "factorio": factorio_interval,
            "runner": runner_interval,
        }
        self.next_start: dict[str, float] = {}
        self.lock = threading.Lock()

    def acquire(self, source: str, mode: str) -> bool:
        key = "runner" if mode == "runner" else source
        interval = self.intervals.get(key, 0)
        if interval <= 0:
            return True
        with self.lock:
            now = time.monotonic()
            if now < self.next_start.get(key, 0):
                return False
            self.next_start[key] = now + interval
            return True


direct_limiter = DirectRequestLimiter(
    float(os.getenv("OW_DIRECT_STEAM_INTERVAL", "0")),
    float(os.getenv("OW_DIRECT_FACTORIO_INTERVAL", "0")),
    float(os.getenv("OW_DIRECT_RUNNER_INTERVAL", "0")),
)


def _identity(namespace: str, authorization: str):
    prefix, _, token = authorization.partition(" ")
    if prefix != "Bearer" or not token:
        raise web.HTTPUnauthorized()
    kube = get_kube_clients()
    review = client.AuthenticationV1Api(kube.api_client).create_token_review(
        {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": token},
        },
        _request_timeout=5,
    )
    status = review.status
    if not status.authenticated or not status.user:
        raise web.HTTPUnauthorized()
    user = status.user
    if user.username not in {
        f"system:serviceaccount:{namespace}:auto-updater-parser",
        f"system:serviceaccount:{namespace}:auto-updater-runner",
    }:
        raise web.HTTPForbidden()
    extra = user.extra or {}
    name = (extra.get("authentication.kubernetes.io/pod-name") or [""])[0]
    uid = (extra.get("authentication.kubernetes.io/pod-uid") or [""])[0]
    if not name or not uid:
        raise web.HTTPForbidden()
    pod = kube.core.read_namespaced_pod(name, namespace, _request_timeout=5)
    if str(pod.metadata.uid) != uid or pod.metadata.deletion_timestamp:
        raise web.HTTPForbidden()
    labels = pod.metadata.labels or {}
    instance = labels.get("auto-updater.miskler.ru/instance")
    component = labels.get("app.kubernetes.io/component")
    if not instance:
        raise web.HTTPForbidden()
    model = MirrorInstanceSpecModel.from_instance_dict(
        get_instance(namespace, instance)
    )
    contract = get_parser_contract(model.parser_type)
    workload = next((w for w in contract.workloads if w.component == component), None)
    if (
        workload is None
        or pod.spec.service_account_name != f"auto-updater-{workload.mode}"
    ):
        raise web.HTTPForbidden()
    return instance, workload.workload_id, model.parser_type, uid, workload.mode


def _apply(namespace, authorization, action, payload):
    instance, workload, source, pod, mode = _identity(namespace, authorization)
    catalog = ProxyCatalog(namespace)
    if action == "initialize":
        catalog.clear_pod(pod)
        return None
    token = str(payload.get("token") or "")
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        raise web.HTTPBadRequest(text="Invalid allocation ID")
    if action == "release":
        catalog.release(token, pod)
        return None
    if action == "acquire":
        allowed = payload.get("allowed") if mode == "runner" else None
        if mode == "runner" and (
            not isinstance(allowed, dict)
            or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in allowed.items()
            )
        ):
            raise web.HTTPBadRequest(text="Runner configuration is required")
        allocation = catalog.acquire(instance, workload, source, pod, allowed, token)
        if (
            allocation is not None
            and not allocation[0]
            and not direct_limiter.acquire(source, mode)
        ):
            return None
        return allocation
    raise web.HTTPNotFound()


async def proxy_broker(request):
    payload = await request.json()
    try:
        allocation = await asyncio.to_thread(
            _apply,
            request.app["settings"].namespace,
            request.headers.get("Authorization", ""),
            request.match_info["action"],
            payload,
        )
    except ApiException as exc:
        if exc.status in {401, 403, 404}:
            raise web.HTTPForbidden() from exc
        raise web.HTTPServiceUnavailable(text="Proxy allocator is unavailable") from exc
    except ValueError as exc:
        raise web.HTTPBadRequest(text=str(exc)) from exc
    return web.json_response({"allocation": allocation})
