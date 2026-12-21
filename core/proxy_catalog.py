"""Atomic, namespace-local proxy policies and active request allocations.

One Kubernetes Secret is the source of truth. ResourceVersion makes concurrent
reservations and policy edits atomic even across processes and nodes.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import logging
import time
import threading
import queue
import uuid
from pathlib import Path
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from typing import Any, Callable

from kubernetes.client.rest import ApiException
import requests
from core.http_utils import parse_proxy_url

CATALOG_NAME = "auto-updater-proxy-catalog"


def _empty() -> dict:
    return {"proxies": {}, "leases": {}, "waiting": {}, "managed": []}


def proxy_fingerprint(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()


def proxy_address(url: str) -> str:
    parsed = parse_proxy_url(url)
    return f"{parsed.host}:{parsed.port}"


def is_managed(data: dict, instance: str, workload: str) -> bool:
    return [instance, workload] in data.get("managed", []) or bool(
        assigned_proxies(data, instance, workload)
    )


def remember_grants(data: dict, policy: dict) -> None:
    managed = {tuple(pair) for pair in data.get("managed", [])}
    managed.update((g["instance"], g["workload"]) for g in policy["grants"])
    data["managed"] = [list(pair) for pair in sorted(managed)]


def assigned_proxies(data: dict, instance: str, workload: str) -> dict[str, str]:
    return {
        name: policy["url"]
        for name, policy in data["proxies"].items()
        if any(
            (g["instance"], g["workload"]) == (instance, workload)
            for g in policy["grants"]
        )
    }


class ProxyCatalog:
    def __init__(self, namespace: str):
        self.namespace = namespace

    @property
    def api(self):
        from kube.kube_client import get_kube_clients

        return get_kube_clients().core

    def load(self) -> tuple[dict, str | None]:
        try:
            secret = self.api.read_namespaced_secret(
                CATALOG_NAME, self.namespace, _request_timeout=10
            )
        except ApiException as exc:
            if exc.status != 404:
                raise
            return _empty(), None
        data = json.loads(base64.b64decode(secret.data["catalog"]))
        data.setdefault("waiting", {})
        for policy in data["proxies"].values():
            remember_grants(data, policy)
        return data, secret.metadata.resource_version

    def update(self, mutate: Callable[[dict], Any]) -> Any:
        for attempt in range(20):
            data, version = self.load()
            before = json.dumps(data, sort_keys=True)
            result = mutate(data)
            if before == json.dumps(data, sort_keys=True):
                return result
            body = {
                "metadata": {"name": CATALOG_NAME, "namespace": self.namespace},
                "type": "Opaque",
                "stringData": {"catalog": json.dumps(data, separators=(",", ":"))},
            }
            try:
                if version is None:
                    self.api.create_namespaced_secret(
                        self.namespace, body, _request_timeout=10
                    )
                else:
                    body["metadata"]["resourceVersion"] = version
                    self.api.replace_namespaced_secret(
                        CATALOG_NAME, self.namespace, body, _request_timeout=10
                    )
                return result
            except ApiException as exc:
                if exc.status != 409:
                    raise
                time.sleep(min(0.01 * (attempt + 1), 0.2))
        raise RuntimeError(
            "Proxy catalog was modified concurrently. Retry the operation."
        )

    def save(self, name: str, policy: dict, *, expected: dict | None = None):
        validate_policy(name, policy)

        def mutate(data):
            current = data["proxies"].get(name)
            if current != expected:
                raise ValueError(
                    "Proxy was modified concurrently. Reload its settings."
                )
            if current and any(
                lease["proxy"] == name for lease in data["leases"].values()
            ):
                if current != {**policy, "enabled": current["enabled"]}:
                    raise ValueError(
                        "Disable the proxy and wait for active requests before changing its policy"
                    )
            endpoint = proxy_address(policy["url"])
            if any(
                key != name and proxy_address(value["url"]) == endpoint
                for key, value in data["proxies"].items()
            ):
                raise ValueError("This endpoint already exists in the catalog")
            data["proxies"][name] = policy
            remember_grants(data, policy)

        self.update(mutate)

    def delete(self, name: str):
        def mutate(data):
            if any(lease["proxy"] == name for lease in data["leases"].values()):
                raise ValueError(
                    "Disable the proxy and wait for active requests to finish before deleting it"
                )
            data["proxies"].pop(name, None)

        self.update(mutate)

    def remove_instance(self, instance: str):
        def mutate(data):
            for policy in data["proxies"].values():
                policy["grants"] = [
                    g for g in policy["grants"] if g["instance"] != instance
                ]
            data["managed"] = [
                pair for pair in data.get("managed", []) if pair[0] != instance
            ]

        self.update(mutate)

    def clear_pod(self, pod_uid: str):
        def mutate(data):
            data["leases"] = {
                key: value
                for key, value in data["leases"].items()
                if value["pod"] != pod_uid
            }
            data["waiting"] = {
                key: value
                for key, value in data["waiting"].items()
                if value["pod"] != pod_uid
            }

        self.update(mutate)

    def reap(self):
        # Never expire an in-flight request by time. Only reclaim deleted pods.
        data, _ = self.load()
        if not data["leases"] and not data["waiting"]:
            return
        live = {
            str(p.metadata.uid)
            for p in self.api.list_namespaced_pod(
                self.namespace, _request_timeout=10
            ).items
        }
        dead = {
            v["pod"] for key in ("leases", "waiting") for v in data[key].values()
        } - live
        if dead:

            def mutate(latest):
                for key in ("leases", "waiting"):
                    latest[key] = {
                        k: v for k, v in latest[key].items() if v["pod"] not in dead
                    }

            self.update(mutate)

    def acquire(
        self,
        instance: str,
        workload: str,
        source: str,
        pod: str,
        allowed: dict[str, str] | None = None,
        token: str = "",
    ) -> tuple[str, str, str | None] | None:
        """Return (lease, proxy name, URL), empty URL for managed direct, null URL for legacy, None if busy."""

        def mutate(data):
            return reserve(data, instance, workload, source, pod, allowed, token)

        return self.update(mutate)

    def release(self, token: str, pod: str | None = None):
        if token:

            def mutate(data):
                existing = data["leases"].get(token) or data["waiting"].get(token)
                if existing and pod and existing["pod"] != pod:
                    raise ValueError("Allocation belongs to a different workload")
                data["leases"].pop(token, None)
                data["waiting"].pop(token, None)

            self.update(mutate)


def validate_policy(name: str, policy: dict):
    import re

    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name):
        raise ValueError(
            "Use a lowercase proxy name containing letters, digits and hyphens"
        )
    parse_proxy_url(policy["url"])
    if int(policy["limit"]) < 1:
        raise ValueError("Total slots must be positive")
    if policy["mode"] not in ("shared", "exclusive"):
        raise ValueError("Unknown group concurrency policy")
    seen = set()
    for grant in policy["grants"]:
        pair = grant["instance"], grant["workload"]
        if pair in seen or int(grant["limit"]) < 1:
            raise ValueError("Each workload needs one grant with a positive slot limit")
        seen.add(pair)


def reserve(
    data: dict,
    instance: str,
    workload: str,
    source: str,
    pod: str,
    allowed: dict[str, str] | None = None,
    token: str = "",
):
    token = token or uuid.uuid4().hex
    waiting = data.setdefault("waiting", {})
    if token in data["leases"]:
        lease = data["leases"][token]
        if lease["pod"] != pod:
            raise ValueError("Allocation belongs to a different workload")
        return token, lease["proxy"], data["proxies"][lease["proxy"]]["url"]
    if token in waiting and waiting[token]["pod"] != pod:
        raise ValueError("Allocation belongs to a different workload")
    waiting.setdefault(
        token,
        {
            "pod": pod,
            "instance": instance,
            "workload": workload,
            "group": source,
            "since": time.time(),
            "allowed": allowed,
        },
    )
    candidates = []
    assigned = False
    for name, policy in data["proxies"].items():
        grant = next(
            (
                g
                for g in policy["grants"]
                if (g["instance"], g["workload"]) == (instance, workload)
            ),
            None,
        )
        if grant is None:
            continue
        assigned = True
        if not policy["enabled"] or (
            allowed is not None
            and allowed.get(name) != proxy_fingerprint(policy["url"])
        ):
            continue
        group = grant.get("group") or source
        running = [lease for lease in data["leases"].values() if lease["proxy"] == name]
        if len(running) >= policy["limit"]:
            continue
        if (
            sum(
                (lease["instance"], lease["workload"]) == (instance, workload)
                for lease in running
            )
            >= grant["limit"]
        ):
            continue
        if policy["mode"] == "exclusive" and any(
            lease["group"] != group for lease in running
        ):
            continue
        if policy["mode"] == "exclusive":
            # Give an older waiting group a chance to drain and claim the endpoint.
            current = waiting[token]
            for other_token, other in waiting.items():
                if other_token == token or other.get("since", 0) > current.get(
                    "since", 0
                ):
                    continue
                other_grant = next(
                    (
                        g
                        for g in policy["grants"]
                        if (g["instance"], g["workload"])
                        == (other["instance"], other["workload"])
                    ),
                    None,
                )
                other_allowed = other.get("allowed")
                if (
                    other_grant
                    and (
                        other_allowed is None
                        or other_allowed.get(name) == proxy_fingerprint(policy["url"])
                    )
                    and (other_grant.get("group") or other["group"]) != group
                ):
                    break
            else:
                candidates.append(
                    (len(running) / policy["limit"], name, group, policy["url"])
                )
            continue
        candidates.append((len(running) / policy["limit"], name, group, policy["url"]))
    if not assigned:
        managed = is_managed(data, instance, workload)
        if allowed and (managed or set(allowed) != {"__legacy__"}):
            return None  # The runner still has a proxy route; wait for reconciliation.
        waiting.pop(token, None)
        return "", "", "" if managed else None
    if not candidates:
        return None
    _, name, group, url = min(candidates)
    waiting.pop(token, None)
    data["leases"][token] = {
        "proxy": name,
        "pod": pod,
        "instance": instance,
        "workload": workload,
        "group": group,
    }
    return token, name, url


@dataclass(frozen=True)
class ProxyAllocation:
    name: str
    url: str | None


class RequestProxyAllocator:
    def __init__(self):
        self.broker = os.environ.get("OW_PROXY_BROKER_URL", "").rstrip("/")
        self._pending_releases: queue.Queue[str] = queue.Queue()
        self._retry_lock = threading.Lock()
        self._retry_thread: threading.Thread | None = None

    def _call(self, action: str, **payload):
        token = (
            Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
            .read_text(encoding="utf-8")
            .strip()
        )
        response = requests.post(
            f"{self.broker}/{action}",
            json=payload,
            headers={"Authorization": f"Bearer {token}"},
            timeout=15,
            proxies={"http": "", "https": ""},
        )
        response.raise_for_status()
        return response.json().get("allocation")

    def initialize(self):
        if self.broker:
            self._call("initialize")

    def _acquire(self, token, allowed=None):
        return self._call("acquire", token=token, allowed=allowed)

    def _release(self, token: str):
        for attempt in range(3):
            try:
                self._call("release", token=token)
                return
            except requests.RequestException as exc:
                if exc.response is not None and exc.response.status_code in {
                    401,
                    403,
                    404,
                }:
                    return  # A deleted pod is handled by the operator.
                if attempt == 2:
                    # Preserve the reservation until it can be safely reclaimed.
                    logging.error(
                        "Could not release proxy reservation %s; retrying in background",
                        token,
                    )
                    self._retry_release(token)
                    return
                time.sleep(0.5)

    def _retry_release(self, token: str):
        self._pending_releases.put(token)
        with self._retry_lock:
            if self._retry_thread is None:
                self._retry_thread = threading.Thread(
                    target=self._release_worker, daemon=True
                )
                self._retry_thread.start()

    def _release_worker(self):
        while True:
            token = self._pending_releases.get()
            try:
                self._call("release", token=token)
            except requests.RequestException as exc:
                if exc.response is None or exc.response.status_code not in {
                    401,
                    403,
                    404,
                }:
                    time.sleep(5)
                    self._pending_releases.put(token)
            finally:
                self._pending_releases.task_done()

    @contextmanager
    def lease(self, legacy: str | None = None, *, allowed=None):
        if not self.broker:
            yield ProxyAllocation("", legacy)
            return
        token = uuid.uuid4().hex
        allocation = None
        try:
            started = time.monotonic()
            while (allocation := self._acquire(token, allowed)) is None:
                if time.monotonic() - started > 120:
                    raise requests.Timeout("No proxy slot became available")
                time.sleep(0.5)
            _, name, url = allocation
            yield ProxyAllocation(name, legacy if url is None else url or None)
        finally:
            if allocation is None or allocation[0]:
                self._release(token)

    @asynccontextmanager
    async def async_lease(self, legacy: str | None = None, *, direct: bool = False):
        if not self.broker or direct:
            yield ProxyAllocation("", legacy)
            return
        token = uuid.uuid4().hex
        allocation = None
        try:
            started = time.monotonic()
            while True:
                task = asyncio.create_task(asyncio.to_thread(self._acquire, token))
                try:
                    allocation = await asyncio.shield(task)
                except asyncio.CancelledError:
                    await task
                    raise
                if allocation is not None:
                    break
                if time.monotonic() - started > 120:
                    raise asyncio.TimeoutError("No proxy slot became available")
                await asyncio.sleep(0.5)
            _, name, url = allocation
            yield ProxyAllocation(name, legacy if url is None else url or None)
        finally:
            if allocation is None or allocation[0]:
                await asyncio.to_thread(self._release, token)


# Workload identity is provided by the operator. Standalone parsers keep their
# original proxy configuration and do not require a Kubernetes connection.
allocator = RequestProxyAllocator()
