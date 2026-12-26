from __future__ import annotations

import json
import os
from urllib.parse import unquote
from typing import Any

from core.instance_schema import (
    MirrorInstanceSpecModel,
    get_parser_contract,
    iter_parser_config_env_items,
)
from core.parser_registry import parser_workload_id
from core.http_utils import ParsedProxy, parse_proxy_url
from core.proxy_catalog import proxy_fingerprint
from kube.workload_auth import ARCHIVE_AUDIENCE, ARCHIVE_TOKEN, TOKEN_DIRECTORY
from kube.mirror_instance import (
    common_labels,
    from_instance_dict,
    instance_name,
    instance_namespace,
    normalize_instance,
    owner_reference,
    runner_config_secret_name,
    workload_name,
    workload_service_name,
    workload_service_url,
)


PARSER_SERVICE_ACCOUNT_NAME = "auto-updater-parser"


def _env(name: str, value: Any) -> dict[str, Any]:
    return {"name": name, "value": str(value)}


def _secret_env(name: str, secret_name: str, key: str, *, optional: bool = False) -> dict[str, Any]:
    return {
        "name": name,
        "valueFrom": {
            "secretKeyRef": {
                "name": secret_name,
                "key": key,
                "optional": optional,
            }
        },
    }


def _workload_storage(model: MirrorInstanceSpecModel, workload_id: str) -> dict[str, Any]:
    workload = dict(model.parser_workloads.get(workload_id) or {})
    return dict(workload.get("storage") or {})


def _storage_size(model: MirrorInstanceSpecModel, workload_id: str) -> str:
    return str(_workload_storage(model, workload_id).get("size") or "")


def _storage_class(model: MirrorInstanceSpecModel, workload_id: str) -> str | None:
    value = str(_workload_storage(model, workload_id).get("storageClassName") or "").strip()
    return value or None


def _workload_labels(name: str, parser_type: str, workload_id: str) -> dict[str, str]:
    contract = get_parser_contract(parser_type)
    workload = contract.workloads_by_id[workload_id]
    return common_labels(name, workload.component)


def _common_workload_env(instance: dict[str, Any], workload_id: str) -> list[dict[str, Any]]:
    normalized = normalize_instance(instance)
    name = instance_name(normalized)
    namespace = instance_namespace(normalized)
    model = from_instance_dict(normalized)
    env = [
        _env("OW_PARSER_TYPE", model.parser_type),
        _env("OW_WORKLOAD_ID", workload_id),
        _env("OW_INSTANCE_NAME", name),
        _env("OW_INSTANCE_NAMESPACE", namespace),
        _env("OW_PROXY_BROKER_URL", f"http://auto-updater-ui.{namespace}.svc.cluster.local:8080/internal/proxy"),
        {"name": "OW_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}},
        _env("OW_ADMIN_HOST", "0.0.0.0"),
        _env("OW_ADMIN_PORT", "8080"),
    ]
    endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if endpoint:
        workload = get_parser_contract(model.parser_type).workloads_by_id[workload_id]
        env.extend([
            _env("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint),
            _env("OTEL_SERVICE_NAME", f"auto-updater-{workload.mode}"),
        ])
    return env


def build_parser_env(instance: dict[str, Any]) -> list[dict[str, Any]]:
    normalized = normalize_instance(instance)
    name = instance_name(normalized)
    namespace = instance_namespace(normalized)
    model = from_instance_dict(normalized)
    parser_workload_id_value = parser_workload_id(model.parser_type, "parser")
    parser_proxy_secret = str(
        model.parser_secret_refs.get("parserProxyPoolSecretRef") or ""
    ).strip()
    env = _common_workload_env(normalized, parser_workload_id_value)
    env.extend(
        [
            _secret_env("OW_LOGIN", model.credentials_secret_ref, "login"),
            _secret_env("OW_PASSWORD", model.credentials_secret_ref, "password"),
            _env("OW_MIRROR_DIR", "/data/mirror"),
            _env("STEAM_ROOT", "/data/steam"),
            _env("OW_STEAM_PROXY_SCOPE", "mod_pages" if parser_proxy_secret else "none"),
        ]
    )
    try:
        runner_workload_id = parser_workload_id(model.parser_type, "runner")
    except KeyError:
        runner_workload_id = ""
    if runner_workload_id:
        env.append(
            _env(
                "OW_STEAMCMD_RUNNER_URL",
                workload_service_url(name, namespace, model.parser_type, runner_workload_id),
            )
        )
    for env_name, value in iter_parser_config_env_items(model.parser_type, model.parser_config):
        env.append(_env(env_name, value))
    if parser_proxy_secret:
        env.append(
            _secret_env(
                "OW_STEAM_PROXY_POOL",
                parser_proxy_secret,
                "proxyPool",
                optional=True,
            )
        )
    return env


def build_runner_env(instance: dict[str, Any]) -> list[dict[str, Any]]:
    normalized = normalize_instance(instance)
    model = from_instance_dict(normalized)
    runner_workload_id = parser_workload_id(model.parser_type, "runner")
    env = _common_workload_env(normalized, runner_workload_id)
    env.extend(
        [
            _env("RUNNER_BIND_HOST", "0.0.0.0"),
            _env("RUNNER_BIND_PORT", "8080"),
            _env("STEAM_ROOT", "/data/steam"),
            _env("DEPOTDOWNLOADER_PATH", "/opt/depotdownloader/DepotDownloader"),
        ]
    )
    return env


def build_workload_service(instance: dict[str, Any], workload_id: str) -> dict[str, Any]:
    normalized = normalize_instance(instance)
    model = from_instance_dict(normalized)
    name = instance_name(normalized)
    namespace = instance_namespace(normalized)
    labels = _workload_labels(name, model.parser_type, workload_id)
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": workload_service_name(name, model.parser_type, workload_id),
            "namespace": namespace,
            "labels": labels,
            "ownerReferences": owner_reference(instance),
        },
        "spec": {
            "selector": labels,
            "ports": [
                {
                    "name": "http",
                    "port": 8080,
                    "targetPort": 8080,
                }
            ],
        },
    }


def build_parser_service(instance: dict[str, Any]) -> dict[str, Any]:
    normalized = normalize_instance(instance)
    model = from_instance_dict(normalized)
    return build_workload_service(instance, parser_workload_id(model.parser_type, "parser"))


def build_runner_service(instance: dict[str, Any]) -> dict[str, Any]:
    normalized = normalize_instance(instance)
    model = from_instance_dict(normalized)
    return build_workload_service(instance, parser_workload_id(model.parser_type, "runner"))


def _statefulset_claim_spec(model: MirrorInstanceSpecModel, workload_id: str) -> dict[str, Any]:
    claim_spec: dict[str, Any] = {
        "accessModes": ["ReadWriteOnce"],
        "resources": {"requests": {"storage": _storage_size(model, workload_id)}},
    }
    storage_class = _storage_class(model, workload_id)
    if storage_class:
        claim_spec["storageClassName"] = storage_class
    return claim_spec


def build_parser_statefulset(instance: dict[str, Any], app_image: str) -> dict[str, Any]:
    normalized = normalize_instance(instance)
    model = from_instance_dict(normalized)
    return build_workload_statefulset(
        instance,
        parser_workload_id(model.parser_type, "parser"),
        app_image,
        "",
    )


def _proxy_outbound(proxy: ParsedProxy) -> dict[str, Any]:
    outbound: dict[str, Any] = {
        "tag": "proxy",
        "server": proxy.host,
        "server_port": proxy.port,
    }
    if proxy.is_socks:
        outbound["type"] = "socks"
        outbound["version"] = "5"
    else:
        outbound["type"] = "http"
        if proxy.scheme == "https":
            outbound["tls"] = {"enabled": True, "server_name": proxy.host}
    if proxy.username:
        outbound["username"] = unquote(proxy.username)
    if proxy.password:
        outbound["password"] = unquote(proxy.password)
    return outbound


def render_singbox_config(proxy_url: str, proxy_type: str) -> str:
    parsed = parse_proxy_url(proxy_url)
    expected_type = (proxy_type or "").strip().lower()
    if expected_type == "socks5" and not parsed.is_socks:
        raise ValueError("Runner proxy is configured as socks5, but secret URL is not socks5")
    if expected_type == "http" and not parsed.is_http:
        raise ValueError("Runner proxy is configured as http, but secret URL is not http")
    payload = {
        "log": {"level": "info"},
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": True,
                "dns_mode": "disabled",
                "stack": "system",
            }
        ],
        "outbounds": [
            _proxy_outbound(parsed),
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "auto_detect_interface": True,
            "rules": [
                {"ip_is_private": True, "action": "route", "outbound": "direct"},
                {"domain_suffix": [".svc.cluster.local"], "action": "route", "outbound": "direct"},
                {"domain_suffix": [".cluster.local"], "action": "route", "outbound": "direct"},
            ],
            "final": "proxy",
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def build_runner_config_secret(
    instance: dict[str, Any],
    upstream_proxy_url: str,
    managed_proxies: dict[str, str] | None = None,
) -> dict[str, Any]:
    normalized = normalize_instance(instance)
    model = from_instance_dict(normalized)
    name = instance_name(normalized)
    namespace = instance_namespace(normalized)
    try:
        runner_workload_id = parser_workload_id(model.parser_type, "runner")
    except KeyError:
        runner_workload_id = ""
    runner_workload = dict(model.parser_workloads.get(runner_workload_id) or {})
    runner_config = dict(runner_workload.get("config") or {})
    runner_config_secret = runner_config_secret_name(name, model.parser_type)
    secret_component = f"{runner_workload_id}-config" if runner_workload_id else "runner-config"
    if managed_proxies:
        payload = json.loads(render_singbox_config(next(iter(managed_proxies.values())), ""))
        payload["outbounds"] = [dict(_proxy_outbound(parse_proxy_url(url)), tag=f"managed-{key}") for key, url in sorted(managed_proxies.items())]
        payload["outbounds"].extend([{"type":"direct", "tag":"direct"}, {"type":"selector", "tag":"proxy", "outbounds":[f"managed-{key}" for key in sorted(managed_proxies)], "interrupt_exist_connections": True}])
        payload["experimental"] = {"clash_api": {"external_controller":"127.0.0.1:9090"}}
        config_json = json.dumps(payload, sort_keys=True)
    else:
        config_json = render_singbox_config(upstream_proxy_url, str(runner_config.get("proxyType") or "socks5"))
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": runner_config_secret,
            "namespace": namespace,
            "labels": common_labels(name, secret_component),
            "ownerReferences": owner_reference(instance),
        },
        "type": "Opaque",
        "stringData": {
            "config.json": config_json,
        },
    }


def build_workload_statefulset(
    instance: dict[str, Any],
    workload_id: str,
    app_image: str,
    singbox_image: str,
    runner_proxy_url: str = "",
    managed_proxies: dict[str, str] | None = None,
    runner_config_hash: str = "",
) -> dict[str, Any]:
    normalized = normalize_instance(instance)
    model = from_instance_dict(normalized)
    contract = get_parser_contract(model.parser_type)
    workload = contract.workloads_by_id[workload_id]
    name = instance_name(normalized)
    namespace = instance_namespace(normalized)
    labels = _workload_labels(name, model.parser_type, workload_id)
    replicas = 1 if model.enabled else 0

    if workload.mode == "parser":
        container = {
            "name": workload.main_container_name,
            "image": app_image,
            "imagePullPolicy": "IfNotPresent",
            "args": ["parser"],
            "ports": [{"name": "http", "containerPort": 8080}],
            "env": build_parser_env(instance),
            "volumeMounts": [{"name": "data", "mountPath": "/data"}],
            "readinessProbe": {
                "httpGet": {"path": "/healthz", "port": "http"},
                "initialDelaySeconds": 5,
                "periodSeconds": 10,
            },
            "livenessProbe": {
                "httpGet": {"path": "/healthz", "port": "http"},
                "initialDelaySeconds": 15,
                "periodSeconds": 20,
            },
        }
        container["volumeMounts"].append(
            {"name": "credentials", "mountPath": "/var/run/ow/credentials", "readOnly": True}
        )
        volumes = [{"name": "credentials", "secret": {"secretName": model.credentials_secret_ref}}]
        if any(other.mode == "runner" for other in contract.workloads):
            volumes.append({
                "name": "workload-auth",
                "projected": {"sources": [{"serviceAccountToken": {
                    "audience": ARCHIVE_AUDIENCE,
                    "expirationSeconds": 600,
                    "path": ARCHIVE_TOKEN.name,
                }}]},
            })
            container["volumeMounts"].append(
                {"name": "workload-auth", "mountPath": str(TOKEN_DIRECTORY), "readOnly": True}
            )
        proxy_ref = model.parser_secret_refs.get("parserProxyPoolSecretRef")
        if proxy_ref:
            volumes.append({"name": "legacy-proxies", "secret": {"secretName": proxy_ref, "optional": True}})
            container["volumeMounts"].append(
                {"name": "legacy-proxies", "mountPath": "/var/run/ow/proxies", "readOnly": True}
            )
        pod_spec: dict[str, Any] = {
            "serviceAccountName": PARSER_SERVICE_ACCOUNT_NAME,
            "securityContext": {"fsGroup": 1000},
            "containers": [container],
            "volumes": volumes,
        }
    elif workload.mode == "runner":
        use_proxy = bool(runner_proxy_url or managed_proxies)
        containers = [
            {
                "name": workload.main_container_name,
                "image": app_image,
                "imagePullPolicy": "IfNotPresent",
                "args": ["runner"],
                "ports": [{"name": "http", "containerPort": 8080}],
                "env": build_runner_env(instance),
                "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                "readinessProbe": {
                    "httpGet": {"path": "/healthz", "port": "http"},
                    "initialDelaySeconds": 5,
                    "periodSeconds": 10,
                },
                "livenessProbe": {
                    "httpGet": {"path": "/healthz", "port": "http"},
                    "initialDelaySeconds": 15,
                    "periodSeconds": 20,
                },
            }
        ]
        pod_spec = {
            "serviceAccountName": "auto-updater-runner",
            "securityContext": {"fsGroup": 1000},
            "containers": containers,
        }
        if use_proxy:
            proxy_config = (
                {key: proxy_fingerprint(url) for key, url in managed_proxies.items()}
                if managed_proxies else {"__legacy__": ""}
            )
            containers[0]["env"].append(_env("OW_RUNNER_PROXY_CONFIG", json.dumps(proxy_config)))
            pod_spec["volumes"] = [
                {
                    "name": "runner-config",
                    "secret": {"secretName": runner_config_secret_name(name, model.parser_type)},
                },
                {
                    "name": "dev-tun",
                    "hostPath": {"path": "/dev/net/tun", "type": "CharDevice"},
                },
            ]
            containers.append(
                {
                    "name": "tun-proxy",
                    "image": singbox_image,
                    "imagePullPolicy": "IfNotPresent",
                    "args": ["run", "-c", "/config/config.json"],
                    "securityContext": {
                        "runAsUser": 0,
                        "capabilities": {"add": ["NET_ADMIN"]},
                    },
                    "volumeMounts": [
                        {
                            "name": "runner-config",
                            "mountPath": "/config",
                            "readOnly": True,
                        },
                        {
                            "name": "dev-tun",
                            "mountPath": "/dev/net/tun",
                        },
                    ],
                }
            )
    else:
        raise ValueError(f"unsupported workload mode: {workload.mode}")

    return {
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": workload_name(name, model.parser_type, workload_id),
            "namespace": namespace,
            "labels": labels,
            "ownerReferences": owner_reference(instance),
        },
        "spec": {
            "serviceName": workload_service_name(name, model.parser_type, workload_id),
            "replicas": replicas,
            "persistentVolumeClaimRetentionPolicy": {
                "whenDeleted": "Delete",
                "whenScaled": "Retain",
            },
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels, **({"annotations":{"auto-updater.miskler.ru/runner-config-hash":runner_config_hash}} if runner_config_hash else {})},
                "spec": pod_spec,
            },
            "volumeClaimTemplates": [
                {
                    "metadata": {"name": "data"},
                    "spec": _statefulset_claim_spec(model, workload_id),
                }
            ],
        },
    }


def build_runner_statefulset(
    instance: dict[str, Any],
    app_image: str,
    singbox_image: str,
    runner_proxy_url: str = "",
) -> dict[str, Any]:
    normalized = normalize_instance(instance)
    model = from_instance_dict(normalized)
    runner_workload_id = parser_workload_id(model.parser_type, "runner")
    return build_workload_statefulset(
        instance,
        runner_workload_id,
        app_image,
        singbox_image,
        runner_proxy_url,
    )
