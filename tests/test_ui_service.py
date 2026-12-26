import unittest
from datetime import UTC, datetime
from unittest.mock import patch

from kube.mirror_instance import managed_secret_names

try:
    from aiohttp.test_utils import TestClient, TestServer
    from ui.ui_service import _create_app, load_ui_settings
    from ui.ui_instance import _derive_health
except ModuleNotFoundError:
    TestClient = None
    TestServer = None
    _create_app = None
    _derive_health = None
    load_ui_settings = None


def _auth_headers() -> dict[str, str]:
    return {"Authorization": "Basic YWRtaW46c2VjcmV0"}


def _sample_summary() -> dict:
    parser_resources = {
        "cpuMilliCores": 42,
        "memoryBytes": 155189248,
        "diskCapacityBytes": 21474836480,
        "diskUsedBytes": 7516192768,
        "diskRequestedBytes": 21474836480,
        "cpuLabel": "42m",
        "memoryLabel": "148Mi",
        "diskLabel": "20Gi cap / 7Gi used / 20Gi req",
    }
    runner_resources = {
        "cpuMilliCores": 88,
        "memoryBytes": 127926272,
        "diskCapacityBytes": 10737418240,
        "diskUsedBytes": 536870912,
        "diskRequestedBytes": 10737418240,
        "cpuLabel": "88m",
        "memoryLabel": "122Mi",
        "diskLabel": "10Gi cap / 512Mi used / 10Gi req",
    }
    return {
        "name": "demo",
        "enabled": True,
        "health": "Healthy",
        "healthTone": "healthy",
        "phase": "Ready",
        "syncState": "Succeeded",
        "lastSyncResult": "success",
        "lastSyncLabel": "Succeeded at 2026-03-26 18:30 UTC",
        "lastSyncStartedAt": "2026-03-26T18:20:00+00:00",
        "lastSyncFinishedAt": "2026-03-26T18:30:00+00:00",
        "errorSummary": "—",
        "lastError": "",
        "source": {
            "steamAppId": 602960,
            "owGameId": 3,
            "language": "english",
        },
        "workloads": [
            {
                "id": "parser",
                "label": "Parser",
                "component": "parser",
                "podName": "demo-parser-0",
                "state": "Ready",
                "tone": "healthy",
                "ready": True,
                "image": "auto-updater-backend:prod",
                "serviceName": "demo-parser",
                "resources": parser_resources,
                "logTargets": [
                    {"target": "parser", "label": "Parser", "container": "parser"},
                ],
                "containerReady": {"parser": True},
                "images": {"parser": "auto-updater-backend:prod"},
            },
            {
                "id": "steamcmd",
                "label": "Runner",
                "component": "runner",
                "podName": "demo-steamcmd-0",
                "state": "Ready",
                "tone": "healthy",
                "ready": True,
                "image": "auto-updater-backend:prod",
                "serviceName": "demo-steamcmd",
                "resources": runner_resources,
                "logTargets": [
                    {"target": "steamcmd", "label": "Runner", "container": "runner"},
                    {"target": "steamcmd:tun-proxy", "label": "TUN", "container": "tun-proxy"},
                ],
                "containerReady": {"runner": True, "tun-proxy": True},
                "images": {
                    "runner": "auto-updater-backend:prod",
                    "tun-proxy": "ghcr.io/sagernet/sing-box:latest",
                },
            },
        ],
        "parser": {
            "podName": "demo-parser-0",
            "state": "Ready",
            "tone": "healthy",
            "ready": True,
            "image": "auto-updater-backend:prod",
            "resources": parser_resources,
        },
        "runner": {
            "podName": "demo-steamcmd-0",
            "state": "Ready",
            "tone": "healthy",
            "ready": True,
            "image": "auto-updater-backend:prod",
            "tunImage": "ghcr.io/sagernet/sing-box:latest",
            "tunReady": True,
            "resources": runner_resources,
        },
        "resources": {
            "cpuMilliCores": 130,
            "memoryBytes": 283115520,
            "diskCapacityBytes": 32212254720,
            "diskUsedBytes": 8053063680,
            "diskRequestedBytes": 32212254720,
            "cpuLabel": "130m",
            "memoryLabel": "270Mi",
            "diskLabel": "30Gi cap / 7.5Gi used / 30Gi req",
        },
        "conditions": [{"type": "Ready", "status": "True"}],
        "urls": {
            "detail": "/auto-updater/instances/demo",
            "overview": "/auto-updater/instances/demo?tab=overview",
            "logs": "/auto-updater/instances/demo?tab=logs",
            "resources": "/auto-updater/instances/demo?tab=resources",
            "settings": "/auto-updater/instances/demo?tab=settings",
            "edit": "/auto-updater/instances/demo/edit",
            "legacyLogs": "/auto-updater/instances/demo/logs/parser",
            "legacyResources": "/auto-updater/instances/demo/resources",
            "sync": "/auto-updater/instances/demo/sync",
            "toggle": "/auto-updater/instances/demo/toggle",
            "delete": "/auto-updater/instances/demo/delete",
            "logsApi": "/auto-updater/api/instances/demo/logs",
        },
    }


def _sample_instance() -> dict:
    return {
        "apiVersion": "auto-updater.miskler.ru/v1alpha1",
        "kind": "MirrorInstance",
        "metadata": {
            "name": "demo",
            "namespace": "auto-updater",
            "uid": "uid-existing",
        },
        "spec": {
            "enabled": True,
            "source": {
                "steamAppId": 602960,
                "owGameId": 3,
                "language": "english",
            },
            "sync": {
                "pollIntervalSeconds": 600,
                "timeoutSeconds": 60,
                "httpRetries": 3,
                "httpRetryBackoff": 5.0,
                "steamHttpRetries": 2,
                "steamHttpBackoff": 2.0,
                "steamRequestDelay": 1.0,
                "logLevel": "INFO",
                "runOnce": False,
                "syncTags": True,
                "pruneTags": True,
                "syncDependencies": True,
                "pruneDependencies": True,
                "syncResources": True,
                "pruneResources": True,
                "uploadResourceFiles": True,
                "scrapePreviewImages": True,
                "scrapeRequiredItems": True,
                "maxScreenshots": 20,
                "pageSize": 77,
                "customMirrorSetting": {"keep": True},
            },
            "credentials": {"secretRef": "demo-ow-credentials"},
            "parser": {"proxyPoolSecretRef": "demo-parser-proxies"},
            "steamcmd": {
                "proxy": {
                    "type": "socks5",
                    "secretRef": "demo-steamcmd-proxy",
                }
            },
            "storage": {
                "parser": {"size": "20Gi", "storageClassName": "local-path"},
                "runner": {"size": "10Gi", "storageClassName": "local-path"},
            },
        },
        "status": {
            "phase": "Ready",
            "parserPod": "demo-parser-0",
            "runnerPod": "demo-steamcmd-0",
            "lastSyncResult": "success",
        },
    }


def _sample_proxy_payload() -> dict:
    return {
        "generatedAt": "2026-04-29T11:15:00+00:00",
        "window": {
            "spec": "1h",
            "seconds": 3600.0,
            "label": "1h",
        },
        "summary": {
            "proxyCount": 2,
            "sourcePodsTotal": 3,
            "sourcePodsResponded": 2,
            "sourcePodsMissing": 1,
            "healthyProxies": 1,
            "degradedProxies": 1,
            "brokenProxies": 0,
            "podsWithSuccess": 2,
            "podsWithTraffic": 2,
            "totalCalls": 120,
            "successCalls": 96,
            "failureCalls": 24,
            "failureRate": 0.2,
            "averageResponseMs": 321.5,
            "recentRequests": 120,
            "recentWindowSeconds": 3600.0,
            "requestsPerSecond": 0.0333333333,
            "requestsPerMinute": 2.0,
            "errorCounts": {
                "ProxyTimeoutError": 12,
                "DNSError": 8,
                "HTTP_503": 4,
            },
        },
        "errorBreakdown": [
            {"label": "ProxyTimeoutError", "count": 12},
            {"label": "DNSError", "count": 8},
            {"label": "HTTP_503", "count": 4},
        ],
        "proxies": [
            {
                "proxyKey": "socks5://10.0.0.2:3001",
                "proxyLabel": "socks5://10.0.0.2:3001",
                "statusLabel": "Degraded",
                "statusTone": "warning",
                "statusSeverity": 30,
                "podsSeen": ["demo-parser-0", "demo-parser-1"],
                "podsWorking": ["demo-parser-0"],
                "podCount": 2,
                "workingPodCount": 1,
                "sources": [
                    {
                        "instanceName": "demo",
                        "podName": "demo-parser-0",
                        "windowSeconds": 3600.0,
                        "windowLabel": "1h",
                        "stats": {
                            "totalCalls": 18,
                            "successCalls": 18,
                            "failureCalls": 0,
                            "totalElapsedSeconds": 5.94,
                            "averageResponseMs": 330.0,
                            "recentRequests": 18,
                            "recentWindowSeconds": 3600.0,
                            "windowSeconds": 3600.0,
                            "windowLabel": "1h",
                            "requestsPerSecond": 0.005,
                            "requestsPerMinute": 0.3,
                            "errorCounts": {},
                            "failureRate": 0.0,
                            "topError": {"label": "", "count": 0},
                        },
                    },
                    {
                        "instanceName": "demo",
                        "podName": "demo-parser-1",
                        "windowSeconds": 3600.0,
                        "windowLabel": "1h",
                        "stats": {
                            "totalCalls": 6,
                            "successCalls": 0,
                            "failureCalls": 6,
                            "totalElapsedSeconds": 2.34,
                            "averageResponseMs": 390.0,
                            "recentRequests": 6,
                            "recentWindowSeconds": 3600.0,
                            "windowSeconds": 3600.0,
                            "windowLabel": "1h",
                            "requestsPerSecond": 0.0017,
                            "requestsPerMinute": 0.1,
                            "errorCounts": {"ProxyTimeoutError": 6},
                            "failureRate": 1.0,
                            "topError": {"label": "ProxyTimeoutError", "count": 6},
                        },
                    },
                ],
                "stats": {
                    "totalCalls": 24,
                    "successCalls": 18,
                    "failureCalls": 6,
                    "totalElapsedSeconds": 8.28,
                    "averageResponseMs": 345.0,
                    "recentRequests": 24,
                    "recentWindowSeconds": 3600.0,
                    "windowSeconds": 3600.0,
                    "windowLabel": "1h",
                    "requestsPerSecond": 0.0067,
                    "requestsPerMinute": 0.4,
                    "errorCounts": {"ProxyTimeoutError": 6},
                    "failureRate": 0.25,
                    "topError": {"label": "ProxyTimeoutError", "count": 6},
                },
            },
            {
                "proxyKey": "socks5://10.0.0.1:3001",
                "proxyLabel": "socks5://10.0.0.1:3001",
                "statusLabel": "Healthy",
                "statusTone": "healthy",
                "statusSeverity": 10,
                "podsSeen": ["demo-parser-0", "demo-parser-1"],
                "podsWorking": ["demo-parser-0", "demo-parser-1"],
                "podCount": 2,
                "workingPodCount": 2,
                "sources": [
                    {
                        "instanceName": "demo",
                        "podName": "demo-parser-0",
                        "windowSeconds": 3600.0,
                        "windowLabel": "1h",
                        "stats": {
                            "totalCalls": 48,
                            "successCalls": 48,
                            "failureCalls": 0,
                            "totalElapsedSeconds": 14.4,
                            "averageResponseMs": 300.0,
                            "recentRequests": 48,
                            "recentWindowSeconds": 3600.0,
                            "windowSeconds": 3600.0,
                            "windowLabel": "1h",
                            "requestsPerSecond": 0.0133,
                            "requestsPerMinute": 0.8,
                            "errorCounts": {},
                            "failureRate": 0.0,
                            "topError": {"label": "", "count": 0},
                        },
                    },
                    {
                        "instanceName": "demo",
                        "podName": "demo-parser-1",
                        "windowSeconds": 3600.0,
                        "windowLabel": "1h",
                        "stats": {
                            "totalCalls": 48,
                            "successCalls": 48,
                            "failureCalls": 0,
                            "totalElapsedSeconds": 14.88,
                            "averageResponseMs": 310.0,
                            "recentRequests": 48,
                            "recentWindowSeconds": 3600.0,
                            "windowSeconds": 3600.0,
                            "windowLabel": "1h",
                            "requestsPerSecond": 0.0133,
                            "requestsPerMinute": 0.8,
                            "errorCounts": {},
                            "failureRate": 0.0,
                            "topError": {"label": "", "count": 0},
                        },
                    },
                ],
                "stats": {
                    "totalCalls": 96,
                    "successCalls": 96,
                    "failureCalls": 0,
                    "totalElapsedSeconds": 29.28,
                    "averageResponseMs": 305.0,
                    "recentRequests": 96,
                    "recentWindowSeconds": 3600.0,
                    "windowSeconds": 3600.0,
                    "windowLabel": "1h",
                    "requestsPerSecond": 0.0267,
                    "requestsPerMinute": 1.6,
                    "errorCounts": {},
                    "failureRate": 0.0,
                    "topError": {"label": "", "count": 0},
                },
            },
        ],
        "sources": {
            "total": 3,
            "responded": 2,
            "missing": 1,
        },
    }


def _sample_proxy_detail_payload() -> dict:
    return {
        "generatedAt": "2026-04-29T11:15:00+00:00",
        "window": {
            "spec": "1h",
            "seconds": 3600.0,
            "label": "1h",
        },
        "proxy": {
            "key": "socks5://10.0.0.2:3001",
            "label": "socks5://10.0.0.2:3001",
        },
        "summary": {
            "proxyCount": 1,
            "sourcePodsTotal": 3,
            "sourcePodsResponded": 2,
            "sourcePodsMissing": 1,
            "healthyProxies": 0,
            "degradedProxies": 1,
            "brokenProxies": 0,
            "podsWithSuccess": 2,
            "podsWithTraffic": 2,
            "totalCalls": 37,
            "successCalls": 29,
            "failureCalls": 8,
            "failureRate": 8 / 37,
            "averageResponseMs": 412.0,
            "recentRequests": 37,
            "recentWindowSeconds": 3600.0,
            "requestsPerSecond": 37 / 3600.0,
            "requestsPerMinute": 37 / 60.0,
            "errorCounts": {
                "ProxyTimeoutError": 5,
                "HTTP_503": 3,
            },
            "errorBreakdown": [
                {"label": "ProxyTimeoutError", "count": 5},
                {"label": "HTTP_503", "count": 3},
            ],
            "topError": {
                "label": "ProxyTimeoutError",
                "count": 5,
            },
        },
        "buckets": [
            {
                "index": 0,
                "label": "Bucket 01",
                "rangeLabel": "1h to 55m ago",
                "startSecondsAgo": 3300.0,
                "endSecondsAgo": 3600.0,
                "totalCalls": 6,
                "successCalls": 5,
                "failureCalls": 1,
                "totalElapsedSeconds": 2.4,
                "averageResponseMs": 400.0,
                "failureRate": 1 / 6,
                "errorCounts": {"ProxyTimeoutError": 1},
                "topError": {"label": "ProxyTimeoutError", "count": 1},
            }
        ]
        + [
            {
                "index": index,
                "label": f"Bucket {index + 1:02d}",
                "rangeLabel": "",
                "startSecondsAgo": 0.0,
                "endSecondsAgo": 0.0,
                "totalCalls": 0,
                "successCalls": 0,
                "failureCalls": 0,
                "totalElapsedSeconds": 0.0,
                "averageResponseMs": None,
                "failureRate": 0.0,
                "errorCounts": {},
                "topError": {"label": "", "count": 0},
            }
            for index in range(1, 24)
        ],
        "recentFailures": [
            {
                "ageSeconds": 14.0,
                "elapsedSeconds": 0.5,
                "errorType": "ProxyTimeoutError",
                "bucketIndex": 0,
                "instanceName": "demo",
                "podName": "demo-parser-0",
            }
        ],
        "sources": {
            "total": 3,
            "responded": 2,
            "missing": 1,
        },
        "podsSeen": ["demo-parser-0", "demo-parser-1"],
        "podsWorking": ["demo-parser-0", "demo-parser-1"],
        "sourceEntries": [
            {
                "instanceName": "demo",
                "podName": "demo-parser-0",
                "windowSeconds": 3600.0,
                "windowLabel": "1h",
                "stats": {
                    "totalCalls": 19,
                    "successCalls": 16,
                    "failureCalls": 3,
                    "totalElapsedSeconds": 6.2,
                    "averageResponseMs": 326.3,
                    "recentRequests": 19,
                    "recentWindowSeconds": 3600.0,
                    "windowSeconds": 3600.0,
                    "windowLabel": "1h",
                    "requestsPerSecond": 19 / 3600.0,
                    "requestsPerMinute": 19 / 60.0,
                    "errorCounts": {"ProxyTimeoutError": 3},
                    "failureRate": 3 / 19,
                    "topError": {"label": "ProxyTimeoutError", "count": 3},
                },
            },
            {
                "instanceName": "demo",
                "podName": "demo-parser-1",
                "windowSeconds": 3600.0,
                "windowLabel": "1h",
                "stats": {
                    "totalCalls": 18,
                    "successCalls": 13,
                    "failureCalls": 5,
                    "totalElapsedSeconds": 7.1,
                    "averageResponseMs": 394.4,
                    "recentRequests": 18,
                    "recentWindowSeconds": 3600.0,
                    "windowSeconds": 3600.0,
                    "windowLabel": "1h",
                    "requestsPerSecond": 18 / 3600.0,
                    "requestsPerMinute": 18 / 60.0,
                    "errorCounts": {"HTTP_503": 3, "ProxyTimeoutError": 2},
                    "failureRate": 5 / 18,
                    "topError": {"label": "HTTP_503", "count": 3},
                },
            },
        ],
    }
def _secret_value(_: str, __: str, key: str) -> str:
    values = {
        "login": "demo-login",
        "password": "stored-password",
        "proxyPool": "socks5://pool-user:pool-pass@127.0.0.1:3001",
        "proxyUrl": "socks5://runner-user:runner-pass@127.0.0.1:3001",
    }
    return values[key]


@unittest.skipUnless(_create_app is not None, "aiohttp dependency is not installed")
class UIDashboardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.env = patch.dict(
            "os.environ",
            {
                "OW_UI_BASE_PATH": "/auto-updater",
                "OW_UI_USERNAME": "admin",
                "OW_UI_PASSWORD": "secret",
            },
            clear=False,
        )
        self.env.start()

    async def asyncTearDown(self) -> None:
        self.env.stop()

    async def test_control_routes_require_credentials_when_configuration_is_empty(self) -> None:
        with patch.dict("os.environ", {"OW_UI_USERNAME": "", "OW_UI_PASSWORD": ""}):
            app = _create_app(load_ui_settings())
        async with TestClient(TestServer(app)) as client:
            response = await client.post("/auto-updater/instances/demo/sync")
            self.assertEqual(response.status, 401)
            self.assertEqual((await client.get("/auto-updater/healthz")).status, 200)

    async def test_same_account_cannot_submit_ui_actions_from_another_origin(self) -> None:
        app = _create_app(load_ui_settings())
        async with TestClient(TestServer(app)) as client:
            response = await client.post(
                "/auto-updater/instances/demo/sync",
                headers={**_auth_headers(), "Origin": "https://other.example"},
            )
            self.assertEqual(response.status, 403)

    async def test_dashboard_accepts_trailing_slash_under_base_path(self) -> None:
        with patch("ui.ui_handlers._load_instance_summaries", return_value=[]):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get("/auto-updater/", headers=_auth_headers())
                self.assertEqual(response.status, 200)
                text = await response.text()
                self.assertIn("Bot Control", text)
                self.assertIn("Search instances", text)
                self.assertIn("Running sync", text)
                self.assertIn("CPU / Memory", text)
                self.assertIn("Disk", text)
                self.assertNotIn('aria-label="Operations"', text)
                self.assertIn("Proxies", text)
                self.assertIn("/auto-updater/proxies", text)
                self.assertIn("/auto-updater/assets/app.css", text)
                self.assertIn("/auto-updater/assets/dashboard.js", text)
            finally:
                await client.close()

    async def test_static_assets_are_served_under_base_path(self) -> None:
        app = _create_app(load_ui_settings())
        client = TestClient(TestServer(app))
        await client.start_server()
        try:
            response = await client.get("/auto-updater/assets/app.css", headers=_auth_headers())
            self.assertEqual(response.status, 200)
            text = await response.text()
            self.assertIn("--accent", text)
        finally:
            await client.close()

    async def test_instances_api_returns_json_under_base_path(self) -> None:
        with patch("ui.ui_handlers._load_instance_summaries", return_value=[_sample_summary()]):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get("/auto-updater/api/instances", headers=_auth_headers())
                self.assertEqual(response.status, 200)
                payload = await response.json()
                self.assertEqual(payload["items"][0]["name"], "demo")
                self.assertEqual(payload["items"][0]["health"], "Healthy")
                self.assertEqual(payload["counts"]["Healthy"], 1)
                self.assertEqual(payload["resources"]["cpuLabel"], "130m")
                self.assertEqual(payload["resources"]["diskLabel"], "n/a cap / n/a used / 32.2GB req")
            finally:
                await client.close()

    async def test_health_endpoints_are_public_without_auth(self) -> None:
        healthy_summary = _sample_summary()
        disabled_summary = _sample_summary()
        disabled_summary["name"] = "paused"
        disabled_summary["enabled"] = False
        disabled_summary["health"] = "Disabled"
        disabled_summary["healthTone"] = "muted"
        disabled_summary["parser"]["ready"] = False
        disabled_summary["parser"]["state"] = "Stopped"
        disabled_summary["parser"]["tone"] = "muted"
        disabled_summary["runner"]["ready"] = False
        disabled_summary["runner"]["state"] = "Stopped"
        disabled_summary["runner"]["tone"] = "muted"
        for workload in disabled_summary["workloads"]:
            workload["ready"] = False
            workload["state"] = "Stopped"
            workload["tone"] = "muted"

        with patch("ui.ui_handlers._load_instance_summaries", return_value=[healthy_summary, disabled_summary]):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get("/auto-updater/healthz")
                self.assertEqual(response.status, 200)
                payload = await response.json()
                self.assertEqual(payload["status"], "ok")

                response = await client.get("/auto-updater/healthz/workers")
                self.assertEqual(response.status, 200)
                payload = await response.json()
                self.assertEqual(payload["status"], "ok")
                self.assertEqual(payload["counts"]["checkedInstances"], 1)
                self.assertEqual(payload["counts"]["skippedInstances"], 1)
                self.assertEqual(payload["counts"]["checkedWorkers"], 2)
                self.assertEqual(payload["counts"]["skippedWorkers"], 2)
                self.assertEqual(payload["counts"]["healthyWorkers"], 2)
                self.assertEqual(payload["counts"]["unhealthyWorkers"], 0)
            finally:
                await client.close()

    async def test_workers_healthz_reports_unhealthy_enabled_workers(self) -> None:
        unhealthy_summary = _sample_summary()
        unhealthy_summary["health"] = "Degraded"
        unhealthy_summary["healthTone"] = "warning"
        unhealthy_summary["errorSummary"] = "Runner pod is not ready"
        unhealthy_summary["runner"]["ready"] = False
        unhealthy_summary["runner"]["state"] = "Starting"
        unhealthy_summary["runner"]["tone"] = "warning"
        unhealthy_summary["workloads"][1]["ready"] = False
        unhealthy_summary["workloads"][1]["state"] = "Starting"
        unhealthy_summary["workloads"][1]["tone"] = "warning"

        with patch("ui.ui_handlers._load_instance_summaries", return_value=[unhealthy_summary]):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get("/auto-updater/healthz/workers")
                self.assertEqual(response.status, 503)
                payload = await response.json()
                self.assertEqual(payload["status"], "degraded")
                self.assertEqual(payload["counts"]["checkedWorkers"], 2)
                self.assertEqual(payload["counts"]["healthyWorkers"], 1)
                self.assertEqual(payload["counts"]["unhealthyWorkers"], 1)
                self.assertNotIn("unhealthyWorkers", payload)
            finally:
                await client.close()

    async def test_proxy_stats_page_renders_under_base_path(self) -> None:
        with patch("ui.ui_handlers._load_proxy_statistics", return_value=_sample_proxy_payload()):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get("/auto-updater/proxy-stats", headers=_auth_headers())
                self.assertEqual(response.status, 200)
                text = await response.text()
                self.assertIn("Proxy Health", text)
                self.assertIn("Top anomalies", text)
                self.assertIn("Broken proxies", text)
                self.assertIn("Outcome mix", text)
                self.assertIn("Proxy endpoints", text)
                self.assertIn("proxy-anomalies", text)
                self.assertIn("proxy-board", text)
                self.assertIn("proxy_stats.js", text)
                self.assertIn("proxy-chart-total", text)
            finally:
                await client.close()

    async def test_proxy_stats_api_returns_json_under_base_path(self) -> None:
        with patch("ui.ui_handlers._load_proxy_statistics", return_value=_sample_proxy_payload()):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get("/auto-updater/api/proxy-stats", headers=_auth_headers())
                self.assertEqual(response.status, 200)
                payload = await response.json()
                self.assertEqual(payload["window"]["label"], "1h")
                self.assertEqual(payload["summary"]["proxyCount"], 2)
                self.assertEqual(payload["summary"]["healthyProxies"], 1)
                self.assertEqual(payload["summary"]["degradedProxies"], 1)
                self.assertEqual(payload["summary"]["podsWithSuccess"], 2)
                self.assertEqual(payload["errorBreakdown"][0]["label"], "ProxyTimeoutError")
                self.assertEqual(payload["proxies"][0]["statusLabel"], "Degraded")
                self.assertEqual(payload["proxies"][1]["statusLabel"], "Healthy")
            finally:
                await client.close()

    async def test_proxy_stats_detail_page_renders_under_base_path(self) -> None:
        with patch("ui.ui_handlers._load_proxy_detail", return_value=_sample_proxy_detail_payload()):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get(
                    "/auto-updater/proxy-stats/detail?proxy=socks5%3A%2F%2F10.0.0.2%3A3001&window=1h",
                    headers=_auth_headers(),
                )
                self.assertEqual(response.status, 200)
                text = await response.text()
                self.assertIn("Proxy Detail", text)
                self.assertIn("Pod coverage", text)
                self.assertIn("Timeline", text)
                self.assertIn("Recent failures", text)
                self.assertIn("proxy_detail.js", text)
                self.assertIn("proxy-detail-window-form", text)
            finally:
                await client.close()

    async def test_proxy_stats_detail_api_returns_json_under_base_path(self) -> None:
        with patch("ui.ui_handlers._load_proxy_detail", return_value=_sample_proxy_detail_payload()):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get(
                    "/auto-updater/api/proxy-stats/detail?proxy=socks5%3A%2F%2F10.0.0.2%3A3001&window=1h",
                    headers=_auth_headers(),
                )
                self.assertEqual(response.status, 200)
                payload = await response.json()
                self.assertEqual(payload["proxy"]["key"], "socks5://10.0.0.2:3001")
                self.assertEqual(payload["summary"]["totalCalls"], 37)
                self.assertEqual(payload["summary"]["topError"]["label"], "ProxyTimeoutError")
                self.assertEqual(len(payload["buckets"]), 24)
                self.assertEqual(payload["recentFailures"][0]["errorType"], "ProxyTimeoutError")
            finally:
                await client.close()

    async def test_dashboard_offloads_summary_loading_to_thread(self) -> None:
        threaded_calls: list[str] = []

        async def run_in_band(func, *args, **kwargs):
            threaded_calls.append(getattr(func, "__name__", str(func)))
            return func(*args, **kwargs)

        with patch("ui.ui_handlers.asyncio.to_thread", side_effect=run_in_band):
            with patch("ui.ui_handlers._load_instance_summaries", return_value=[]):
                app = _create_app(load_ui_settings())
                client = TestClient(TestServer(app))
                await client.start_server()
                try:
                    response = await client.get("/auto-updater/", headers=_auth_headers())
                    self.assertEqual(response.status, 200)
                    self.assertEqual(len(threaded_calls), 1)
                    self.assertIn("_load_instance_summaries", threaded_calls[0])
                finally:
                    await client.close()

    async def test_detail_page_logs_tab_contains_live_console(self) -> None:
        with patch("ui.ui_handlers._load_instance_summary", return_value=_sample_summary()):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get(
                    "/auto-updater/instances/demo?tab=logs",
                    headers=_auth_headers(),
                )
                self.assertEqual(response.status, 200)
                text = await response.text()
                self.assertIn("Copy", text)
                self.assertIn("Pause", text)
                self.assertIn("/auto-updater/api/instances/demo/logs", text)
                self.assertIn('id="logs-config"', text)
                self.assertIn('id="log-tag-filters"', text)
                self.assertIn("/auto-updater/assets/logs.js", text)
            finally:
                await client.close()

    async def test_logs_asset_contains_status_highlighting(self) -> None:
        app = _create_app(load_ui_settings())
        client = TestClient(TestServer(app))
        await client.start_server()
        try:
            response = await client.get("/auto-updater/assets/logs.js", headers=_auth_headers())
            self.assertEqual(response.status, 200)
            text = await response.text()
            self.assertIn("STATUS_TONES", text)
            self.assertIn("log-status", text)
            self.assertIn("INFO", text)
        finally:
            await client.close()

    async def test_pod_logs_api_offloads_snapshot_to_thread(self) -> None:
        payload = {
            "instance": "demo",
            "target": "parser",
            "targetLabel": "Parser",
            "component": "parser",
            "container": "parser",
            "podName": "demo-parser-0",
            "tailLines": 400,
            "logText": "hello",
            "selectedTag": "steam",
            "availableTags": ["steam", "ow"],
            "tagOptions": [
                {"value": "all", "label": "All"},
                {"value": "steam", "label": "STEAM"},
                {"value": "ow", "label": "OW"},
            ],
            "rxBytes": 1,
            "txBytes": 2,
        }
        threaded_calls: list[str] = []

        async def run_in_band(func, *args, **kwargs):
            threaded_calls.append(getattr(func, "__name__", str(func)))
            return func(*args, **kwargs)

        with patch("ui.ui_handlers.asyncio.to_thread", side_effect=run_in_band):
            with patch("ui.ui_handlers._pod_log_snapshot", return_value=payload):
                app = _create_app(load_ui_settings())
                client = TestClient(TestServer(app))
                await client.start_server()
                try:
                    response = await client.get(
                        "/auto-updater/api/instances/demo/logs/parser",
                        headers=_auth_headers(),
                    )
                    self.assertEqual(response.status, 200)
                    body = await response.json()
                    self.assertEqual(body["logText"], "hello")
                    self.assertEqual(body["selectedTag"], "steam")
                    self.assertEqual(len(threaded_calls), 1)
                    self.assertIn("_pod_log_snapshot", threaded_calls[0])
                finally:
                    await client.close()

    async def test_instances_api_counts_running_sync_separately_from_health(self) -> None:
        summary = _sample_summary()
        summary["syncState"] = "Running"
        summary["lastSyncResult"] = "running"
        summary["lastSyncLabel"] = "Running since 2026-03-26 18:20 UTC"
        with patch("ui.ui_handlers._load_instance_summaries", return_value=[summary]):
            app = _create_app(load_ui_settings())
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                response = await client.get("/auto-updater/api/instances", headers=_auth_headers())
                self.assertEqual(response.status, 200)
                payload = await response.json()
                self.assertEqual(payload["items"][0]["health"], "Healthy")
                self.assertEqual(payload["items"][0]["syncState"], "Running")
                self.assertEqual(payload["counts"]["Healthy"], 1)
                self.assertEqual(payload["counts"]["Running"], 1)
            finally:
                await client.close()

    async def test_legacy_logs_route_redirects_to_detail_tab(self) -> None:
        app = _create_app(load_ui_settings())
        client = TestClient(TestServer(app))
        await client.start_server()
        try:
            response = await client.get(
                "/auto-updater/instances/demo/logs/parser",
                headers=_auth_headers(),
                allow_redirects=False,
            )
            self.assertEqual(response.status, 302)
            self.assertIn("/auto-updater/instances/demo?tab=logs&target=parser", response.headers["Location"])
        finally:
            await client.close()

    async def test_settings_tab_renders_configuration_sections(self) -> None:
        with patch("ui.ui_handlers._load_instance_summary", return_value=_sample_summary()):
            with patch("ui.ui_handlers.get_instance", return_value=_sample_instance()):
                with patch("ui.ui_forms.read_secret_value", side_effect=_secret_value):
                    app = _create_app(load_ui_settings())
                    client = TestClient(TestServer(app))
                    await client.start_server()
                    try:
                        response = await client.get(
                            "/auto-updater/instances/demo?tab=settings",
                            headers=_auth_headers(),
                        )
                        self.assertEqual(response.status, 200)
                        text = await response.text()
                        self.assertIn("Runtime tuning", text)
                        self.assertIn("Raw sync JSON merge", text)
                        self.assertIn('data-form-panel="raw"', text)
                    finally:
                        await client.close()

    async def test_resources_tab_serializes_datetime_payload(self) -> None:
        resources = [
            {
                "kind": "MirrorInstance",
                "name": "demo",
                "payload": {
                    "status": {
                        "lastSyncStartedAt": datetime(2026, 3, 26, 16, 29, tzinfo=UTC),
                    }
                },
                "error": "",
            }
        ]
        with patch("ui.ui_handlers._load_instance_summary", return_value=_sample_summary()):
            with patch("ui.ui_handlers._load_resource_entries", return_value=resources):
                app = _create_app(load_ui_settings())
                client = TestClient(TestServer(app))
                await client.start_server()
                try:
                    response = await client.get(
                        "/auto-updater/instances/demo?tab=resources",
                        headers=_auth_headers(),
                    )
                    self.assertEqual(response.status, 200)
                    text = await response.text()
                    self.assertIn("2026-03-26T16:29:00+00:00", text)
                finally:
                    await client.close()

    async def test_save_instance_preserves_unedited_sync_fields(self) -> None:
        captured: dict[str, dict] = {}
        saved_instance = _sample_instance()
        saved_instance["metadata"] = dict(saved_instance["metadata"])
        saved_instance["metadata"]["uid"] = "uid-saved"
        upserted_secrets: list[dict] = []

        def remember_replace(_: str, name: str, body: dict) -> dict:
            captured["name"] = name
            captured["body"] = body
            return body

        def remember_secret(_: str, body: dict) -> dict:
            upserted_secrets.append(body)
            return body

        with patch("ui.ui_handlers.get_instance", side_effect=[_sample_instance(), saved_instance]):
            with patch("ui.ui_handlers.read_secret_value", side_effect=_secret_value):
                with patch("ui.ui_forms.read_secret_value", side_effect=_secret_value):
                    with patch("ui.ui_handlers.upsert_secret", side_effect=remember_secret):
                        with patch("ui.ui_handlers.delete_secret"):
                            with patch("ui.ui_handlers.replace_or_create_instance", side_effect=remember_replace):
                                app = _create_app(load_ui_settings())
                                client = TestClient(TestServer(app))
                                await client.start_server()
                                try:
                                    response = await client.post(
                                        "/auto-updater/instances/save",
                                        headers=_auth_headers(),
                                        data={
                                            "original_name": "demo",
                                            "name": "demo",
                                            "return_path": "/instances/demo?tab=settings",
                                            "enabled": "on",
                                            "steam_app_id": "602960",
                                            "ow_game_id": "3",
                                            "language": "english",
                                            "parser_storage_size": "20Gi",
                                            "runner_storage_size": "10Gi",
                                            "ow_login": "demo-login",
                                            "ow_password": "",
                                            "runner_proxy_type": "socks5",
                                            "runner_proxy_url": "socks5://runner-user:runner-pass@127.0.0.1:3001",
                                            "parser_proxy_pool": "socks5://pool-user:pool-pass@127.0.0.1:3001",
                                            "api_base": "https://api.openworkshop.miskler.ru",
                                            "page_size": "77",
                                            "poll_interval_seconds": "600",
                                            "timeout_seconds": "60",
                                            "http_retries": "3",
                                            "http_retry_backoff": "5.0",
                                            "steam_http_retries": "2",
                                            "steam_http_backoff": "2.0",
                                            "steam_request_delay": "1.0",
                                            "steam_max_pages": "3000",
                                            "steam_start_page": "1",
                                            "steam_max_items": "0",
                                            "steam_delay": "1.0",
                                            "log_level": "INFO",
                                            "max_screenshots": "20",
                                            "public_mode": "0",
                                            "force_required_item_id": "",
                                            "sync_json_patch": "",
                                            "sync_tags": "on",
                                            "prune_tags": "on",
                                            "sync_dependencies": "on",
                                            "prune_dependencies": "on",
                                            "sync_resources": "on",
                                            "prune_resources": "on",
                                            "upload_resource_files": "on",
                                            "scrape_preview_images": "on",
                                            "scrape_required_items": "on",
                                        },
                                        allow_redirects=False,
                                    )
                                    self.assertEqual(response.status, 302)
                                    self.assertEqual(captured["name"], "demo")
                                    self.assertEqual(captured["body"]["spec"]["parser"]["type"], "steam-workshop")
                                    self.assertEqual(captured["body"]["spec"]["parser"]["config"]["pageSize"], 77)
                                    self.assertEqual(
                                        captured["body"]["spec"]["parser"]["config"]["customMirrorSetting"],
                                        {"keep": True},
                                    )
                                    self.assertEqual(
                                        captured["body"]["spec"]["parser"]["config"]["pollIntervalSeconds"],
                                        600,
                                    )
                                    self.assertEqual(
                                        captured["body"]["spec"]["parser"]["config"]["steamMaxPages"],
                                        3000,
                                    )
                                    self.assertEqual(len(upserted_secrets), 3)
                                    for secret in upserted_secrets:
                                        self.assertEqual(
                                            secret["metadata"]["ownerReferences"][0]["uid"],
                                            "uid-saved",
                                        )
                                finally:
                                    await client.close()

    async def test_rename_instance_reowns_new_secrets_before_legacy_cleanup(self) -> None:
        saved_instance = _sample_instance()
        saved_instance["metadata"] = {
            "name": "demo-renamed",
            "namespace": "auto-updater",
            "uid": "uid-renamed",
        }
        events: list[tuple[str, str]] = []

        def remember_secret(_: str, body: dict) -> dict:
            events.append(("upsert_secret", body["metadata"]["name"]))
            return body

        def remember_replace(_: str, name: str, body: dict) -> dict:
            events.append(("replace_instance", name))
            return body

        def remember_delete_instance(_: str, name: str) -> None:
            events.append(("delete_instance", name))

        def remember_delete_secret(_: str, name: str) -> None:
            events.append(("delete_secret", name))

        with patch("ui.ui_handlers.get_instance", side_effect=[_sample_instance(), saved_instance]):
            with patch("ui.ui_handlers.read_secret_value", side_effect=_secret_value):
                with patch("ui.ui_forms.read_secret_value", side_effect=_secret_value):
                    with patch("ui.ui_handlers.upsert_secret", side_effect=remember_secret):
                        with patch("ui.ui_handlers.delete_secret", side_effect=remember_delete_secret):
                            with patch("ui.ui_handlers.delete_instance", side_effect=remember_delete_instance):
                                with patch("ui.ui_handlers.replace_or_create_instance", side_effect=remember_replace):
                                    app = _create_app(load_ui_settings())
                                    client = TestClient(TestServer(app))
                                    await client.start_server()
                                    try:
                                        response = await client.post(
                                            "/auto-updater/instances/save",
                                            headers=_auth_headers(),
                                            data={
                                                "original_name": "demo",
                                                "name": "demo-renamed",
                                                "return_path": "/instances/demo?tab=settings",
                                                "enabled": "on",
                                                "steam_app_id": "602960",
                                                "ow_game_id": "3",
                                                "language": "english",
                                                "parser_storage_size": "20Gi",
                                                "runner_storage_size": "10Gi",
                                                "ow_login": "demo-login",
                                                "ow_password": "",
                                                "runner_proxy_type": "socks5",
                                                "runner_proxy_url": "socks5://runner-user:runner-pass@127.0.0.1:3001",
                                                "parser_proxy_pool": "socks5://pool-user:pool-pass@127.0.0.1:3001",
                                                "api_base": "https://api.openworkshop.miskler.ru",
                                                "page_size": "77",
                                                "poll_interval_seconds": "600",
                                                "timeout_seconds": "60",
                                                "http_retries": "3",
                                                "http_retry_backoff": "5.0",
                                                "steam_http_retries": "2",
                                                "steam_http_backoff": "2.0",
                                                "steam_request_delay": "1.0",
                                                "steam_max_pages": "1000",
                                                "steam_start_page": "1",
                                                "steam_max_items": "0",
                                                "steam_delay": "1.0",
                                                "log_level": "INFO",
                                                "max_screenshots": "20",
                                                "public_mode": "0",
                                                "force_required_item_id": "",
                                                "sync_json_patch": "",
                                                "sync_tags": "on",
                                                "prune_tags": "on",
                                                "sync_dependencies": "on",
                                                "prune_dependencies": "on",
                                                "sync_resources": "on",
                                                "prune_resources": "on",
                                                "upload_resource_files": "on",
                                                "scrape_preview_images": "on",
                                                "scrape_required_items": "on",
                                            },
                                            allow_redirects=False,
                                        )
                                        self.assertEqual(response.status, 302)
                                        delete_index = events.index(("delete_instance", "demo"))
                                        for expected_name in managed_secret_names("demo-renamed"):
                                            self.assertIn(("upsert_secret", expected_name), events)
                                            self.assertLess(events.index(("upsert_secret", expected_name)), delete_index)
                                        for expected_name in managed_secret_names("demo"):
                                            self.assertIn(("delete_secret", expected_name), events)
                                            self.assertGreater(events.index(("delete_secret", expected_name)), delete_index)
                                    finally:
                                        await client.close()

    async def test_save_validation_opens_expert_panel_and_shows_summary(self) -> None:
        with patch("ui.ui_handlers.get_instance", return_value=_sample_instance()):
            with patch("ui.ui_handlers.read_secret_value", side_effect=_secret_value):
                with patch("ui.ui_forms.read_secret_value", side_effect=_secret_value):
                    with patch("ui.ui_handlers._load_instance_summary", return_value=_sample_summary()):
                        app = _create_app(load_ui_settings())
                        client = TestClient(TestServer(app))
                        await client.start_server()
                        try:
                            response = await client.post(
                                "/auto-updater/instances/save",
                                headers=_auth_headers(),
                                data={
                                    "original_name": "demo",
                                    "name": "demo",
                                    "return_path": "/instances/demo?tab=settings",
                                    "enabled": "on",
                                    "steam_app_id": "602960",
                                    "ow_game_id": "3",
                                    "language": "english",
                                    "parser_storage_size": "20Gi",
                                    "runner_storage_size": "10Gi",
                                    "ow_login": "demo-login",
                                    "ow_password": "",
                                    "runner_proxy_type": "socks5",
                                    "runner_proxy_url": "socks5://runner-user:runner-pass@127.0.0.1:3001",
                                    "parser_proxy_pool": "socks5://pool-user:pool-pass@127.0.0.1:3001",
                                    "api_base": "https://api.openworkshop.miskler.ru",
                                    "page_size": "77",
                                    "poll_interval_seconds": "600",
                                    "timeout_seconds": "60",
                                    "http_retries": "3",
                                    "http_retry_backoff": "5.0",
                                    "steam_http_retries": "2",
                                    "steam_http_backoff": "2.0",
                                    "steam_request_delay": "1.0",
                                    "steam_max_pages": "3000",
                                    "steam_start_page": "1",
                                    "steam_max_items": "0",
                                    "steam_delay": "1.0",
                                    "log_level": "INFO",
                                    "max_screenshots": "20",
                                    "public_mode": "0",
                                    "force_required_item_id": "",
                                    "sync_json_patch": "{broken",
                                    "sync_tags": "on",
                                    "prune_tags": "on",
                                    "sync_dependencies": "on",
                                    "prune_dependencies": "on",
                                    "sync_resources": "on",
                                    "prune_resources": "on",
                                    "upload_resource_files": "on",
                                    "scrape_preview_images": "on",
                                    "scrape_required_items": "on",
                                },
                            )
                            self.assertEqual(response.status, 400)
                            text = await response.text()
                            self.assertIn("Save failed.", text)
                            self.assertIn("sync_json_patch", text)
                            self.assertIn('data-form-panel="raw"', text)
                        finally:
                            await client.close()

    async def test_delete_instance_keeps_legacy_secret_cleanup_as_fallback(self) -> None:
        events: list[tuple[str, str]] = []

        def remember_delete_instance(_: str, name: str) -> None:
            events.append(("delete_instance", name))

        def remember_delete_secret(_: str, name: str) -> None:
            events.append(("delete_secret", name))

        with patch("ui.ui_handlers.delete_instance", side_effect=remember_delete_instance):
            with patch("ui.ui_handlers.delete_secret", side_effect=remember_delete_secret):
                app = _create_app(load_ui_settings())
                client = TestClient(TestServer(app))
                await client.start_server()
                try:
                    response = await client.post(
                        "/auto-updater/instances/demo/delete",
                        headers=_auth_headers(),
                        data={},
                        allow_redirects=False,
                    )
                    self.assertEqual(response.status, 302)
                    self.assertEqual(events[0], ("delete_instance", "demo"))
                    for expected_name in managed_secret_names("demo"):
                        self.assertIn(("delete_secret", expected_name), events)
                        self.assertGreater(events.index(("delete_secret", expected_name)), 0)
                finally:
                    await client.close()


@unittest.skipUnless(_derive_health is not None, "aiohttp dependency is not installed")
class UIHealthTests(unittest.TestCase):
    def test_derive_health_variants(self) -> None:
        self.assertEqual(
            _derive_health(
                enabled=False,
                phase="Ready",
                last_error="",
                parser_ready=True,
                runner_ready=True,
            ),
            "Disabled",
        )
        self.assertEqual(
            _derive_health(
                enabled=True,
                phase="Ready",
                last_error="",
                parser_ready=True,
                runner_ready=True,
            ),
            "Healthy",
        )
        self.assertEqual(
            _derive_health(
                enabled=True,
                phase="Ready",
                last_error="Connection refused",
                parser_ready=True,
                runner_ready=True,
            ),
            "Error",
        )
        self.assertEqual(
            _derive_health(
                enabled=True,
                phase="Ready",
                last_error="",
                parser_ready=True,
                runner_ready=True,
            ),
            "Healthy",
        )


if __name__ == "__main__":
    unittest.main()
