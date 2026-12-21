import unittest
from core.proxy_catalog import (
    reserve,
    proxy_fingerprint,
    validate_policy,
    remember_grants,
)


class ProxyPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "url": "socks5://127.0.0.1:1080",
            "enabled": True,
            "mode": "exclusive",
            "limit": 2,
            "grants": [
                {"instance": "steam-a", "workload": "parser", "limit": 1, "group": ""},
                {
                    "instance": "steam-b",
                    "workload": "steamcmd",
                    "limit": 2,
                    "group": "",
                },
                {
                    "instance": "factorio-a",
                    "workload": "parser",
                    "limit": 1,
                    "group": "",
                },
            ],
        }
        self.data = {"proxies": {"edge": self.policy}, "leases": {}, "waiting": {}}

    def allocate(self, instance, workload, source, token, allowed=None):
        return reserve(
            self.data, instance, workload, source, instance + "-pod", allowed, token
        )

    def test_exclusive_group_uses_source_across_instances_and_workloads(self):
        self.assertIsNotNone(self.allocate("steam-a", "parser", "steam-workshop", "1"))
        self.assertIsNotNone(
            self.allocate("steam-b", "steamcmd", "steam-workshop", "2")
        )
        self.assertIsNone(self.allocate("factorio-a", "parser", "factorio", "3"))
        self.data["leases"].clear()
        self.assertIsNotNone(self.allocate("factorio-a", "parser", "factorio", "3"))
        self.assertIsNone(self.allocate("steam-a", "parser", "steam-workshop", "4"))

    def test_shared_slots_limited_by_grant_and_total(self):
        self.policy["mode"] = "shared"
        self.assertIsNotNone(self.allocate("steam-a", "parser", "steam-workshop", "1"))
        self.assertIsNone(self.allocate("steam-a", "parser", "steam-workshop", "2"))
        self.assertIsNotNone(self.allocate("factorio-a", "parser", "factorio", "3"))
        self.assertIsNone(self.allocate("steam-b", "steamcmd", "steam-workshop", "4"))
        self.assertEqual(len(self.data["leases"]), 2)

    def test_runner_waits_on_unloaded_configuration_and_disabled_proxy(self):
        self.assertIsNone(
            self.allocate("steam-b", "steamcmd", "steam-workshop", "1", {})
        )
        configured = {"edge": proxy_fingerprint(self.policy["url"])}
        self.assertIsNotNone(
            self.allocate("steam-b", "steamcmd", "steam-workshop", "1", configured)
        )
        self.policy["enabled"] = False
        self.assertIsNone(
            self.allocate("steam-b", "steamcmd", "steam-workshop", "2", configured)
        )
        self.assertEqual(
            self.allocate("unknown", "parser", "factorio", "3"), ("", "", None)
        )

    def test_duplicate_grants_are_rejected(self):
        self.policy["grants"].append(self.policy["grants"][0])
        with self.assertRaises(ValueError):
            validate_policy("edge", self.policy)

    def test_retry_reservation_id_is_idempotent(self):
        first = self.allocate("steam-a", "parser", "steam-workshop", "1")
        self.assertEqual(
            first, self.allocate("steam-a", "parser", "steam-workshop", "1")
        )
        self.assertEqual(len(self.data["leases"]), 1)
        with self.assertRaises(ValueError):
            self.allocate("factorio-a", "parser", "factorio", "1")

    def test_revoked_managed_grant_never_uses_legacy_proxy(self):
        remember_grants(self.data, self.policy)
        self.policy["grants"] = []
        self.assertEqual(
            self.allocate("steam-a", "parser", "steam-workshop", "1"), ("", "", "")
        )
        self.assertEqual(
            self.allocate("unknown", "parser", "steam-workshop", "2"), ("", "", None)
        )

    def test_legacy_runner_waits_until_revoked_route_is_removed(self):
        remember_grants(self.data, self.policy)
        self.policy["grants"] = []
        legacy_route = {"__legacy__": ""}
        self.assertIsNone(
            self.allocate("steam-b", "steamcmd", "steam-workshop", "1", legacy_route)
        )
        self.assertEqual(
            self.allocate("unknown", "steamcmd", "steam-workshop", "2", legacy_route),
            ("", "", None),
        )
        self.assertEqual(
            self.allocate("steam-b", "steamcmd", "steam-workshop", "1", {}),
            ("", "", ""),
        )


class DirectRequestLimiterTests(unittest.TestCase):
    def test_platform_limits_are_shared_but_runner_has_own_interval(self):
        from unittest.mock import patch
        from ui.ui_proxy_broker import DirectRequestLimiter

        limiter = DirectRequestLimiter(2, 1, 15)
        with patch("ui.ui_proxy_broker.time.monotonic", return_value=10):
            self.assertTrue(limiter.acquire("steam-workshop", "parser"))
            self.assertFalse(limiter.acquire("steam-workshop", "parser"))
            self.assertTrue(limiter.acquire("factorio", "parser"))
            self.assertTrue(limiter.acquire("steam-workshop", "runner"))
            self.assertFalse(limiter.acquire("steam-workshop", "runner"))
        with patch("ui.ui_proxy_broker.time.monotonic", return_value=12):
            self.assertTrue(limiter.acquire("steam-workshop", "parser"))
            self.assertFalse(limiter.acquire("steam-workshop", "runner"))
