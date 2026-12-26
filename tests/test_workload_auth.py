import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from kube.workload_auth import ARCHIVE_AUDIENCE, SYNC_AUDIENCE, require_workload
from services.parser_service import _sync
from services.runner_service import _create_app


def _user(account: str, pod: str) -> SimpleNamespace:
    return SimpleNamespace(
        username=f"system:serviceaccount:updater:{account}",
        extra={
            "authentication.kubernetes.io/pod-name": [pod],
            "authentication.kubernetes.io/pod-uid": ["test-uid"],
        },
    )


class WorkloadAuthTests(unittest.TestCase):
    def test_requires_the_target_audience_and_pod_bound_identity(self):
        user = _user("auto-updater-parser", "rimworld-parser-0")
        status = SimpleNamespace(authenticated=True, user=user, audiences=[ARCHIVE_AUDIENCE])
        with patch("kube.workload_auth.get_kube_clients"), patch(
            "kube.workload_auth.client.AuthenticationV1Api"
        ) as api:
            review = api.return_value.create_token_review
            review.return_value.status = status
            arguments = {
                "namespace": "updater",
                "service_account": "auto-updater-parser",
                "audience": ARCHIVE_AUDIENCE,
                "pod_name": "rimworld-parser-0",
            }
            require_workload("Bearer test-token", **arguments)
            self.assertEqual(
                review.call_args.args[0]["spec"],
                {"token": "test-token", "audiences": [ARCHIVE_AUDIENCE]},
            )

            status.audiences = [SYNC_AUDIENCE]
            with self.assertRaises(web.HTTPUnauthorized):
                require_workload("Bearer test-token", **arguments)

            status.audiences = [ARCHIVE_AUDIENCE]
            user.extra = {}
            with self.assertRaises(web.HTTPForbidden):
                require_workload("Bearer test-token", **arguments)

            with self.assertRaises(web.HTTPUnauthorized):
                require_workload("", **arguments)


class WorkloadEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_the_control_panel_can_schedule_sync(self):
        runtime = SimpleNamespace(
            cfg=SimpleNamespace(instance_namespace="updater"), request_sync=Mock()
        )
        request = make_mocked_request(
            "POST",
            "/api/v1/sync",
            headers={"Authorization": "Bearer test-token"},
            app={"runtime": runtime},
        )
        with patch(
            "kube.workload_auth.review_token",
            side_effect=[_user("auto-updater-parser", "rimworld-parser-0"),
                         _user("auto-updater-ui", "updater-ui")],
        ) as review:
            with self.assertRaises(web.HTTPForbidden):
                await _sync(request)
            runtime.request_sync.assert_not_called()
            self.assertEqual((await _sync(request)).status, 200)
            runtime.request_sync.assert_called_once_with()
            review.assert_called_with("Bearer test-token", audience=SYNC_AUDIENCE)

    async def test_archive_routes_only_accept_the_matching_parser(self):
        paths = ("/api/v1/archive", "/api/v1/archive/done")
        archive = AsyncMock(return_value=web.json_response({}))
        cleanup = AsyncMock(return_value=web.json_response({}))
        env = {
            "OW_INSTANCE_NAME": "rimworld",
            "OW_INSTANCE_NAMESPACE": "updater",
            "OW_PARSER_TYPE": "steam-workshop",
        }
        with patch("services.runner_service._archive", archive), patch(
            "services.runner_service._archive_done", cleanup
        ):
            app = _create_app()

        with patch.dict("os.environ", env), patch("kube.workload_auth.review_token") as review:
            review.return_value = _user("auto-updater-parser", "factorio-parser-0")
            async with TestClient(TestServer(app)) as client:
                for path, handler in zip(paths, (archive, cleanup)):
                    result = await client.post(path, headers={"Authorization": "Bearer other"})
                    self.assertEqual(result.status, 403)
                    handler.assert_not_called()

                review.return_value = _user("auto-updater-parser", "rimworld-parser-0")
                for path, handler in zip(paths, (archive, cleanup)):
                    result = await client.post(path, headers={"Authorization": "Bearer matching"})
                    self.assertEqual(result.status, 200)
                    handler.assert_awaited_once()
                    review.assert_called_with("Bearer matching", audience=ARCHIVE_AUDIENCE)
