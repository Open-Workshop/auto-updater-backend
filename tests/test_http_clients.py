import base64
import json
import unittest
import tempfile
from pathlib import Path
from unittest.mock import ANY, Mock, patch

import steam.steam_api as steam_api_module
from manifests import Requirement
from ow.ow_api import OWClient
from steam.steam_api import RetryPolicy, SteamClient


class _FakeResponse:
    def __init__(
        self,
        status_code: int,
        *,
        headers: dict[str, str] | None = None,
        text: str = "",
        payload: object | None = None,
    ) -> None:
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text
        self._payload = payload
        self.closed = False

    def close(self) -> None:
        self.closed = True

    def json(self):
        if self._payload is None:
            raise ValueError("no json payload")
        return self._payload

    def raise_for_status(self) -> None:
        return None


class _FakeSession:
    def __init__(self, responses: list[_FakeResponse]) -> None:
        self._responses = list(responses)

    def request(self, method: str, url: str, timeout: int, **kwargs):  # noqa: ANN001
        return self._responses.pop(0)

    def post(self, url: str, timeout: int, **kwargs):  # noqa: ANN001
        return self.request("post", url, timeout=timeout, **kwargs)


class _RecordingSession(_FakeSession):
    def __init__(self, responses: list[_FakeResponse]) -> None:
        super().__init__(responses)
        self.calls: list[tuple[str, str, dict[str, object]]] = []

    def request(self, method: str, url: str, timeout: int, **kwargs):  # noqa: ANN001
        self.calls.append((method, url, dict(kwargs)))
        return super().request(method, url, timeout, **kwargs)


def _fake_token(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"header.{encoded}.signature"


class _InitResponse:
    def __init__(
        self,
        *,
        url: str = "https://api.openworkshop.miskler.ru/uploads",
        headers: dict[str, str] | None = None,
        payload: dict | None = None,
        status_code: int = 200,
    ) -> None:
        self.url = url
        self.headers = headers or {}
        self._payload = payload
        self.status_code = status_code

    def json(self) -> dict:
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class HttpClientTests(unittest.TestCase):
    def test_steam_workshop_listing_supports_current_result_links(self) -> None:
        client = SteamClient()
        page = '<a href="https://steamcommunity.com/sharedfiles/filedetails/?id=123">Cover</a>'
        page += '<a href="https://steamcommunity.com/sharedfiles/filedetails/?id=123">Title</a>'
        page += '<a href="https://steamcommunity.com/sharedfiles/filedetails/?id=456">Another mod</a>'
        with patch.object(client, "request", return_value=_FakeResponse(200, text=page)):
            self.assertEqual(client.fetch_workshop_page_ids_html(1, 1, "english", 5), ["123", "456"])

    def test_steam_client_closes_retry_response_before_retrying(self) -> None:
        client = SteamClient(policy=RetryPolicy(retries=1, backoff=0.0, request_delay=0.0))
        first = _FakeResponse(503)
        second = _FakeResponse(200)

        with patch.object(steam_api_module.requests, "request", side_effect=[first, second]):
            response = client.request("get", "https://example.com/mod", timeout=5)

        self.assertIs(response, second)
        self.assertTrue(first.closed)
        self.assertFalse(second.closed)

    def test_new_tag_names_are_shared_and_move_preserves_translations(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5)
        response = Mock(status_code=201)
        response.json.return_value = {"id": 42}
        with patch.object(client, "request", return_value=response) as request:
            self.assertEqual(client.add_tag_group("Version", game_id=2), 42)
            self.assertEqual(request.call_args.kwargs["json"]["language"], "all")
            self.assertEqual(client.add_tag("1.6", game_id=2, group_id=42), 42)
            self.assertEqual(request.call_args.kwargs["json"]["language"], "all")
            client.patch_tag(42, group_id=1)
            self.assertEqual(request.call_args.kwargs["json"], {"group_id": 1})

    def test_ow_client_closes_retry_response_before_retrying(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=1, retry_backoff=0.0)
        first = _FakeResponse(503)
        second = _FakeResponse(200)
        client.session = _FakeSession([first, second])

        response = client.request("get", "/mods")

        self.assertIs(response, second)
        self.assertTrue(first.closed)
        self.assertFalse(second.closed)

    def test_ow_client_closes_unauthorized_response_before_reauth(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        unauthorized = _FakeResponse(401)
        success = _FakeResponse(200)
        client.session = _FakeSession([unauthorized, success])
        client.login = Mock()

        response = client.request("get", "/mods")

        self.assertIs(response, success)
        self.assertTrue(unauthorized.closed)
        client.login.assert_called_once()

    def test_ow_client_login_accepts_created_session(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        client.session = _FakeSession([_FakeResponse(201, payload={"user_id": 25})])

        client.login()

        self.assertEqual(client.user_id, 25)

    def test_ow_client_login_rejects_non_success_statuses(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        client.session = _FakeSession([_FakeResponse(400, text="bad request")])

        with self.assertRaisesRegex(RuntimeError, r"Login failed: 400 bad request"):
            client.login()

    def test_ow_client_login_requires_authenticated_user_id(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5)
        client.session = _FakeSession([_FakeResponse(201, payload={})])

        with self.assertRaisesRegex(RuntimeError, "valid user_id"):
            client.login()
        self.assertIsNone(client.user_id)

    def test_ow_client_finds_mod_by_source_using_manager_filters(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        client.session = _RecordingSession(
            [
                _FakeResponse(
                    200,
                    payload={
                        "items": [
                            {
                                "id": 17,
                                "source_id": 294100,
                                "updated_at": "2026-04-29T12:00:00",
                            }
                        ],
                        "pagination": {"total": 1},
                    },
                )
            ]
        )

        mod_id = client.find_mod_by_source("steam", 294100)

        self.assertEqual(mod_id, 17)
        method, url, kwargs = client.session.calls[0]
        self.assertEqual(method, "get")
        self.assertEqual(url, "https://example.com/mods")
        self.assertEqual(kwargs["params"]["sources"], ["steam"])
        self.assertEqual(kwargs["params"]["source_ids"], [294100])
        self.assertEqual(kwargs["params"]["include"], ["dates", "authors"])

    def test_ow_client_add_mod_uses_manager_create_and_upload_contract(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        client.session = _RecordingSession(
            [
                _FakeResponse(201, payload={"id": 101}),
                _FakeResponse(201, payload={"id": 301}),
                _FakeResponse(
                    201,
                    payload={
                        "id": "job-1", "build_id": 401,
                        "transfer_url": "https://storage.example.com/transfer/upload?token=t",
                        "ws_url": "https://storage.example.com/transfer/ws/job-1?token=t",
                    },
                ),
                _FakeResponse(200),
            ]
        )
        client._upload_file_to_storage = Mock(return_value=_FakeResponse(200))  # type: ignore[method-assign]

        mod_id = client.add_mod(
            "Example",
            "Short",
            "Long",
            "steam",
            294100,
            123,
            0,
            False,
            "archive.zip",
            git_url="https://github.com/example/mod",
        )

        self.assertEqual(mod_id, 101)
        self.assertEqual(len(client.session.calls), 4)
        create_method, create_url, create_kwargs = client.session.calls[0]
        upload_method, upload_url, upload_kwargs = client.session.calls[2]
        self.assertEqual(client.session.calls[1][1], "https://example.com/mods/101/versions")
        self.assertEqual(client.session.calls[3][1], "https://example.com/mods/101/builds/401/publish")
        self.assertEqual(upload_kwargs["json"]["version_id"], 301)
        self.assertEqual(upload_kwargs["json"]["filename"], "archive.zip")
        self.assertTrue(upload_kwargs["json"]["request_id"])
        self.assertEqual((create_method, create_url), ("post", "https://example.com/mods"))
        self.assertEqual(create_kwargs["json"]["game_id"], 123)
        self.assertEqual(create_kwargs["json"]["name"], "Example")
        self.assertEqual(create_kwargs["json"]["without_author"], False)
        self.assertEqual(create_kwargs["json"]["git_url"], "https://github.com/example/mod")
        self.assertEqual((upload_method, upload_url), ("post", "https://example.com/uploads"))
        self.assertEqual(upload_kwargs["json"]["kind"], "mod_archive")
        self.assertEqual(upload_kwargs["json"]["owner_type"], "mod")
        self.assertEqual(upload_kwargs["json"]["owner_id"], 101)
        self.assertEqual(upload_kwargs["json"]["mode"], "create")

    def test_mirror_version_rollover_and_guard_against_draft_or_stale_rename(self):
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        build = {"id": 42, "version_id": 45, "status": "published"}
        release = {"name": "1.0", "builds": [build], "status": "published"}
        def response(**updates):
            return _FakeResponse(200, payload={"items": [dict(release, **updates), {"name": "0.9"}]})
        client.session = _RecordingSession([
            response(), response(), response(), response(status="withdrawn"), response(),
            response(name="Без номера"), _FakeResponse(200, payload=dict(release, name="Без номера")),
            _FakeResponse(200), response(name="Без номера"),
            _FakeResponse(200, payload=dict(release, name="Без номера", builds=[dict(build, id=43)])),
            response(), _FakeResponse(200, payload=dict(release, builds=[dict(build, file_replaced_at="2026-01-02")])),
        ])
        self.assertEqual(client._mirror_build(7, "1.0"), build)
        self.assertIsNone(client._mirror_build(7, "1.1"))
        with self.assertRaises(RuntimeError):
            client._mirror_build(7, "")
        with self.assertRaises(RuntimeError):
            client._mirror_build(7, "1.1")
        self.assertFalse(client.name_existing_release(7, 41, "1.0"))
        self.assertTrue(client.name_existing_release(7, 42, "1.0"))
        self.assertFalse(client.name_existing_release(7, 42, "1.0"))
        self.assertFalse(client.name_existing_release(7, 42, "1.0", file_replaced_at="2026-01-01"))
        writes = [c for c in client.session.calls if c[0] != "get"]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][1], "https://example.com/mods/7/versions/45")
        self.assertEqual(writes[0][2]["json"], {"name": "1.0"})

    def test_version_bounds_are_ids_from_full_pagination_not_strings(self):
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        rule = {"id": 9, "target_mod_id": 20, "kind": "required", "target_load_order": "before",
                "order_strength": "required"}
        build = {"id": 42, "status": "published", "relations": [rule], "edit_revision": 5}
        def page(key, name, more=False):
            return _FakeResponse(200, payload={"items": [{"id": key, "name": name}],
                                               "pagination": {"has_next": more, "next": key}})
        client.session = _RecordingSession([
            _FakeResponse(200, payload={"items": [{"builds": [build]}]}),
            page(7, "1.10", True), page(77, "1.2"), page(55, "3.0"),
            page(21, "2", True), page(22, "2"), _FakeResponse(200, payload={"revision": 6})
        ])
        client.sync_build_relations(7, {
            20: Requirement("A", "required", ">=", "1.2", "before", "required"),
            30: Requirement("B", "optional", "=", "3.0"),
            40: Requirement("C", "required", "<", "2"),
        }, conflicts=False, prune=True)
        self.assertEqual(client.session.calls[2][2]["params"]["before_id"], 7)
        self.assertEqual(client.session.calls[-1][2]["json"], {"revision": 5, "relations": {
            "update": [{"id": 9, "lower_version_id": 77, "lower_inclusive": True}],
            "add": [
                {"target_mod_id": 30, "kind": "optional", "lower_version_id": 55, "lower_inclusive": True,
                 "upper_version_id": 55, "upper_inclusive": True},
                {"target_mod_id": 40, "kind": "required"},
            ]
        }})

    def test_build_tag_delta_keeps_author_tags(self):
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        build = {"id": 42, "status": "published", "tag_ids": [11, 12, 31], "edit_revision": 5}
        client.session = _RecordingSession([
            _FakeResponse(200, payload={"items": [{"builds": [build]}]}),
            _FakeResponse(200),
        ])
        client.sync_build_tags(7, [12, 13], {11, 12, 13})
        method, url, kwargs = client.session.calls[-1]
        self.assertEqual((method, url), ("patch", "https://example.com/mods/7/builds/42"))
        self.assertEqual(kwargs["json"], {"revision": 5, "tag_ids": {"add": [13], "remove": [11]}})

    def test_build_relations_send_only_changes_and_chain_revisions(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        rules = [
            {"id": 1, "target_mod_id": 10, "kind": "required"},
            {"id": 2, "target_mod_id": 11, "kind": "required"},
            {"id": 3, "target_mod_id": 12, "kind": "optional"},
            {"id": 4, "target_mod_id": 13, "kind": "required", "lower_version_id": 53},
            {"id": 5, "target_mod_id": 14, "kind": "conflict"},
            {"warning": "PRIVATE_TARGET"},
        ]
        build = {"id": 42, "status": "published", "relations": rules, "edit_revision": 5}
        client.session = _RecordingSession([
            _FakeResponse(200, payload={"items": [{"builds": [build]}]}),
            _FakeResponse(200, payload={"revision": 6}),
            _FakeResponse(200, payload={"revision": 7}),
        ])
        desired = {10: "required", 11: "optional", **dict.fromkeys(range(100, 355), "required")}
        client.sync_build_relations(7, desired, conflicts=False, prune=True)
        a, b = client.session.calls[1:]
        self.assertEqual(a[:2], ("patch", "https://example.com/mods/7/builds/42"))
        self.assertEqual(a[2]["json"]["revision"], 5)
        changes = a[2]["json"]["relations"]
        self.assertEqual(changes["update"], [{"id": 2, "kind": "optional"}])
        self.assertEqual(changes["remove"], [3])
        self.assertEqual(len(changes["add"]), 254)
        self.assertEqual(b[2]["json"], {"revision": 6, "relations": {
            "add": [{"target_mod_id": 354, "kind": "required"}],
        }})

    def test_mirror_skips_custom_conflicts_and_rejects_multiple_builds(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        build = {"id": 42, "status": "published", "edit_revision": 7, "relations": [
            {"id": 3, "kind": "unstable", "target_mod_id": 15},
        ]}
        client.session = _RecordingSession([
            _FakeResponse(200, payload={"items": [{"builds": [build]}]}),
            _FakeResponse(200, payload={"items": [{"builds": [build, build]}]}),
        ])
        client.sync_build_relations(7, {15: "conflict"}, conflicts=True, prune=True)
        with self.assertRaises(RuntimeError):
            client.sync_build_relations(7, {}, conflicts=True, prune=True)
        self.assertEqual(len(client.session.calls), 2)

    def test_ow_client_upsert_mod_with_existing_id_uses_edit_path(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        client.user_id = 25
        client.session = _RecordingSession(
            [
                _FakeResponse(200, payload={"authors": {"25": {"owner": False}}}),
                _FakeResponse(200, payload={"id": 17}),
                _FakeResponse(200, payload={"items": [{"builds": [{"id": 99, "status": "published"}]}]}),
                _FakeResponse(
                    201,
                    payload={
                        "id": "job-3", "build_id": 99,
                        "transfer_url": "https://storage.example.com/transfer/upload?token=t",
                        "ws_url": "https://storage.example.com/transfer/ws/job-3?token=t",
                    },
                ),
            ]
        )
        client._upload_file_to_storage = Mock(return_value=_FakeResponse(200))  # type: ignore[method-assign]

        mod_id, created = client.upsert_mod_with_file(
            "Example",
            "Short",
            "Long",
            "steam",
            294100,
            123,
            0,
            False,
            "archive.zip",
            existing_id=17,
            git_url="https://github.com/example/mod",
        )

        self.assertEqual(mod_id, 17)
        self.assertFalse(created)
        self.assertEqual(len(client.session.calls), 4)
        self.assertEqual(client.session.calls[0][:2], ("get", "https://example.com/mods/17"))
        patch_method, patch_url, patch_kwargs = client.session.calls[1]
        upload_method, upload_url, upload_kwargs = client.session.calls[3]
        self.assertEqual(upload_kwargs["json"]["build_id"], 99)
        self.assertEqual((patch_method, patch_url), ("patch", "https://example.com/mods/17"))
        self.assertEqual(patch_kwargs["json"]["game_id"], 123)
        self.assertEqual(patch_kwargs["json"]["name"], "Example")
        self.assertEqual(patch_kwargs["json"]["git_url"], "https://github.com/example/mod")
        self.assertNotIn("source_id", patch_kwargs["json"])
        self.assertEqual((upload_method, upload_url), ("post", "https://example.com/uploads"))
        self.assertEqual(upload_kwargs["json"]["mode"], "replace")

    def test_ow_client_add_resource_file_uses_manager_upload_contract(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        client.session = _RecordingSession(
            [
                _FakeResponse(
                    201,
                    payload={
                        "id": "job-2",
                        "transfer_url": "https://storage.example.com/transfer/upload?token=t",
                        "ws_url": "https://storage.example.com/transfer/ws/job-2?token=t",
                    },
                )
            ]
        )
        client._upload_file_to_storage = Mock(return_value=_FakeResponse(200))  # type: ignore[method-assign]

        result = client.add_resource_file("mods", 123, "logo", "logo.webp")

        self.assertTrue(result)
        self.assertEqual(len(client.session.calls), 1)
        method, url, kwargs = client.session.calls[0]
        self.assertEqual((method, url), ("post", "https://example.com/uploads"))
        self.assertEqual(kwargs["json"]["kind"], "resource_image")
        self.assertEqual(kwargs["json"]["owner_type"], "resource")
        self.assertEqual(kwargs["json"]["resource_owner_type"], "mods")
        self.assertEqual(kwargs["json"]["resource_owner_id"], 123)
        self.assertEqual(kwargs["json"]["resource_type"], "logo")
        self.assertEqual(kwargs["json"]["mode"], "create")

    def test_transfer_from_init_uses_explicit_ws_url(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        response = _InitResponse(
            payload={
                "transfer_url": "https://storage.openworkshop.miskler.ru/transfer/upload?token=abc",
                "ws_url": "https://storage.openworkshop.miskler.ru/transfer/ws/42?token=abc",
            }
        )

        transfer = client._transfer_from_init(response)

        self.assertIsNotNone(transfer)
        self.assertEqual(
            transfer.transfer_url,
            "https://storage.openworkshop.miskler.ru/transfer/upload?token=abc",
        )
        self.assertEqual(
            transfer.ws_url,
            "wss://storage.openworkshop.miskler.ru/transfer/ws/42?token=abc",
        )

    def test_transfer_from_init_prefers_payload_transfer_url_over_location(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        response = _InitResponse(
            headers={"Location": "/uploads/job-1"},
            payload={
                "transfer_url": "https://storage.openworkshop.miskler.ru/transfer/upload?token=abc&job_id=job-1",
                "ws_url": "https://storage.openworkshop.miskler.ru/transfer/ws/job-1?token=abc",
            },
            status_code=201,
        )

        transfer = client._transfer_from_init(response)

        self.assertIsNotNone(transfer)
        self.assertEqual(
            transfer.transfer_url,
            "https://storage.openworkshop.miskler.ru/transfer/upload?token=abc&job_id=job-1",
        )
        self.assertEqual(
            transfer.ws_url,
            "wss://storage.openworkshop.miskler.ru/transfer/ws/job-1?token=abc",
        )

    def test_transfer_from_init_derives_ws_url_from_token_job_id(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        token = _fake_token({"job_id": 123})
        response = _InitResponse(
            headers={
                "Location": f"https://storage.openworkshop.miskler.ru/transfer/upload?token={token}"
            },
            status_code=307,
        )

        transfer = client._transfer_from_init(response)

        self.assertIsNotNone(transfer)
        self.assertEqual(
            transfer.ws_url,
            f"wss://storage.openworkshop.miskler.ru/transfer/ws/123?token={token}",
        )

    def test_storage_upload_waits_for_admission_and_manager_completion(self) -> None:
        import requests
        client = OWClient("https://example.com", "demo", "secret", timeout=5)
        def response(code, payload):
            result = requests.Response()
            result.status_code = code
            result._content = json.dumps(payload).encode()
            result._content_consumed = True
            return result
        token = _fake_token({"job_id": "job-1", "exp": 9999999999})
        transfer = "https://storage.example.com/transfer/upload?token=" + token
        init = _InitResponse(payload={"id": "job-1", "transfer_url": transfer})
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "mod.zip"
            file.write_bytes(b"archive")
            with patch.object(client, "request", side_effect=[
                response(200, {"status": "created"}),
                response(200, {"status": "created"}),
                response(200, {"status": "created"}),
                response(200, {"status": "completed"}),
            ]), patch("ow.ow_api.requests.post", side_effect=[
                response(200, {"status": "waiting", "retry_interval_ms": 1000}),
                response(200, {"status": "ready", "retry_interval_ms": 1000}),
                response(202, {"status": "queued"}),
            ]) as post, patch("ow.ow_api.time.sleep"):
                result = client._upload_file_to_storage(init, file)
        self.assertEqual(result.status_code, 200)
        self.assertEqual([call.args[0].split("?")[0] for call in post.call_args_list], [
            "https://storage.example.com/transfer/prepare",
            "https://storage.example.com/transfer/prepare",
            "https://storage.example.com/transfer/upload",
        ])

    def test_storage_deadline_logs_job_and_last_transfer_stage(self) -> None:
        import requests

        def response(code, payload):
            result = requests.Response()
            result.status_code = code
            result._content = json.dumps(payload).encode()
            result._content_consumed = True
            return result

        job_id = "779e26d4-0dd8-410c-8a50-bd6d6706ca0e"
        token = _fake_token({"job_id": job_id, "exp": 9999999999})
        init = _InitResponse(payload={
            "id": job_id,
            "transfer_url": "https://storage.example.com/transfer/upload?token=" + token,
        })
        client = OWClient("https://example.com", "demo", "secret", timeout=5)

        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "mod.zip"
            file.write_bytes(b"archive")
            for admission, stage, sleeps_to_deadline in (
                ("waiting", "storage_admission", 1),
                ("ready", "manager_confirmation", 2),
            ):
                with self.subTest(stage=stage):
                    elapsed = 0

                    def sleep(_seconds):
                        nonlocal elapsed
                        elapsed += 7200 // sleeps_to_deadline

                    with (
                        patch.object(client, "request", return_value=response(200, {"status": "created"})),
                        patch("ow.ow_api.requests.post", side_effect=[
                            response(200, {"status": admission}),
                            response(202, {"status": "queued"}),
                        ]),
                        patch("ow.ow_api.time.monotonic", side_effect=lambda: elapsed),
                        patch("ow.ow_api.time.sleep", side_effect=sleep),
                        self.assertLogs(level="WARNING") as logs,
                    ):
                        result = client._upload_file_to_storage(init, file)

                    self.assertEqual(result.status_code, 504)
                    self.assertEqual(len(logs.records), 1)
                    record = logs.records[0]
                    self.assertEqual(record.__dict__["ow.storage.job.id"], job_id)
                    self.assertEqual(record.__dict__["ow.storage.transfer.stage"], stage)
                    self.assertIn(f"job_id={job_id} stage={stage}", record.getMessage())
                    self.assertIn("last_http_status=200 manager_status=created", record.getMessage())
                    upload_status = 202 if admission == "ready" else None
                    self.assertIn(
                        f"admission_status={admission} upload_http_status={upload_status} "
                        "size_bytes=7 elapsed_seconds=7200",
                        record.getMessage(),
                    )
                    self.assertNotIn(token, record.getMessage())

    def test_storage_progress_update_uses_repack_percent_field(self) -> None:
        progress = OWClient._storage_progress_update(
            {
                "event": "progress",
                "stage": "repacking",
                "bytes": 1048576,
                "total": 2097152,
                "percent": 37,
            }
        )

        self.assertEqual(progress.stage, "repacking")
        self.assertEqual(progress.percent, 37)
        self.assertEqual(progress.sent_bytes, 1048576)
        self.assertEqual(progress.total_bytes, 2097152)
        self.assertTrue(progress.explicit_percent)

    def test_storage_progress_update_falls_back_to_bytes_ratio(self) -> None:
        progress = OWClient._storage_progress_update(
            {
                "event": "progress",
                "stage": "uploading",
                "bytes": 50,
                "total": 200,
            }
        )

        self.assertEqual(progress.stage, "uploading")
        self.assertEqual(progress.percent, 25)
        self.assertEqual(progress.sent_bytes, 50)
        self.assertEqual(progress.total_bytes, 200)
        self.assertFalse(progress.explicit_percent)

    def test_ow_client_upsert_mod_with_file_recovers_from_source_conflict(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0, retry_backoff=0.0)
        client.find_mod_by_source = Mock(return_value=None)  # type: ignore[method-assign]
        client.add_mod = Mock(  # type: ignore[method-assign]
            side_effect=RuntimeError(
                'Failed to add mod: 409 {"code":"MOD_SOURCE_ALREADY_EXISTS"}'
            )
        )
        client._find_mod_by_source_with_wait = Mock(return_value=17)  # type: ignore[method-assign]
        client.edit_mod = Mock(return_value=True)  # type: ignore[method-assign]

        mod_id, created = client.upsert_mod_with_file(
            "Example",
            "Short",
            "Long",
            "steam",
            294100,
            123,
            0,
            False,
            "archive.zip",
        )

        self.assertEqual(mod_id, 17)
        self.assertFalse(created)
        client.edit_mod.assert_called_once_with(
            17,
            "Example",
            "Short",
            "Long",
            "steam",
            294100,
            123,
            0,
            "archive.zip",
            set_source=False,
            git_url=ANY,
            version_name="",
        )

    def test_ow_client_skips_a_foreign_mod_after_source_conflict(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0)
        client.user_id = 25
        client.session = _RecordingSession([
            _FakeResponse(200, payload={"items": []}),
            _FakeResponse(200, payload={"items": []}),
            _FakeResponse(409, text='{"code":"MOD_SOURCE_ALREADY_EXISTS"}'),
            _FakeResponse(200, payload={
                "items": [{"id": 17, "source_id": "294100"}],
                "pagination": {"total": 1},
            }),
            _FakeResponse(200, payload={"authors": {"31": {"owner": True}}}),
        ])

        result = client.upsert_mod_with_file(
            "Example", "Short", "Long", "steam", 294100, 123, 0, False, "archive.zip",
        )

        self.assertIsNone(result)
        self.assertEqual([call[:2] for call in client.session.calls if call[0] != "get"], [
            ("post", "https://example.com/mods"),
        ])

    def test_ow_client_finds_hidden_mods_authored_by_bot(self) -> None:
        client = OWClient("https://example.com", "demo", "secret", timeout=5, retries=0)
        client.user_id = 25
        client.session = _RecordingSession([
            _FakeResponse(200, payload={
                "items": [{"id": 17, "source_id": "public", "authors": {"31": {"owner": True}}}],
                "pagination": {"total": 1},
            }),
            _FakeResponse(200, payload={
                "items": [{"id": 18, "source_id": "hidden", "authors": {"25": {"owner": False}}}],
                "pagination": {"total": 1},
            }),
        ])

        mods = client.get_mods_by_source_ids("factorio", ["public", "hidden"])

        self.assertEqual([client.is_mod_author(mod) for mod in mods], [False, True])
        params = client.session.calls[1][2]["params"]
        self.assertEqual(params["source_ids"], ["hidden"])
        self.assertEqual(params["author_id"], 25)
        self.assertTrue(params["show_not_public"])


if __name__ == "__main__":
    unittest.main()
