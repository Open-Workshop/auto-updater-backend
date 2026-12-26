"""Kubernetes identities for calls between updater workloads."""
from pathlib import Path

from aiohttp import web
from kubernetes import client
from kubernetes.client.rest import ApiException

from kube.kube_client import get_kube_clients

SYNC_AUDIENCE = "open-workshop:parser-sync"
ARCHIVE_AUDIENCE = "open-workshop:runner-archive"
TOKEN_DIRECTORY = Path("/var/run/ow/workload-auth")
SYNC_TOKEN = TOKEN_DIRECTORY / "sync"
ARCHIVE_TOKEN = TOKEN_DIRECTORY / "archive"


def authorization_header(token_path: Path) -> dict[str, str]:
    token = token_path.read_text(encoding="utf-8").strip()
    if not token:
        raise OSError("Workload identity token is unavailable")
    return {"Authorization": f"Bearer {token}"}


def review_token(authorization: str, *, audience: str | None = None):
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token or any(char.isspace() for char in token):
        raise web.HTTPUnauthorized()
    spec = {"token": token}
    if audience:
        spec["audiences"] = [audience]
    kube = get_kube_clients()
    status = client.AuthenticationV1Api(kube.api_client).create_token_review(
        {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": spec,
        },
        _request_timeout=5,
    ).status
    if not status or not status.authenticated or not status.user:
        raise web.HTTPUnauthorized()
    if audience and audience not in (status.audiences or []):
        raise web.HTTPUnauthorized()
    return status.user


def require_workload(
    authorization: str,
    *,
    namespace: str,
    service_account: str,
    audience: str,
    pod_name: str | None = None,
) -> None:
    if not namespace:
        raise web.HTTPServiceUnavailable(text="Workload authorization is unavailable")
    try:
        user = review_token(authorization, audience=audience)
    except ApiException as exc:
        raise web.HTTPServiceUnavailable(text="Workload authorization is unavailable") from exc
    if user.username != f"system:serviceaccount:{namespace}:{service_account}":
        raise web.HTTPForbidden()
    extra = user.extra or {}
    names = extra.get("authentication.kubernetes.io/pod-name") or []
    uids = extra.get("authentication.kubernetes.io/pod-uid") or []
    if len(names) != 1 or len(uids) != 1 or not names[0] or not uids[0]:
        raise web.HTTPForbidden()
    if pod_name is not None and names[0] != pod_name:
        raise web.HTTPForbidden()
