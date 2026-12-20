"""Import existing per-instance proxy URLs into the managed catalog.

Run against the explicitly selected Kubernetes namespace; existing secrets
are preserved for rollback, and imports can be repeated safely.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.instance_schema import MirrorInstanceSpecModel, get_parser_contract
from core.proxy_catalog import ProxyCatalog, proxy_address, remember_grants
from core.http_utils import clean_proxy_list
from core.config import parse_list
from kube.kube_client import list_instances, read_secret_value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    catalog = ProxyCatalog(args.namespace)
    imported = {}
    for item in list_instances(args.namespace):
        model = MirrorInstanceSpecModel.from_instance_dict(item)
        contract = get_parser_contract(model.parser_type)
        for mode, key, secret_key in [
            ("parser", "parserProxyPoolSecretRef", "proxyPool"),
            ("runner", "runnerProxySecretRef", "proxyUrl"),
        ]:
            workload = contract.workload_for_mode(mode)
            ref = model.parser_secret_refs.get(key)
            if (
                not workload
                or not ref
                or (model.parser_type == "factorio" and mode == "runner")
            ):
                continue
            raw = read_secret_value(args.namespace, ref, secret_key)
            for url in clean_proxy_list(parse_list(raw)):
                endpoint = proxy_address(url)
                if not endpoint:
                    raise ValueError(
                        f"Invalid legacy proxy for {item['metadata']['name']}"
                    )
                entry = imported.setdefault(
                    endpoint,
                    {
                        "url": url,
                        "enabled": True,
                        "mode": "exclusive",
                        "limit": 1,
                        "grants": [],
                    },
                )
                if entry["url"] != url:
                    raise ValueError(
                        f"Conflicting credentials for {endpoint}; merge manually"
                    )
                grant = {
                    "instance": item["metadata"]["name"],
                    "workload": workload.workload_id,
                    "group": "",
                    "limit": 1,
                }
                if grant not in entry["grants"]:
                    entry["grants"].append(grant)

    def merge(data):
        for endpoint, policy in imported.items():
            existing = next(
                (
                    k
                    for k, v in data["proxies"].items()
                    if proxy_address(v["url"]) == endpoint
                ),
                None,
            )
            if existing:
                current = data["proxies"][existing]
                if current["url"] != policy["url"]:
                    raise ValueError(f"Conflicting credentials for {endpoint}")
                if not set(
                    (g["instance"], g["workload"]) for g in policy["grants"]
                ).issubset({(g["instance"], g["workload"]) for g in current["grants"]}):
                    raise ValueError(
                        f"{existing} already has a managed policy; add missing permissions explicitly"
                    )
                continue
            name = "legacy-" + hashlib.sha256(endpoint.encode()).hexdigest()[:12]
            data["proxies"][name] = policy
            remember_grants(data, policy)

    print(
        f"{len(imported)} unique endpoints found; legacy imports default to one slot and automatic exclusive source groups"
    )
    if args.apply:
        catalog.update(merge)
        print("Catalog saved")
    else:
        data, _ = catalog.load()
        merge(data)
        print("Dry run. Add --apply to import.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
