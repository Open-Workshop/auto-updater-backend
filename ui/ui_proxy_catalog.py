"""Proxy catalog and policy editor (the catalog itself is stored as a Secret)."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import quote, unquote, urlsplit, urlencode

from aiohttp import web
from core.http_utils import parse_proxy_url
from core.proxy_catalog import ProxyCatalog
from core.proxy_stats import normalize_proxy_endpoint
from core.instance_schema import MirrorInstanceSpecModel, get_parser_contract
from kube.kube_client import list_instances
from ui.ui_common import _escape as e, _url
from ui.ui_http import _action_response, _flash_from_request
from ui.ui_shell import _layout
from ui.ui_assets import render_template
from ui.ui_proxy_stats import _load_proxy_statistics


def _get_catalog(request):
    settings = request.app["settings"]
    return settings, ProxyCatalog(settings.namespace)


def _catalog_context(catalog):
    data, _ = catalog.load()
    instances = []
    for resource in list_instances(catalog.namespace):
        model = MirrorInstanceSpecModel.from_instance_dict(resource)
        contract = get_parser_contract(model.parser_type)
        for workload in contract.workloads:
            if model.parser_type == "factorio" and workload.mode == "runner":
                continue
            instances.append(
                {
                    "instance": resource["metadata"]["name"],
                    "workload": workload.workload_id,
                    "source": model.parser_type,
                    "sourceLabel": contract.label,
                    "workloadLabel": workload.display_label,
                }
            )
    return data, instances


def _proxy_form(settings, name, policy, instances):
    parsed = parse_proxy_url(policy["url"]) if policy else None
    default = policy or {"enabled": True, "limit": 4, "mode": "shared", "grants": []}
    address = (
        f"{f'[{parsed.host}]' if ':' in parsed.host else parsed.host}:{parsed.port}"
        if parsed
        else ""
    )
    grant_rows = "".join(_grant_row(instances, grant) for grant in default["grants"])
    form = render_template(
        "proxy_policy.html",
        name=e(name),
        name_readonly="readonly" if policy else "",
        name_hidden=e(name),
        action=e(_url(settings, "/proxies/save")),
        enabled="checked" if default["enabled"] else "",
        address=e(address),
        username=e(unquote(parsed.username or "") if parsed else ""),
        password_placeholder="Leave empty to keep password" if policy else "Optional",
        limit=e(default["limit"]),
        protocols="".join(
            f'<option value="{scheme}" {"selected" if parsed and parsed.scheme == scheme else ""}>{label}</option>'
            for scheme, label in [
                ("socks5", "SOCKS5"),
                ("socks5h", "SOCKS5 (remote DNS)"),
                ("http", "HTTP"),
                ("https", "HTTPS"),
            ]
        ),
        shared="selected" if default["mode"] == "shared" else "",
        exclusive="selected" if default["mode"] == "exclusive" else "",
        grant_rows=grant_rows,
        new_grant=_grant_row(instances, None),
        cancel=e(_url(settings, "/proxies")),
        save_label="Save changes" if policy else "Create proxy",
        policy_version=e(_policy_version(policy)),
        delete_html=(
            f'<form method="post" action="{e(_url(settings, f"/proxies/{quote(name)}/delete"))}" data-async="true" data-confirm="Delete {e(name)}?"><button class="button warn">Delete proxy</button></form>'
            if policy
            else ""
        ),
        health_url=e(
            _url(
                settings,
                "/proxy-stats/detail?"
                + urlencode({"proxy": normalize_proxy_endpoint(policy["url"])}),
            )
        )
        if policy
        else "",
    )
    return form


def _grant_row(instances, grant):
    grant = grant or {"instance": "", "workload": "", "group": "", "limit": 1}
    pair = (grant["instance"], grant["workload"])
    options = ['<option value="">Select workload</option>']
    found = False
    for item in instances:
        key = item["instance"], item["workload"]
        selected = key == pair
        found |= selected
        value = json.dumps(key, separators=(",", ":"))
        options.append(
            f'<option value="{e(value)}" data-source="{e(item["sourceLabel"])}" {"selected" if selected else ""}>{e(item["instance"])} · {e(item["workloadLabel"])} ({e(item["sourceLabel"])})</option>'
        )
    if pair[0] and not found:
        options.append(
            f'<option selected value="{e(json.dumps(pair))}">{e(pair[0])} / {e(pair[1])} (missing)</option>'
        )
    return f'<tr><td><select name="grant_pair" required>{"".join(options)}</select></td><td><input name="grant_group" value="{e(grant.get("group", ""))}" placeholder="Auto · By scrape source"></td><td><input type="number" min="1" name="grant_limit" value="{e(grant["limit"])}" required></td><td><button class="button warn" type="button" data-remove-grant>Remove</button></td></tr>'


def _policy_version(policy):
    import hashlib

    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()


async def proxies_page(request):
    settings, catalog = _get_catalog(request)
    data, instances = await asyncio.to_thread(_catalog_context, catalog)
    telemetry = await asyncio.to_thread(_load_proxy_statistics, settings)
    stats_by_endpoint = {item["proxyKey"]: item for item in telemetry["proxies"]}
    flash, kind = _flash_from_request(request)
    rows = []
    allocations = []
    sources = {(w["instance"], w["workload"]): w for w in instances}
    for name, policy in sorted(data["proxies"].items()):
        used = [lease for lease in data["leases"].values() if lease["proxy"] == name]
        endpoint = normalize_proxy_endpoint(policy["url"])
        health = _url(settings, "/proxy-stats/detail?" + urlencode({"proxy": endpoint}))
        edit = _url(settings, f"/proxies/{quote(name)}")
        stats = stats_by_endpoint.get(endpoint, {})
        status = stats.get("statusLabel", "Idle") if policy["enabled"] else "Disabled"
        tone = stats.get("statusTone", "muted") if policy["enabled"] else "muted"
        rows.append(
            f'<tr><td><a class="row-link" href="{e(edit)}">{e(name)}</a><div class="cell-subtle">{e(endpoint)}</div></td><td><span class="pill tone-{e(tone)}">{e(status)}</span></td><td>{len(policy["grants"])} allowed</td><td>{len(used)} / {policy["limit"]}<progress value="{len(used)}" max="{policy["limit"]}"></progress></td><td>By source · {e(policy["mode"])}</td><td><div class="row-actions"><a class="button secondary" href="{e(health)}">Health</a><a class="button secondary" href="{e(edit)}">Edit</a></div></td></tr>'
        )
        for grant in policy["grants"]:
            pair = grant["instance"], grant["workload"]
            count = sum(
                (lease["instance"], lease["workload"]) == pair for lease in used
            )
            item = sources.get(pair, {})
            allocations.append(
                f"<tr><td>{e(name)}</td><td>{e(pair[0])}</td><td>{e(item.get('workloadLabel', pair[1]))}</td><td>{count}</td><td>{grant['limit']}</td><td>{e(grant.get('group') or item.get('sourceLabel') or 'Unknown')}</td></tr>"
            )
    new_form = _proxy_form(settings, "", None, instances)
    body = render_template(
        "proxy_catalog.html",
        rows="".join(rows)
        or '<tr><td colspan="6" class="empty-state">No managed proxies yet</td></tr>',
        allocation_rows="".join(allocations)
        or '<tr><td colspan="6" class="empty-state">No workload assignments</td></tr>',
        count=e(len(rows)),
        enabled=e(sum(p["enabled"] for p in data["proxies"].values())),
        slots=e(
            f"{len(data['leases'])} / {sum(p['limit'] for p in data['proxies'].values() if p['enabled'])}"
        ),
        waiting=e(len(data["waiting"])),
        health_url=e(_url(settings, "/proxy-stats")),
        new_form=new_form,
        js=e(_url(settings, "/assets/proxies.js")),
    )
    return web.Response(
        text=_layout(
            settings,
            body,
            page_title="Proxies",
            active="proxies",
            breadcrumb="Workspace / Proxies",
            flash=flash,
            flash_kind=kind,
        ),
        content_type="text/html",
    )


async def proxy_policy_page(request):
    settings, catalog = _get_catalog(request)
    data, instances = await asyncio.to_thread(_catalog_context, catalog)
    name = request.match_info["name"]
    policy = data["proxies"].get(name)
    if not policy:
        raise web.HTTPNotFound(text="Proxy not found")
    flash, kind = _flash_from_request(request)
    body = (
        f'<section class="page-top"><div><h1>{e(name)}</h1><p class="subtitle">Proxy object · Access and concurrency</p></div><div class="page-actions"><a class="button secondary" href="{e(_url(settings, "/proxies"))}">Back to catalog</a></div></section>'
        + _proxy_form(settings, name, policy, instances)
        + f'<script src="{e(_url(settings, "/assets/proxies.js"))}"></script>'
    )
    return web.Response(
        text=_layout(
            settings,
            body,
            page_title=name,
            active="proxies",
            breadcrumb=f"Proxies / {name} / Policy",
            flash=flash,
            flash_kind=kind,
        ),
        content_type="text/html",
    )


async def save_proxy(request):
    settings, catalog = _get_catalog(request)
    form = await request.post()
    name = str(form.get("name", "")).strip()
    original = str(form.get("original_name", ""))
    try:
        data, instances = await asyncio.to_thread(_catalog_context, catalog)
        old = data["proxies"].get(original) if original else None
        if form.get("policy_version") != _policy_version(old) or (
            original and (not old or name != original)
        ):
            raise ValueError("Proxy was modified concurrently. Reload its settings.")
        scheme = str(form["protocol"])
        parsed = parse_proxy_url(f"{scheme}://{form['address']}")
        address = str(form["address"]).strip()
        if parsed.username or parsed.password or urlsplit(f"{scheme}://{address}").path:
            raise ValueError("Enter only host and port")
        user = str(form.get("username", ""))
        password = str(form.get("password", "")) or (
            unquote(parse_proxy_url(old["url"]).password or "") if old else ""
        )
        auth = f"{quote(user, safe='')}:{quote(password, safe='')}@" if user else ""
        pairs = form.getall("grant_pair", [])
        groups = form.getall("grant_group", [])
        limits = form.getall("grant_limit", [])
        if len(pairs) != len(groups) or len(pairs) != len(limits):
            raise ValueError("Invalid workload permissions")
        known = {(item["instance"], item["workload"]) for item in instances}
        grants = []
        for pair, group, limit in zip(pairs, groups, limits):
            instance, workload = json.loads(pair)
            if (instance, workload) not in known:
                raise ValueError("Select an existing workload")
            grants.append(
                {
                    "instance": instance,
                    "workload": workload,
                    "group": str(group).strip(),
                    "limit": int(limit),
                }
            )
        policy = {
            "url": f"{scheme}://{auth}{address}",
            "enabled": form.get("enabled") == "on",
            "limit": int(form["limit"]),
            "mode": str(form["mode"]),
            "grants": grants,
        }
        await asyncio.to_thread(catalog.save, name, policy, expected=old)
    except (ValueError, KeyError) as exc:
        return web.json_response({"message": str(exc), "kind": "error"}, status=400)
    return _action_response(
        request,
        settings,
        message=f"{name} saved",
        redirect_path=f"/proxies/{quote(name)}",
    )


async def delete_proxy(request):
    settings, catalog = _get_catalog(request)
    name = request.match_info["name"]
    try:
        await asyncio.to_thread(catalog.delete, name)
    except ValueError as exc:
        return web.json_response({"message": str(exc), "kind": "error"}, status=409)
    return _action_response(
        request, settings, message=f"{name} deleted", redirect_path="/proxies"
    )
