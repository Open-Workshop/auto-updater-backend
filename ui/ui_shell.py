from __future__ import annotations

from ui.ui_assets import render_template
from ui.ui_common import UISettings, _escape, _json_script, _toast_kind_from_message, _url


def _layout(settings: UISettings, body: str, *, flash: str = "", flash_kind: str = "info", page_title: str = "", active: str = "instances", breadcrumb: str = "Workspace / Instances", instance_urls: dict[str, str] | None = None) -> str:
    initial_toast = ""
    if flash:
        initial_toast = f"""
        <script>
          window.__initialToast = {{
            message: {_json_script(flash)},
            kind: {_json_script(_toast_kind_from_message(flash, flash_kind))}
          }};
        </script>
        """
    title = page_title or settings.title
    links = instance_urls or {}
    def nav(label: str, key: str, href: str, icon: str) -> str:
        return f'<a class="nav-link{" active" if active == key else ""}" href="{_escape(href)}"><span aria-hidden="true">{icon}</span>{label}</a>'

    return render_template(
        "layout.html",
        title=_escape(title),
        body=body,
        initial_toast=initial_toast,
        favicon_ico_href=_escape(_url(settings, "/assets/favicon.ico")),
        favicon_png_href=_escape(_url(settings, "/assets/favicon.png")),
        stylesheet_href=_escape(_url(settings, "/assets/app.css")),
        app_js_href=_escape(_url(settings, "/assets/app.js")),
        dashboard_href=_escape(_url(settings, "/")),
        nav_instances=nav("Instances", "instances", _url(settings, "/"), "▣"),
        nav_proxies=nav("Proxies", "proxies", _url(settings, "/proxies"), "⇄"),
        nav_logs=nav("Logs", "logs", links.get("logs", _url(settings, "/?view=logs")), "›_"),
        nav_resources=nav("Resources", "resources", links.get("resources", _url(settings, "/?view=resources")), "◇"),
        namespace=_escape(settings.namespace),
        live_state="Live · 10s refresh" if active == "logs" or breadcrumb == "Workspace / Instances" else "Kubernetes",
        breadcrumb=_escape(breadcrumb),
    )
