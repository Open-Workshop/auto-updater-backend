(() => {
  const root = document.getElementById("toast-root");

  function escapeHtml(value) {
    return String(value ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
  }

  function showToast(message, kind = "info") {
    if (!root) return;
    const toast = document.createElement("section");
    toast.className = `toast ${kind}`;
    const body = document.createElement("div");
    body.className = "toast-body";
    body.textContent = String(message || "");
    const close = document.createElement("button");
    close.type = "button";
    close.className = "toast-close";
    close.setAttribute("aria-label", "Dismiss");
    close.textContent = "x";
    close.addEventListener("click", () => toast.remove());
    toast.appendChild(body);
    toast.appendChild(close);
    root.appendChild(toast);
    window.setTimeout(() => toast.remove(), kind === "error" ? 7000 : 4500);
  }

  async function parseResponse(response) {
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      return response.json();
    }
    return { message: await response.text() };
  }

  function confirmAction(message) {
    const dialog = document.getElementById("confirm-dialog");
    document.getElementById("confirm-message").textContent = message;
    dialog.returnValue = "cancel";
    return new Promise(resolve => {
      dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), { once: true });
      dialog.showModal();
    });
  }

  function bindActionForms(scope = document, onSuccess = null) {
    const forms = Array.from(scope.querySelectorAll("form[data-async='true']"));
    for (const form of forms) {
      if (form.dataset.bound === "true") {
        continue;
      }
      form.dataset.bound = "true";
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const confirmText = form.dataset.confirm || "";
        if (confirmText && !await confirmAction(confirmText)) {
          return;
        }
        const button = form.querySelector("button[type='submit']");
        const previousLabel = button ? button.textContent : "";
        if (button) {
          form.dataset.working = "true";
          button.disabled = true;
          button.textContent = "Working...";
        }
        try {
          const response = await fetch(form.action, {
            method: form.method || "POST",
            headers: { Accept: "application/json" },
            body: new FormData(form),
          });
          const payload = await parseResponse(response);
          if (!response.ok) {
            throw new Error(payload.error || payload.message || `HTTP ${response.status}`);
          }
          showToast(payload.message || "Done", payload.kind || "success");
          if (payload.redirectUrl && payload.redirectUrl !== window.location.pathname + window.location.search) {
            window.location.href = payload.redirectUrl;
            return;
          }
          if (typeof onSuccess === "function") { delete form.dataset.working; await onSuccess(payload); }
          else window.location.reload();
        } catch (error) {
          showToast(error.message || "Action failed", "error");
        } finally {
          delete form.dataset.working;
          if (button) {
            button.disabled = false;
            button.textContent = previousLabel;
          }
        }
      });
    }
  }

  window.autoUpdater = { showToast, bindActionForms, escapeHtml };
  document.addEventListener("DOMContentLoaded", () => {
    bindActionForms();
    const refresh = document.getElementById("workspace-refresh");
    if (!document.getElementById("dashboard-config") && !document.getElementById("logs-config")) {
      refresh.addEventListener("click", async () => {
        const local = document.getElementById("proxy-refresh");
        if (local) local.click();
        else if (!document.querySelector("form[data-dirty='true']") || await confirmAction("Discard unsaved changes and refresh?")) window.location.reload();
      });
    }
    document.addEventListener("input", event => {
      const form = event.target.closest(".settings-form, .proxy-policy-form");
      if (form) form.dataset.dirty = "true";
    });
    document.addEventListener("click", event => {
      document.querySelectorAll("details.action-menu[open]").forEach(menu => { if (!menu.contains(event.target)) menu.open = false; });
      const option = event.target.closest("[data-resource]");
      if (option) {
        document.querySelectorAll("[data-resource]").forEach(button => {
          button.classList.toggle("active", button === option);
          button.setAttribute("aria-selected", String(button === option));
        });
        document.querySelectorAll("[data-resource-panel]").forEach(panel => panel.hidden = panel.dataset.resourcePanel !== option.dataset.resource);
      }
      const copy = event.target.closest("[data-copy-resource]");
      if (copy) navigator.clipboard.writeText(copy.closest("[data-resource-panel]").querySelector("pre").textContent).then(() => showToast("JSON copied", "success"), () => showToast("Could not copy JSON", "error"));
    });
  });
  if (window.__initialToast) {
    showToast(window.__initialToast.message, window.__initialToast.kind || "info");
  }
})();
