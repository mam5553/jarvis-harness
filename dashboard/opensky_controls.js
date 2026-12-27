const BRIDGE_LABELS = {
  disabled: "Disabled",
  unavailable: "Unavailable",
  connected: "Connected",
  staged: "Staged",
  approval_required: "Approval-Required"
};

const TOOL_ACCESS_MODE_LABELS = {
  read_only: "read-only",
  approval_required: "approval-required"
};

function bridgeStatusText(bridge) {
  if (!bridge || typeof bridge.state !== "string") return "Opensky: status unknown";
  const label = BRIDGE_LABELS[bridge.state] || "Unknown";
  const counts = [];
  if (bridge.staged_count) counts.push(`${bridge.staged_count} staged`);
  if (bridge.answer_count) {
    counts.push(`${bridge.answer_count} answer${bridge.answer_count === 1 ? "" : "s"} ready`);
  }
  return counts.length ? `Opensky: ${label} (${counts.join(", ")})` : `Opensky: ${label}`;
}

function toolAccessText(toolAccess) {
  if (!Array.isArray(toolAccess) || !toolAccess.length) return "";
  return toolAccess
    .map(item => `${item.label}: ${TOOL_ACCESS_MODE_LABELS[item.mode] || item.mode}`)
    .join(" · ");
}

export function createOpenskyControls(elements, csrf, fetcher) {
  const {
    status, toggle, panel, providersBox, variantsBox, providerButtons, variantButtons,
    back, selection, desktopToggle, toolAccess
  } = elements;
  let enabled;
  let provider = null;
  let variant = null;
  let view = "providers";
  let browsing = false;
  let busy = false;
  let desktopEnabled;
  let catalog = {};
  let variants = variantButtons;

  // Render variant buttons from the server-validated catalog so the page never
  // hardcodes model IDs. Falls back to any static buttons when the DOM cannot
  // create elements (for example in unit-test fakes).
  function syncVariants() {
    if (
      typeof document === "undefined" ||
      typeof document.createElement !== "function" ||
      typeof variantsBox.replaceChildren !== "function"
    ) return;
    const built = [];
    for (const [providerId, info] of Object.entries(catalog)) {
      const items = info && Array.isArray(info.variants) ? info.variants : [];
      for (const item of items) {
        if (!item || typeof item.id !== "string") continue;
        const node = document.createElement("button");
        node.type = "button";
        node.dataset.provider = providerId;
        node.dataset.variant = item.id;
        node.setAttribute("role", "option");
        node.textContent = typeof item.label === "string" ? item.label : item.id;
        node.addEventListener("click", () => selectVariant(item.id));
        built.push(node);
      }
    }
    variantsBox.replaceChildren(...built);
    variants = built;
  }

  async function request(path, options = {}) {
    const response = await fetcher(path, {
      credentials: "same-origin", cache: "no-store", redirect: "error", ...options
    });
    if (!response.ok) throw new Error("Request failed");
    return response.json();
  }

  function render() {
    providersBox.hidden = view !== "providers";
    variantsBox.hidden = view !== "variants";
    back.hidden = view !== "variants";
    providerButtons.forEach(node => {
      node.setAttribute("aria-selected", String(node.dataset.provider === provider));
      const info = catalog[node.dataset.provider];
      if (info) node.textContent = `${info.label} (${info.vision ? "Vision" : "Text only"})`;
    });
    variants.forEach(node => {
      node.hidden = node.dataset.provider !== provider;
      node.setAttribute("aria-selected", String(node.dataset.variant === variant));
    });
    selection.textContent = provider && variant ? `Selected: ${provider} / ${variant}` : "";
  }

  function show(data) {
    if (typeof data.enabled !== "boolean") throw new Error("Invalid Opensky status");
    catalog = data.providers || {};
    syncVariants();
    enabled = data.enabled;
    if (!enabled) browsing = false;
    if (!browsing) {
      provider = data.provider;
      variant = data.variant;
    }
    status.textContent = bridgeStatusText(data.bridge);
    toggle.textContent = enabled ? "Disable Opensky" : "Enable Opensky";
    toggle.setAttribute("aria-pressed", String(enabled));
    toggle.disabled = false;
    panel.hidden = !enabled;
    if (toolAccess) toolAccess.textContent = toolAccessText(data.tool_access);
    render();
  }

  async function refresh() {
    try {
      show(await request("/api/opensky/status"));
      if (desktopToggle) {
        const data = await request("/api/desktop/status");
        desktopEnabled = data.enabled;
        desktopToggle.textContent = desktopEnabled ? "Disable desktop control" : "Enable desktop control";
        desktopToggle.disabled = typeof desktopEnabled !== "boolean";
      }
    } catch {
      status.textContent = "Opensky unavailable";
      toggle.disabled = true;
      panel.hidden = true;
      if (desktopToggle) desktopToggle.disabled = true;
    }
  }

  async function toggleOpensky() {
    if (busy || toggle.disabled || typeof enabled !== "boolean") return;
    busy = true;
    toggle.disabled = true;
    try {
      show(await request(enabled ? "/api/opensky/off" : "/api/opensky/on", {
        method: "POST", headers: {"X-CSRF-Token": csrf}
      }));
    } catch {
      await refresh();
      status.textContent += " — change failed";
    } finally {
      busy = false;
    }
  }

  function selectProvider(id) {
    provider = id;
    view = "variants";
    browsing = true;
    render();
  }

  function showProviders() {
    view = "providers";
    browsing = false;
    render();
  }

  async function selectVariant(id) {
    if (busy || !provider) return;
    busy = true;
    try {
      const saved = await request("/api/opensky/select", {
        method: "POST",
        headers: {"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        body: JSON.stringify({provider, variant: id})
      });
      browsing = false;
      show(saved);
    } catch {
      browsing = false;
      await refresh();
    } finally {
      busy = false;
    }
  }

  desktopToggle?.addEventListener("click", async () => {
    desktopToggle.disabled = true;
    try {
      await request(desktopEnabled ? "/api/desktop/off" : "/api/desktop/on", {
        method: "POST", headers: {"X-CSRF-Token": csrf}
      });
    } catch {
      status.textContent = "Desktop control change failed";
    } finally {
      await refresh();
    }
  });
  providerButtons.forEach(node => node.addEventListener("click", () => selectProvider(node.dataset.provider)));
  variantButtons.forEach(node => node.addEventListener("click", () => selectVariant(node.dataset.variant)));
  back.addEventListener("click", showProviders);

  return {refresh, toggle: toggleOpensky};
}

/* global document, fetch */
if (typeof document !== "undefined") {
  const byId = id => document.getElementById(id);
  const all = selector => Array.from(document.querySelectorAll(selector));
  const controls = createOpenskyControls({
    status: byId("opensky-status"),
    toggle: byId("opensky-toggle"),
    panel: byId("opensky-panel"),
    providersBox: byId("opensky-providers"),
    variantsBox: byId("opensky-variants"),
    providerButtons: all("#opensky-providers button"),
    variantButtons: all("#opensky-variants button"),
    back: byId("opensky-back"),
    selection: byId("opensky-selection"),
    desktopToggle: byId("desktop-toggle"),
    toolAccess: byId("opensky-tool-access")
  }, document.querySelector('meta[name="csrf-token"]').content, fetch);
  byId("opensky-toggle").addEventListener("click", controls.toggle);
  controls.refresh();
  document.addEventListener("opensky-refresh", controls.refresh);
  globalThis.setInterval(() => { if (!document.hidden) controls.refresh(); }, 3000);
}
