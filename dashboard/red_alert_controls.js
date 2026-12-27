const RED_ALERT_CLASS = "red-alert-sandbox";
const DEFAULT_BANNER_TEXT =
  "RED-ALERT SANDBOX MODE ARMED — ISOLATED / LOCALHOST-STAGING ONLY";

function toggleClass(node, className, active) {
  if (!node?.classList) return;
  if (active) node.classList.add(className);
  else node.classList.remove(className);
}

function openDialog(dialog) {
  if (!dialog) return;
  if (typeof dialog.showModal === "function") dialog.showModal();
  else dialog.open = true;
}

function closeDialog(dialog) {
  if (!dialog) return;
  if (typeof dialog.close === "function") dialog.close();
  else dialog.open = false;
}

export function createRedAlertControls(elements, csrf, fetcher, root) {
  const {
    banner,
    bannerText,
    status,
    armButton,
    disarmButton,
    dialog,
    confirmButton,
    cancelButton,
    body: suppliedBody
  } = elements;
  const body = suppliedBody
    ?? root?.ownerDocument?.body
    ?? (typeof document !== "undefined" ? document.body : null);

  let armed = null;
  let busy = false;

  async function request(path, options = {}) {
    const response = await fetcher(path, {
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      ...options
    });
    if (!response.ok) throw new Error("Request failed");
    return response.json();
  }

  function applyState(nextArmed, text) {
    armed = nextArmed;
    toggleClass(root, RED_ALERT_CLASS, nextArmed);
    toggleClass(body, RED_ALERT_CLASS, nextArmed);
    if (banner) banner.hidden = !nextArmed;
    if (bannerText) bannerText.textContent = nextArmed ? (text || DEFAULT_BANNER_TEXT) : "";
    if (armButton) {
      armButton.hidden = nextArmed;
      armButton.disabled = false;
    }
    if (disarmButton) disarmButton.disabled = false;
    if (status) {
      status.textContent = nextArmed
        ? "Armed (Isolated / Localhost-Staging)"
        : "Standby (Normal Mode)";
    }
  }

  function show(data) {
    if (!data || typeof data.red_alert_sandbox_mode !== "boolean") {
      throw new Error("Invalid red-alert status");
    }
    applyState(data.red_alert_sandbox_mode, data.banner);
  }

  async function refresh() {
    try {
      show(await request("/api/red-alert/status"));
    } catch {
      if (armed === null) {
        toggleClass(root, RED_ALERT_CLASS, false);
        toggleClass(body, RED_ALERT_CLASS, false);
        if (banner) banner.hidden = true;
        if (armButton) armButton.hidden = false;
        if (status) status.textContent = "Red-Alert status unavailable";
      }
    }
  }

  function promptArm() {
    if (busy || armed === true) return;
    openDialog(dialog);
  }

  function cancelArm() {
    closeDialog(dialog);
  }

  async function confirmArm() {
    closeDialog(dialog);
    if (busy) return;
    busy = true;
    if (armButton) armButton.disabled = true;
    try {
      show(await request("/api/red-alert/arm", {
        method: "POST",
        headers: {"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        body: JSON.stringify({confirm: true, source: "dashboard"})
      }));
    } catch {
      await refresh();
      if (status) status.textContent = "Red-Alert arm failed";
    } finally {
      busy = false;
      if (armButton) armButton.disabled = false;
    }
  }

  async function disarm() {
    if (busy) return;
    busy = true;
    if (disarmButton) disarmButton.disabled = true;
    try {
      show(await request("/api/red-alert/disarm", {
        method: "POST",
        headers: {"X-CSRF-Token": csrf, "Content-Type": "application/json"},
        body: JSON.stringify({source: "dashboard"})
      }));
    } catch {
      await refresh();
      if (status) status.textContent = "Red-Alert disarm failed";
    } finally {
      busy = false;
      if (disarmButton) disarmButton.disabled = false;
    }
  }

  armButton?.addEventListener("click", promptArm);
  confirmButton?.addEventListener("click", confirmArm);
  cancelButton?.addEventListener("click", cancelArm);
  disarmButton?.addEventListener("click", disarm);

  // Start in normal (unarmed) visual state until status confirms otherwise.
  toggleClass(root, RED_ALERT_CLASS, false);
  toggleClass(body, RED_ALERT_CLASS, false);
  if (banner) banner.hidden = true;

  return {refresh, promptArm, confirmArm, cancelArm, disarm};
}

/* global document, fetch */
if (typeof document !== "undefined") {
  const byId = id => document.getElementById(id);
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const controls = createRedAlertControls({
    banner: byId("red-alert-banner"),
    bannerText: byId("red-alert-banner-text"),
    status: byId("red-alert-status"),
    armButton: byId("red-alert-arm"),
    disarmButton: byId("red-alert-disarm"),
    dialog: byId("red-alert-dialog"),
    confirmButton: byId("red-alert-confirm"),
    cancelButton: byId("red-alert-cancel"),
    body: document.body
  }, csrfMeta ? csrfMeta.content : "", fetch, document.documentElement);
  controls.refresh();
  globalThis.setInterval(() => { if (!document.hidden) controls.refresh(); }, 3000);
}
