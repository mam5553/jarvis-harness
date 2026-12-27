export function createModeControls(
  elements, csrf, fetcher, page = typeof document === "undefined" ? undefined : document
) {
  const {modeStatus, modeToggle, privateCode, financialStatus, financialData} = elements;
  let liteMode;
  let modeBusy = false;
  let modeUnavailable = false;
  let generation = 0;
  let modeRefresh;

  // The window title is an OS-visible surface: desktop-capture tools (e.g. Opensky)
  // decide what to block by matching window titles, so the title must name the vault
  // whenever unlocked financial data is actually on screen, not stay "JARVIS".
  function setVaultTitle(unlocked) {
    if (page) page.title = unlocked ? "JARVIS Private Vault" : "JARVIS";
  }

  async function request(path, options = {}) {
    const response = await fetcher(path, {
      credentials: "same-origin", cache: "no-store", redirect: "error", ...options
    });
    if (!response.ok) throw new Error("Request failed");
    return response.json();
  }

  function showMode(data) {
    if (typeof data.lite_mode !== "boolean") throw new Error("Invalid mode");
    if (liteMode !== false || modeUnavailable || data.lite_mode) lock();
    liteMode = data.lite_mode;
    modeUnavailable = false;
    modeStatus.textContent = liteMode ? "Lite Mode enabled" : "Full Mode enabled";
    modeToggle.textContent = liteMode ? "Switch to Full Mode" : "Enable Lite Mode";
    modeToggle.disabled = false;
  }

  async function loadMode() {
    try {
      showMode(await request("/api/runner/status"));
    } catch {
      modeUnavailable = true;
      lock();
      modeStatus.textContent = "Mode unavailable";
    }
  }

  async function refreshMode() {
    if (modeBusy) return;
    modeBusy = true;
    modeToggle.disabled = true;
    const confirmedFull = liteMode === false && !modeUnavailable;
    const attempt = generation;
    const displayed = confirmedFull && !financialData.hidden
      ? financialData.textContent : null;
    if (confirmedFull) {
      // Conceal the view while awaiting confirmation, preserving its unlock.
      financialData.textContent = "";
      financialData.hidden = true;
      financialStatus.textContent = "Locked";
    } else {
      lock();
    }
    try {
      modeRefresh = loadMode();
      await modeRefresh;
      if (displayed !== null && attempt === generation) {
        financialData.textContent = displayed;
        financialData.hidden = false;
        financialStatus.textContent = "Unlocked";
        setVaultTitle(true);
      }
    } finally {
      modeRefresh = undefined;
      modeBusy = false;
    }
  }

  async function toggleMode() {
    if (modeBusy || modeToggle.disabled || typeof liteMode !== "boolean") return;
    modeBusy = true;
    modeToggle.disabled = true;
    lock();
    try {
      showMode(await request(liteMode ? "/api/mode/full" : "/api/mode/lite", {
        method: "POST", headers: {"X-CSRF-Token": csrf}
      }));
    } catch {
      await loadMode();
      modeStatus.textContent += " — Mode change failed";
    } finally {
      modeBusy = false;
    }
  }

  function lock() {
    generation += 1;
    privateCode.value = "";
    financialData.textContent = "";
    financialData.hidden = true;
    financialStatus.textContent = "Locked";
    setVaultTitle(false);
  }

  async function unlock() {
    const code = privateCode.value;
    lock();
    const attempt = generation;
    if (!code || liteMode !== false || modeUnavailable || modeBusy) return;
    try {
      const result = await request("/api/private/financials", {
        method: "GET", headers: {"X-Jarvis-Private-Code": code}
      });
      if (modeRefresh) await modeRefresh;
      if (attempt !== generation || liteMode !== false || modeUnavailable) return;
      if (result.private !== true || result.unlocked !== true ||
          !result.financials || typeof result.financials !== "object") return;
      financialData.textContent = JSON.stringify(result.financials, null, 2);
      financialData.hidden = false;
      financialStatus.textContent = "Unlocked";
      setVaultTitle(true);
    } catch {
      // Failed requests leave the view locked.
    }
  }

  lock();
  return {refreshMode, toggleMode, unlock, lock};
}

export function startModePolling(controls, page, browser) {
  let timer;
  const refreshVisible = () => {
    if (!page.hidden) return controls.refreshMode();
  };
  const start = () => {
    if (timer !== undefined) return;
    timer = browser.setInterval(refreshVisible, 3000);
    refreshVisible();
  };
  browser.addEventListener("pagehide", () => {
    browser.clearInterval(timer);
    timer = undefined;
    page.removeEventListener("visibilitychange", refreshVisible);
    controls.lock();
  });
  browser.addEventListener("pageshow", () => {
    page.addEventListener("visibilitychange", refreshVisible);
    start();
  });
  page.addEventListener("visibilitychange", refreshVisible);
  start();
}

/* global document, window, fetch */
if (typeof document !== "undefined") {
  const byId = id => document.getElementById(id);
  const controls = createModeControls({
    modeStatus: byId("mode-status"),
    modeToggle: byId("mode-toggle"),
    privateCode: byId("private-code"),
    financialStatus: byId("financial-status"),
    financialData: byId("financial-data")
  }, document.querySelector('meta[name="csrf-token"]').content, fetch);
  byId("mode-toggle").addEventListener("click", controls.toggleMode);
  byId("financial-unlock").addEventListener("click", controls.unlock);
  byId("financial-lock").addEventListener("click", controls.lock);
  startModePolling(controls, document, window);
}
