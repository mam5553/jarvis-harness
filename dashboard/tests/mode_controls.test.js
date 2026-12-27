import {test, expect, vi} from "vitest";
import {createModeControls, startModePolling} from "../mode_controls.js";

function setup() {
  const elements = {
    modeStatus: {textContent: ""},
    modeToggle: {textContent: "", disabled: true},
    privateCode: {value: ""},
    financialStatus: {textContent: ""},
    financialData: {textContent: "", hidden: true}
  };
  const fetcher = vi.fn();
  const controls = createModeControls(elements, "csrf-fixture", fetcher);
  return {elements, fetcher, controls};
}
const response = (body, status = 200) => ({
  ok: status >= 200 && status < 300, status, json: async () => body
});

test("loads actual mode and switches both ways with CSRF", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}))
    .mockResolvedValueOnce(response({lite_mode: true}))
    .mockResolvedValueOnce(response({lite_mode: false}));
  await controls.refreshMode();
  expect(fetcher).toHaveBeenNthCalledWith(1, "/api/runner/status",
    expect.objectContaining({credentials: "same-origin", cache: "no-store"}));
  expect(elements.modeStatus.textContent).toBe("Full Mode enabled");
  await controls.toggleMode();
  expect(fetcher).toHaveBeenNthCalledWith(2, "/api/mode/lite",
    expect.objectContaining({method: "POST", headers: {"X-CSRF-Token": "csrf-fixture"}}));
  expect(elements.modeStatus.textContent).toBe("Lite Mode enabled");
  await controls.toggleMode();
  expect(fetcher).toHaveBeenNthCalledWith(3, "/api/mode/full",
    expect.objectContaining({method: "POST", headers: {"X-CSRF-Token": "csrf-fixture"}}));
  expect(elements.modeStatus.textContent).toBe("Full Mode enabled");
});

test("unlocks with header only, clears input and relocks the view", async () => {
  const {elements, fetcher, controls} = setup();
  const storage = {setItem: vi.fn(), getItem: vi.fn()};
  vi.stubGlobal("localStorage", storage);
  vi.stubGlobal("sessionStorage", storage);
  try {
    fetcher.mockResolvedValueOnce(response({lite_mode: false}));
    await controls.refreshMode();
    fetcher.mockClear();
    const code = "synthetic-private-code";
    elements.privateCode.value = code;
    fetcher.mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 12345}}));
    const pending = controls.unlock();
    expect(elements.privateCode.value).toBe("");
    expect(elements.financialData.hidden).toBe(true);
    await pending;
    expect(fetcher).toHaveBeenCalledExactlyOnceWith("/api/private/financials", {
      credentials: "same-origin", cache: "no-store", redirect: "error",
      method: "GET", headers: {"X-Jarvis-Private-Code": code}
    });
    expect(elements.financialStatus.textContent).toBe("Unlocked");
    expect(elements.financialData.hidden).toBe(false);
    expect(JSON.parse(elements.financialData.textContent)).toEqual({total_cents: 12345});
    expect(JSON.stringify(elements)).not.toContain(code);
    controls.lock();
    expect(elements.financialData.textContent).toBe("");
    expect(elements.financialData.hidden).toBe(true);
    expect(elements.financialStatus.textContent).toBe("Locked");
    expect(storage.setItem).not.toHaveBeenCalled();
    expect(storage.getItem).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllGlobals();
  }
});

test.each([401, 403])("failed unlock %s never renders response details", async status => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}));
  await controls.refreshMode();
  elements.privateCode.value = "synthetic-private-code";
  fetcher.mockResolvedValueOnce(response({private: true, unlocked: true, financials: {secret: 42}}, status));
  await controls.unlock();
  expect(elements.financialStatus.textContent).toBe("Locked");
  expect(elements.financialData.hidden).toBe(true);
  expect(elements.financialData.textContent).toBe("");
  expect(elements.privateCode.value).toBe("");
});

test("re-lock invalidates an in-flight unlock", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}));
  await controls.refreshMode();
  let finish;
  fetcher.mockImplementationOnce(() => new Promise(resolve => {finish = resolve;}));
  elements.privateCode.value = "synthetic-private-code";
  const pending = controls.unlock();
  controls.lock();
  finish(response({private: true, unlocked: true, financials: {total_cents: 42}}));
  await pending;
  expect(elements.financialData.hidden).toBe(true);
  expect(elements.financialData.textContent).toBe("");
});

test("failed mode change reports a generic error and refreshes actual state", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}))
    .mockResolvedValueOnce(response({error: "sensitive error"}, 403))
    .mockResolvedValueOnce(response({lite_mode: false}));
  await controls.refreshMode();
  await controls.toggleMode();
  expect(elements.modeStatus.textContent).toBe("Full Mode enabled — Mode change failed");
  expect(elements.modeToggle.disabled).toBe(false);
});

test.each(["toggleMode", "refreshMode"])("Lite Mode via %s clears unlocked data", async method => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}))
    .mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 42}}))
    .mockResolvedValueOnce(response({lite_mode: true}));
  await controls.refreshMode();
  elements.privateCode.value = "synthetic-private-code";
  await controls.unlock();
  expect(elements.financialData.hidden).toBe(false);
  await controls[method]();
  expect(elements.financialStatus.textContent).toBe("Locked");
  expect(elements.financialData.hidden).toBe(true);
  expect(elements.financialData.textContent).toBe("");
  expect(elements.privateCode.value).toBe("");
});

test("Lite Mode refresh invalidates an in-flight unlock", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}));
  await controls.refreshMode();
  let finish;
  fetcher.mockImplementationOnce(() => new Promise(resolve => {finish = resolve;}));
  elements.privateCode.value = "synthetic-private-code";
  const pending = controls.unlock();
  fetcher.mockResolvedValueOnce(response({lite_mode: true}));
  await controls.refreshMode();
  finish(response({private: true, unlocked: true, financials: {total_cents: 42}}));
  await pending;
  expect(elements.financialStatus.textContent).toBe("Locked");
  expect(elements.financialData.hidden).toBe(true);
  expect(elements.financialData.textContent).toBe("");
});

test("periodic visible refresh relocks finances and stops on pagehide", async () => {
  vi.useFakeTimers();
  try {
    const {elements, fetcher, controls} = setup();
    const pageEvents = new Map();
    const browserEvents = new Map();
    const page = {
      hidden: false,
      addEventListener: (name, listener) => pageEvents.set(name, listener),
      removeEventListener: name => pageEvents.delete(name)
    };
    const browser = {
      setInterval: (...args) => globalThis.setInterval(...args),
      clearInterval: timer => globalThis.clearInterval(timer),
      addEventListener: (name, listener) => browserEvents.set(name, listener)
    };
    fetcher.mockResolvedValueOnce(response({lite_mode: false}))
      .mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 42}}))
      .mockResolvedValue(response({lite_mode: true}));
    startModePolling(controls, page, browser);
    await vi.advanceTimersByTimeAsync(0);
    elements.privateCode.value = "synthetic-private-code";
    await controls.unlock();
    expect(elements.financialData.hidden).toBe(false);
    page.hidden = true;
    await vi.advanceTimersByTimeAsync(3000);
    expect(fetcher).toHaveBeenCalledTimes(2);
    page.hidden = false;
    await vi.advanceTimersByTimeAsync(3000);
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(elements.financialData.hidden).toBe(true);
    expect(elements.financialData.textContent).toBe("");
    expect(elements.modeStatus.textContent).toBe("Lite Mode enabled");
    browserEvents.get("pagehide")();
    await vi.advanceTimersByTimeAsync(6000);
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(pageEvents.has("visibilitychange")).toBe(false);
    browserEvents.get("pageshow")();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetcher).toHaveBeenCalledTimes(4);
    browserEvents.get("pagehide")();
  } finally {
    vi.useRealTimers();
  }
});

test("Lite Mode blocks unlocks until Full Mode is confirmed", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: true}));
  await controls.refreshMode();
  elements.privateCode.value = "synthetic-private-code";
  await controls.unlock();
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(elements.financialData.hidden).toBe(true);
  expect(elements.privateCode.value).toBe("");
  fetcher.mockResolvedValueOnce(response({lite_mode: false}));
  await controls.refreshMode();
  fetcher.mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 42}}));
  elements.privateCode.value = "synthetic-private-code";
  await controls.unlock();
  expect(elements.financialData.hidden).toBe(false);
});

test("unlock requires a successful Full Mode refresh", async () => {
  const {elements, fetcher, controls} = setup();
  elements.privateCode.value = "synthetic-private-code";
  await controls.unlock();
  expect(fetcher).not.toHaveBeenCalled();
  expect(elements.privateCode.value).toBe("");
  expect(elements.financialData.hidden).toBe(true);
  fetcher.mockResolvedValueOnce(response({error: "unavailable"}, 503));
  await controls.refreshMode();
  elements.privateCode.value = "synthetic-private-code";
  await controls.unlock();
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(elements.financialStatus.textContent).toBe("Locked");
});

test("unresolved mode refresh immediately clears displayed financials", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}))
    .mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 42}}));
  await controls.refreshMode();
  elements.privateCode.value = "synthetic-private-code";
  await controls.unlock();
  expect(elements.financialData.hidden).toBe(false);
  let finish;
  fetcher.mockImplementationOnce(() => new Promise(resolve => {finish = resolve;}));
  const pending = controls.refreshMode();
  await controls.refreshMode();
  expect(elements.financialData.hidden).toBe(true);
  expect(elements.financialData.textContent).toBe("");
  expect(elements.financialStatus.textContent).toBe("Locked");
  elements.privateCode.value = "synthetic-private-code";
  await controls.unlock();
  expect(fetcher).toHaveBeenCalledTimes(3);
  finish(response({lite_mode: false}));
  await pending;
  expect(elements.financialData.hidden).toBe(true);
});

test("periodic Full Mode polling preserves the unlock and typed code until Lite Mode", async () => {
  vi.useFakeTimers();
  try {
    const {elements, fetcher, controls} = setup();
    const page = {hidden: false, addEventListener: vi.fn(), removeEventListener: vi.fn()};
    const browser = {
      setInterval: (...args) => globalThis.setInterval(...args),
      clearInterval: timer => globalThis.clearInterval(timer),
      addEventListener: vi.fn()
    };
    fetcher.mockResolvedValueOnce(response({lite_mode: false}))
      .mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 42}}))
      .mockResolvedValue(response({lite_mode: false}));
    startModePolling(controls, page, browser);
    await vi.advanceTimersByTimeAsync(0);
    elements.privateCode.value = "synthetic-private-code";
    await controls.unlock();
    elements.privateCode.value = "partial";
    for (let i = 0; i < 2; i++) {
      await vi.advanceTimersByTimeAsync(3000);
      expect(elements.financialStatus.textContent).toBe("Unlocked");
      expect(elements.financialData.hidden).toBe(false);
      expect(JSON.parse(elements.financialData.textContent)).toEqual({total_cents: 42});
      expect(elements.privateCode.value).toBe("partial");
    }
    fetcher.mockResolvedValue(response({lite_mode: true}));
    await vi.advanceTimersByTimeAsync(3000);
    expect(elements.financialData.hidden).toBe(true);
    expect(elements.financialData.textContent).toBe("");
    expect(elements.financialStatus.textContent).toBe("Locked");
    expect(elements.privateCode.value).toBe("");
  } finally {
    vi.clearAllTimers();
    vi.useRealTimers();
  }
});

test("Full Mode polling does not invalidate an in-flight unlock", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}));
  await controls.refreshMode();
  let finishUnlock, finishPoll;
  fetcher.mockImplementationOnce(() => new Promise(resolve => {finishUnlock = resolve;}));
  elements.privateCode.value = "synthetic-private-code";
  const unlock = controls.unlock();
  fetcher.mockImplementationOnce(() => new Promise(resolve => {finishPoll = resolve;}));
  const refresh = controls.refreshMode();
  finishUnlock(response({private: true, unlocked: true, financials: {total_cents: 42}}));
  finishPoll(response({lite_mode: false}));
  await Promise.all([refresh, unlock]);
  expect(elements.financialStatus.textContent).toBe("Unlocked");
  expect(elements.financialData.hidden).toBe(false);
  expect(JSON.parse(elements.financialData.textContent)).toEqual({total_cents: 42});
});

test.each([response({lite_mode: "false"}), response({}, 503)])(
  "invalid or failed polling locks the view and clears the code",
  async failed => {
    const {elements, fetcher, controls} = setup();
    fetcher.mockResolvedValueOnce(response({lite_mode: false}))
      .mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 42}}))
      .mockResolvedValueOnce(failed);
    await controls.refreshMode();
    elements.privateCode.value = "synthetic-private-code";
    await controls.unlock();
    elements.privateCode.value = "partial";
    await controls.refreshMode();
    expect(elements.financialData.hidden).toBe(true);
    expect(elements.financialData.textContent).toBe("");
    expect(elements.financialStatus.textContent).toBe("Locked");
    expect(elements.privateCode.value).toBe("");
    elements.privateCode.value = "synthetic-private-code";
    await controls.unlock();
    expect(fetcher).toHaveBeenCalledTimes(3);
  }
);

test("the window title names the vault while financial data is visible, so screen-capture tools can block it", async () => {
  const elements = {
    modeStatus: {textContent: ""},
    modeToggle: {textContent: "", disabled: true},
    privateCode: {value: ""},
    financialStatus: {textContent: ""},
    financialData: {textContent: "", hidden: true}
  };
  const page = {title: "JARVIS"};
  const fetcher = vi.fn();
  const controls = createModeControls(elements, "csrf-fixture", fetcher, page);
  expect(page.title).toBe("JARVIS");
  fetcher.mockResolvedValueOnce(response({lite_mode: false}));
  await controls.refreshMode();
  expect(page.title).toBe("JARVIS");
  elements.privateCode.value = "synthetic-private-code";
  fetcher.mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 42}}));
  await controls.unlock();
  expect(page.title.toLowerCase()).toContain("private vault");
  controls.lock();
  expect(page.title).toBe("JARVIS");
});

test("explicit lock during a Full Mode poll prevents restoring the view", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({lite_mode: false}))
    .mockResolvedValueOnce(response({private: true, unlocked: true, financials: {total_cents: 42}}));
  await controls.refreshMode();
  elements.privateCode.value = "synthetic-private-code";
  await controls.unlock();
  let finish;
  fetcher.mockImplementationOnce(() => new Promise(resolve => {finish = resolve;}));
  const pending = controls.refreshMode();
  controls.lock();
  finish(response({lite_mode: false}));
  await pending;
  expect(elements.financialData.hidden).toBe(true);
  expect(elements.financialData.textContent).toBe("");
  expect(elements.financialStatus.textContent).toBe("Locked");
});
