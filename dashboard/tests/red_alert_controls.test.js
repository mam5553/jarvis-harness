import {test, expect, vi} from "vitest";
import {createRedAlertControls} from "../red_alert_controls.js";

class ClassList {
  constructor() {
    this.items = new Set();
  }
  add(name) { this.items.add(name); }
  remove(name) { this.items.delete(name); }
  contains(name) { return this.items.has(name); }
}

class Node {
  constructor() {
    this.hidden = false;
    this.textContent = "";
    this.disabled = false;
    this.open = false;
    this.classList = new ClassList();
    this.listeners = {};
  }
  addEventListener(type, fn) { this.listeners[type] = fn; }
  click() { return this.listeners.click?.(); }
  showModal() { this.open = true; }
  close() { this.open = false; }
}

const BANNER_TEXT =
  "RED-ALERT SANDBOX MODE ARMED — ISOLATED / LOCALHOST-STAGING ONLY";

function setup() {
  const root = new Node();
  const body = new Node();
  const elements = {
    banner: new Node(),
    bannerText: new Node(),
    status: new Node(),
    armButton: new Node(),
    disarmButton: new Node(),
    dialog: new Node(),
    confirmButton: new Node(),
    cancelButton: new Node(),
    body
  };
  const fetcher = vi.fn();
  const controls = createRedAlertControls(elements, "csrf-fixture", fetcher, root);
  return {root, body, elements, fetcher, controls};
}

const response = (body, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => body
});

const statusOff = {
  red_alert_sandbox_mode: false,
  banner: "",
  scope: "isolated-localhost-staging-only",
  staging_allowlist: [],
  theme: "normal"
};

const statusOn = {
  red_alert_sandbox_mode: true,
  banner: BANNER_TEXT,
  scope: "isolated-localhost-staging-only",
  staging_allowlist: [],
  theme: "red-alert"
};

test("off by default leaves no red class and banner hidden", async () => {
  const {root, body, elements, fetcher, controls} = setup();
  expect(root.classList.contains("red-alert-sandbox")).toBe(false);
  expect(body.classList.contains("red-alert-sandbox")).toBe(false);
  expect(elements.banner.hidden).toBe(true);

  fetcher.mockResolvedValueOnce(response(statusOff));
  await controls.refresh();
  expect(fetcher).toHaveBeenCalledWith(
    "/api/red-alert/status",
    expect.objectContaining({credentials: "same-origin", cache: "no-store"})
  );
  expect(root.classList.contains("red-alert-sandbox")).toBe(false);
  expect(body.classList.contains("red-alert-sandbox")).toBe(false);
  expect(elements.banner.hidden).toBe(true);
  expect(elements.armButton.hidden).toBe(false);
});

test("armed status applies red-alert-sandbox class to root and body and shows banner", async () => {
  const {root, body, elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response(statusOn));
  await controls.refresh();

  expect(root.classList.contains("red-alert-sandbox")).toBe(true);
  expect(body.classList.contains("red-alert-sandbox")).toBe(true);
  expect(elements.banner.hidden).toBe(false);
  expect(elements.bannerText.textContent).toBe(BANNER_TEXT);
  expect(elements.armButton.hidden).toBe(true);
});

test("arm requires confirmation and sends CSRF and confirm body", async () => {
  const {root, body, elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response(statusOff));
  await controls.refresh();

  elements.armButton.click();
  expect(elements.dialog.open).toBe(true);
  expect(fetcher).toHaveBeenCalledTimes(1);

  fetcher.mockResolvedValueOnce(response(statusOn));
  await elements.confirmButton.click();

  expect(elements.dialog.open).toBe(false);
  expect(fetcher).toHaveBeenNthCalledWith(2, "/api/red-alert/arm", {
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    method: "POST",
    headers: {"X-CSRF-Token": "csrf-fixture", "Content-Type": "application/json"},
    body: JSON.stringify({confirm: true, source: "dashboard"})
  });
  expect(root.classList.contains("red-alert-sandbox")).toBe(true);
  expect(body.classList.contains("red-alert-sandbox")).toBe(true);
  expect(elements.banner.hidden).toBe(false);
  expect(elements.armButton.hidden).toBe(true);
});

test("cancel closes dialog and sends nothing", async () => {
  const {root, body, elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response(statusOff));
  await controls.refresh();

  elements.armButton.click();
  expect(elements.dialog.open).toBe(true);
  elements.cancelButton.click();
  expect(elements.dialog.open).toBe(false);
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(root.classList.contains("red-alert-sandbox")).toBe(false);
  expect(body.classList.contains("red-alert-sandbox")).toBe(false);
});

test("disarm button posts and removes class and hides banner", async () => {
  const {root, body, elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response(statusOn));
  await controls.refresh();
  expect(root.classList.contains("red-alert-sandbox")).toBe(true);

  fetcher.mockResolvedValueOnce(response(statusOff));
  await elements.disarmButton.click();

  expect(fetcher).toHaveBeenNthCalledWith(2, "/api/red-alert/disarm", {
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    method: "POST",
    headers: {"X-CSRF-Token": "csrf-fixture", "Content-Type": "application/json"},
    body: JSON.stringify({source: "dashboard"})
  });
  expect(root.classList.contains("red-alert-sandbox")).toBe(false);
  expect(body.classList.contains("red-alert-sandbox")).toBe(false);
  expect(elements.banner.hidden).toBe(true);
  expect(elements.armButton.hidden).toBe(false);
});

test("failed status fetch does not arm", async () => {
  const {root, body, elements, fetcher, controls} = setup();
  fetcher.mockRejectedValueOnce(new Error("network down"));
  await controls.refresh();

  expect(root.classList.contains("red-alert-sandbox")).toBe(false);
  expect(body.classList.contains("red-alert-sandbox")).toBe(false);
  expect(elements.banner.hidden).toBe(true);
  expect(elements.armButton.hidden).toBe(false);
  expect(elements.status.textContent).toBe("Red-Alert status unavailable");

  // Also test non-OK response
  fetcher.mockResolvedValueOnce(response({error: "unavailable"}, 503));
  await controls.refresh();
  expect(root.classList.contains("red-alert-sandbox")).toBe(false);
  expect(body.classList.contains("red-alert-sandbox")).toBe(false);
  expect(elements.banner.hidden).toBe(true);
});
