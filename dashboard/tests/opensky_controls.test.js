import {test, expect, vi} from "vitest";
import {readFileSync} from "node:fs";
import {URL} from "node:url";
import {createOpenskyControls} from "../opensky_controls.js";

class Node {
  constructor(dataset = {}) {
    this.dataset = dataset;
    this.hidden = false;
    this.textContent = "";
    this.disabled = false;
    this.attributes = {};
    this.listeners = {};
  }
  setAttribute(name, value) { this.attributes[name] = value; }
  addEventListener(type, fn) { this.listeners[type] = fn; }
  click() { return this.listeners.click?.(); }
}

function setup() {
  const elements = {
    status: new Node(), toggle: new Node(), panel: new Node(),
    providersBox: new Node(), variantsBox: new Node(),
    providerButtons: [
      new Node({provider: "gemini"}), new Node({provider: "grok"}), new Node({provider: "openai"})
    ],
    variantButtons: [
      new Node({provider: "gemini", variant: "gemini-flash"}),
      new Node({provider: "gemini", variant: "gemini-flash-lite"}),
      new Node({provider: "grok", variant: "grok-latest"}),
      new Node({provider: "openai", variant: "gpt-default"})
    ],
    back: new Node(), selection: new Node(), toolAccess: new Node()
  };
  const fetcher = vi.fn();
  const controls = createOpenskyControls(elements, "csrf-fixture", fetcher);
  return {elements, fetcher, controls};
}

const response = (body, status = 200) => ({
  ok: status >= 200 && status < 300, status, json: async () => body
});
const providers = {
  gemini: {label: "Gemini", vision: false, variants: [{id: "gemini-flash", label: "Gemini Flash"}]},
  grok: {label: "Grok", vision: false, variants: [{id: "grok-latest", label: "Grok (CLI default)"}]},
  openai: {label: "OpenAI", vision: true, variants: [{id: "gpt-default", label: "GPT (CLI default)"}]}
};
const disabledBridge = {state: "disabled", label: "Disabled", staged_count: 0, answer_count: 0};
const connectedBridge = {state: "connected", label: "Connected", staged_count: 0, answer_count: 0};
const toolAccess = [
  {capability: "screen_observation", label: "Screen and window observation", mode: "read_only"},
  {capability: "model_proposal", label: "Cloud model reviews the screen and proposes one action", mode: "read_only"},
  {capability: "desktop_action", label: "Click, type, scroll, hotkey, or focus a window", mode: "approval_required"},
  {capability: "gemini_bridge_send", label: "Paste a staged prompt into the Gemini desktop app", mode: "approval_required"}
];

test("off by default; enabling with CSRF reveals the panel", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({enabled: false, provider: null, variant: null, providers, bridge: disabledBridge, tool_access: toolAccess}));
  await controls.refresh();
  expect(fetcher).toHaveBeenNthCalledWith(1, "/api/opensky/status",
    expect.objectContaining({credentials: "same-origin", cache: "no-store"}));
  expect(elements.status.textContent).toBe("Opensky: Disabled");
  expect(elements.panel.hidden).toBe(true);
  expect(elements.toolAccess.textContent).toContain("Click, type, scroll, hotkey, or focus a window: approval-required");
  fetcher.mockResolvedValueOnce(response({enabled: true, provider: null, variant: null, providers, bridge: connectedBridge, tool_access: toolAccess}));
  await controls.toggle();
  expect(fetcher).toHaveBeenNthCalledWith(2, "/api/opensky/on",
    expect.objectContaining({method: "POST", headers: {"X-CSRF-Token": "csrf-fixture"}}));
  expect(elements.status.textContent).toBe("Opensky: Connected");
  expect(elements.panel.hidden).toBe(false);
  expect(elements.providerButtons[0].textContent).toBe("Gemini (Text only)");
  expect(elements.providerButtons[2].textContent).toBe("OpenAI (Vision)");
});

test("bridge state Approval-Required and Staged render with counts", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({
    enabled: true, provider: "gemini", variant: "gemini-flash", providers,
    bridge: {state: "approval_required", label: "Approval-Required", staged_count: 1, answer_count: 0},
    tool_access: toolAccess
  }));
  await controls.refresh();
  expect(elements.status.textContent).toBe("Opensky: Approval-Required (1 staged)");
  fetcher.mockResolvedValueOnce(response({
    enabled: true, provider: "gemini", variant: "gemini-flash", providers,
    bridge: {state: "staged", label: "Staged", staged_count: 0, answer_count: 2},
    tool_access: toolAccess
  }));
  await controls.refresh();
  expect(elements.status.textContent).toBe("Opensky: Staged (2 answers ready)");
});

test("local Ollama never appears among the rendered provider buttons", () => {
  const html = readFileSync(new URL("../command_center.html", import.meta.url), "utf8");
  const list = html.match(/id="opensky-providers"[^>]*>([\s\S]*?)<\/div>/)[1];
  const ids = [...list.matchAll(/<button[^>]*data-provider="([^"]+)"/g)].map(match => match[1]);
  expect(ids).toEqual(["gemini", "grok", "openai"]);
  expect(ids).not.toContain("ollama");
});

test("tapping a provider drills down, tapping a variant selects it server-side", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({enabled: true, provider: null, variant: null, providers}));
  await controls.refresh();
  elements.providerButtons[1].click();
  expect(elements.providersBox.hidden).toBe(true);
  expect(elements.variantsBox.hidden).toBe(false);
  expect(elements.variantButtons[0].hidden).toBe(true);
  expect(elements.variantButtons[2].hidden).toBe(false);
  fetcher.mockResolvedValueOnce(response({enabled: true, provider: "grok", variant: "grok-latest", providers}));
  // The fake Node's click() returns the listener's promise, so awaiting it here waits
  // for the full select round-trip (request + render), not just the fetch call: an
  // earlier version of this test asserted the fetch call via a separate vi.waitFor and
  // then checked selection.textContent in the very next statement, which could read
  // stale state because the request()/response.json() microtask chain hadn't finished
  // settling yet even though the fetch mock had already been invoked.
  await elements.variantButtons[2].click();
  expect(fetcher).toHaveBeenNthCalledWith(2, "/api/opensky/select", {
    credentials: "same-origin", cache: "no-store", redirect: "error",
    method: "POST", headers: {"X-CSRF-Token": "csrf-fixture", "Content-Type": "application/json"},
    body: JSON.stringify({provider: "grok", variant: "grok-latest"})
  });
  expect(elements.selection.textContent).toBe("Selected: grok / grok-latest");
  expect(elements.variantButtons[2].attributes["aria-selected"]).toBe("true");
});

test("a failed toggle reports a generic error and refreshes actual state", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({enabled: false, provider: null, variant: null, providers, bridge: disabledBridge, tool_access: toolAccess}));
  await controls.refresh();
  fetcher.mockResolvedValueOnce(response({error: "sensitive error"}, 403));
  fetcher.mockResolvedValueOnce(response({enabled: false, provider: null, variant: null, providers, bridge: disabledBridge, tool_access: toolAccess}));
  await controls.toggle();
  expect(elements.status.textContent).toBe("Opensky: Disabled — change failed");
  expect(elements.toggle.disabled).toBe(false);
});

test("an unavailable status response disables the toggle and hides the panel", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({error: "unavailable"}, 503));
  await controls.refresh();
  expect(elements.status.textContent).toBe("Opensky unavailable");
  expect(elements.toggle.disabled).toBe(true);
  expect(elements.panel.hidden).toBe(true);
});


test("refresh after revocation hides the provider panel", async () => {
  const {elements, fetcher, controls} = setup();
  fetcher.mockResolvedValueOnce(response({enabled: true, provider: "openai", variant: "gpt-default", providers}));
  await controls.refresh();
  fetcher.mockResolvedValueOnce(response({enabled: false, provider: null, variant: null, providers}));
  await controls.refresh();
  expect(elements.panel.hidden).toBe(true);
  expect(elements.toggle.textContent).toBe("Enable Opensky");
});
