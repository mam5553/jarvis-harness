import {expect, test, vi} from "vitest";
import {agentRequest, callPhrase, callTarget, mountAgentHub} from "../agent_hub.js";
import {mount} from "../command_center.js";

test("routes explicit voice and text mentions", () => {
  for (const text of ["Hey Jarvis", "Hey, Jarvis", "HEY CLAUDE", "hey Operator Bot", "Hey operator_bot", "@operatorbot", "@operator_bot", "@dot", "Hey Muse"]) {
    expect(callPhrase.test(text)).toBe(true);
  }
  expect(callPhrase.test("Review plan")).toBe(false);
  expect(callPhrase.test("foo@dot")).toBe(false);
  expect(callPhrase.test("user@jarvis")).toBe(false);
  expect(callPhrase.test("é@dot")).toBe(false);
  expect(callTarget("Hey Operator Bot")).toBe("operator_bot");
  expect(callTarget("@operator_bot")).toBe("operator_bot");
});

test("HTTP requests use same-origin and CSRF for mutations", async () => {
  const fetcher = vi.fn(async () => ({ok:true, json:async () => ({result:"guard_required"})}));
  await agentRequest(fetcher, "fixture", "message", {text:"@claude review"});
  expect(fetcher).toHaveBeenCalledWith("/api/agent-hub/message", expect.objectContaining({method:"POST", credentials:"same-origin", headers:{"X-CSRF-Token":"fixture", "Content-Type":"application/json"}}));
  await agentRequest(fetcher, "fixture");
  expect(fetcher).toHaveBeenLastCalledWith("/api/agent-hub", expect.objectContaining({method:"GET"}));
  await expect(agentRequest(async () => ({ok:false}), "fixture")).rejects.toThrow();
});

function fixture() {
  class Node {
    listeners = {};
    children = [];
    dataset = {};
    addEventListener(type, fn) { this.listeners[type] = fn; }
    replaceChildren(...children) { this.children = children; }
    append(...children) { this.children.push(...children); }
    setAttribute(name, value) { this[name] = value; }
    click() { return this.listeners.click?.(); }
  }
  const nodes = new Map();
  const page = {documentElement:new Node(), getElementById(id) { if (!nodes.has(id)) nodes.set(id, new Node()); return nodes.get(id); }, querySelector:() => ({content:"fixture"}), querySelectorAll:() => [], createElement:() => new Node()};
  const browser = {setInterval:vi.fn(), addEventListener:vi.fn()};
  const xss = "<img src=x onerror=alert(1)>";
  const state = {agents:[{id:"jarvis", name:"Local Jarvis", status:"idle", activity:"Ready"}], active_agent:"jarvis", claude_guard_enabled:true, shared_room:[{agent:"owner", text:xss}], activity_feed:[{agent:"jarvis", kind:"reply", text:xss}], playbook:["Public plan"]};
  const fetcher = vi.fn(async (path, options) => {
    if (path === "/api/command-center") return {ok:false};
    if (path.endsWith("/select")) Object.assign(state, JSON.parse(options.body));
    return {ok:true, json:async () => state};
  });
  return {nodes, page, browser, state, fetcher, xss};
}

test("cards, shared room and guard render and update", async () => {
  const {nodes, page, browser, state, fetcher, xss} = fixture();
  const hub = mountAgentHub(page, browser, fetcher);
  await hub.refresh();
  expect(nodes.get("agent-cards").children[0]["aria-pressed"]).toBe("true");
  expect(nodes.get("agent-guard").checked).toBe(true);
  expect(nodes.get("agent-playbook").children[0].textContent).toBe("Public plan");
  for (const id of ["agent-room", "agent-feed"]) {
    expect(nodes.get(id).children[0].textContent).toContain(xss);
    expect(nodes.get(id).children[0].innerHTML).toBeUndefined();
  }
  await nodes.get("agent-cards").children[0].click();
  expect(fetcher).toHaveBeenLastCalledWith("/api/agent-hub/select", expect.objectContaining({body:JSON.stringify({active_agent:"jarvis"})}));
  let finish;
  fetcher.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  nodes.get("agent-guard").checked = false;
  const toggle = nodes.get("agent-guard").listeners.change();
  expect(nodes.get("agent-guard").disabled).toBe(true);
  expect(fetcher).toHaveBeenLastCalledWith("/api/agent-hub/select", expect.objectContaining({body:JSON.stringify({claude_guard_enabled:false})}));
  finish({ok:true, json:async () => ({...state, claude_guard_enabled:false})});
  await toggle;
  expect(nodes.get("agent-guard").checked).toBe(false);
  expect(nodes.get("agent-guard").disabled).toBe(false);
  page.getElementById("agent-hub").hidden = true;
  const count = fetcher.mock.calls.length;
  browser.setInterval.mock.calls[0][0]();
  expect(fetcher).toHaveBeenCalledTimes(count);
  page.getElementById("agent-text").value = "Review plan";
  page.getElementById("agent-approve").checked = true;
  await hub.send("room");
  expect(fetcher.mock.calls.some(([path, options]) => path.endsWith("/message") && JSON.parse(options.body).target === "room")).toBe(true);
  expect(nodes.get("agent-approve").checked).toBe(false);
});

test("command bars and voice route through the guarded Agent Hub update", async () => {
  const {page, browser, state, fetcher} = fixture();
  const byId = page.getElementById;
  const center = mount(page, browser, fetcher);
  for (const id of ["top-command", "live-command"]) byId(id).elements = {text:{value:""}};
  let finish;
  fetcher.mockImplementation(path => {
    if (path === "/api/agent-hub/message") return new Promise(resolve => { finish = resolve; });
    return Promise.resolve({ok:true, json:async () => state});
  });
  const submit = id => byId(id).listeners.submit({preventDefault(){}, currentTarget:byId(id)});
  byId("top-command").elements.text.value = "Hey, Jarvis";
  const pending = submit("top-command");
  byId("live-command").elements.text.value = "@dot";
  await submit("live-command");
  expect(await center.send("@operator_bot", "voice")).toBe("");
  expect(fetcher.mock.calls.filter(([path]) => path === "/api/agent-hub/message")).toHaveLength(1);
  finish({ok:true, json:async () => ({reply:"Ready", snapshot:state})});
  await pending;
  expect(byId("notice").textContent).toBe("Ready");
  expect(byId("agent-cards").children).toHaveLength(1);
  const voice = center.send("@operator_bot", "voice");
  expect(fetcher).toHaveBeenLastCalledWith("/api/agent-hub/message", expect.objectContaining({body:JSON.stringify({text:"@operator_bot", channel:"voice", target:"operator_bot"})}));
  finish({ok:true, json:async () => ({reply:"Handoff", snapshot:state})});
  expect(await voice).toBe("Handoff");
});
