import {describe, expect, it, vi} from "vitest";
import {applyTheme, themes, detectDeviceMode, createVoice, commandPayload, modulePayload, visibleSections, mount} from "../command_center.js";

describe("Stage 11 controls", () => {
  it("applies and caches all six themes", () => {
    const root = {dataset:{}}, storage = {setItem: vi.fn()};
    expect(Object.keys(themes)).toHaveLength(6);
    for (const theme of Object.keys(themes)) {
      expect(applyTheme(root, storage, theme)).toBe(true);
      expect(root.dataset.theme).toBe(theme);
      expect(storage.setItem).toHaveBeenLastCalledWith("jarvis-theme", theme);
    }
    expect(applyTheme(root, storage, "invalid")).toBe(false);
  });
  it("starts, listens, sends voice commands, mutes and ends", async () => {
    let recognition;
    class Recognition { constructor() { recognition = this; } start = vi.fn(); abort = vi.fn(); }
    const update = vi.fn(), send = vi.fn(async () => "Ready");
    const voice = createVoice({SpeechRecognition: Recognition, isSecureContext:true}, update, send);
    voice.start();
    expect(recognition.start).toHaveBeenCalled();
    expect(update).toHaveBeenLastCalledWith("listening", true, false, "");
    await recognition.onresult({results:[[{transcript:"status"}]]});
    expect(send).toHaveBeenCalledWith("status", "voice");
    voice.mute(); expect(update).toHaveBeenLastCalledWith("listening", true, true, "");
    voice.end(); expect(recognition.abort).toHaveBeenCalled();
    expect(update).toHaveBeenLastCalledWith("idle", false, true, "");
  });
  it("falls back to typing without recognition", () => {
    const update = vi.fn();
    createVoice({}, update, vi.fn()).start();
    expect(update).toHaveBeenCalledWith("idle", false, false, expect.stringContaining("type instead"));
  });
  it("uses the same text command payload in both inputs", () => {
    expect(commandPayload(" status ")).toEqual({text:"status", channel:"text"});
    expect(commandPayload("hardware")).toEqual({text:"hardware", channel:"text"});
  });
  it("uses separate registry kinds for add widget and add module", () => {
    expect(modulePayload("ops_watch", " Watch ", "Waiting")).toEqual({kind:"ops_watch", name:"Watch", status:"Waiting"});
    expect(modulePayload("daily_module", "Notes", "Ready")).toEqual({kind:"daily_module", name:"Notes", status:"Ready"});
  });
  it("selects focused dock views including the isolated vault", () => {
    expect(visibleSections("home")).toContain("live");
    expect(visibleSections("vault")).toEqual(["vault"]);
    expect(visibleSections("settings")).toEqual(["settings"]);
    expect(visibleSections("approvals")).toEqual(["approvals"]);
    expect(visibleSections("waves")).toEqual(["waves", "tasks"]);
    expect(visibleSections("hardware")).not.toContain("vault");
  });
});

// Minimal browser surface for exercising the mounted event handlers without a
// third-party DOM package. The runtime's existing vault controls are tested separately.
class Node {
  constructor() { this.dataset = {}; this.children = []; this.listeners = {}; this.attributes = {}; this.hidden = false; }
  addEventListener(type, fn) { this.listeners[type] = fn; }
  setAttribute(name, value) { this.attributes[name] = value; }
  removeAttribute(name) { delete this.attributes[name]; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  click() { return this.listeners.click?.({currentTarget:this}); }
  submit() { return this.listeners.submit?.({preventDefault(){}, currentTarget:this}); }
  showModal() { this.open = true; }
  close() { this.open = false; }
  reset() { for (const [name, field] of Object.entries(this.elements)) field.value = name === "status" ? "Ready" : name === "wave" ? "1" : ""; }
}

function fixture(preference = "auto", cached = null) {
  const root = new Node(), nodes = new Map();
  const byId = id => { if (!nodes.has(id)) nodes.set(id, new Node()); return nodes.get(id); };
  const sectionNames = visibleSections("home").concat(["approvals", "settings", "tasks"]);
  const sections = sectionNames.map(section => Object.assign(new Node(), {dataset:{section}}));
  const dock = ["home", "council", "waves", "approvals", "hardware", "vault", "settings"].map(view => Object.assign(new Node(), {dataset:{view}}));
  const adds = ["ops_watch", "daily_module"].map(add => Object.assign(new Node(), {dataset:{add}}));
  for (const id of ["top-command", "live-command"]) byId(id).elements = {text:{value:""}};
  byId("memory-form").elements = {text:{value:""}};
  byId("task-form").elements = {title:{value:""}, wave:{value:"1"}};
  byId("module-form").elements = {name:{value:""}, status:{value:"Ready"}};
  byId("financial-lock").listeners.click = vi.fn();
  const page = {documentElement:root, getElementById:byId, createElement:() => new Node(), createTextNode:text=>text,
    querySelector:() => ({content:"fixture-csrf"}), querySelectorAll:selector => ({"[data-section]":sections, ".dock [data-view]":dock,
      "[data-add]":adds, "#themes button":byId("themes").children, "#view-modes button":byId("view-modes").children})[selector] || []};
  const browser = {innerWidth:1440, navigator:{userAgent:"Desktop"}, matchMedia:vi.fn(()=>({matches:false})),
    localStorage:{getItem:key=>key === "jarvis-view-mode" ? cached : null,setItem:vi.fn()}, setInterval:vi.fn(),addEventListener:vi.fn(),confirm:()=>true};
  let state = {summary:{text:"Ready",pending_approvals:0,kill_active:false},council:[],ops_watches:[],income_waves:[],modules:[],
    hardware:{health_percent:null,cpu_percent:null,ram_used_gb:null,ram_total_gb:null,gpu_temp:null,tailscale:"Unavailable"},approvals:[],prefs:{theme:"stark-gold-ice",view_mode:preference},conversation:[]};
  state.memory = {owner_profile:{name:"Owner",location:"UTC"},mission_and_waves:{summary:"Local mission"},learned_facts:[]};
  state.tasks = [];
  const fetcher = vi.fn(async (path, options) => {
    const body = options.body && JSON.parse(options.body);
    if (path === "/api/prefs") state = {...state,prefs:{...state.prefs,...body}};
    if (path === "/api/memory" && options.method === "POST") state.memory.learned_facts.push({id:"fact",text:body.text,category:"general"});
    if (path === "/api/tasks" && options.method === "POST") state.tasks.push({id:"task",title:body.title,wave:body.wave,status:"open",priority:"medium"});
    if (path === "/api/modules") state = {...state,modules:[...state.modules,{...body,id:"fixture",enabled:true}]};
    const data = path === "/api/command" ? {...state,reply:"Ready",conversation:[{reply:"Ready"}]} : state;
    return {ok:true,json:async()=>data};
  });
  return {page,browser,fetcher,byId,root,sections,dock,adds};
}

describe("device layout", () => {
  it("uses viewport, coarse pointer or mobile user agent in auto mode", () => {
    const {browser} = fixture();
    expect(detectDeviceMode(browser)).toBe("desktop");
    browser.innerWidth = 900;
    expect(detectDeviceMode(browser)).toBe("mobile");
    browser.innerWidth = 901;
    expect(detectDeviceMode(browser)).toBe("desktop");
    browser.matchMedia.mockReturnValue({matches:true});
    expect(detectDeviceMode(browser)).toBe("mobile");
    expect(browser.matchMedia).toHaveBeenCalledWith("(pointer: coarse)");
    browser.matchMedia.mockReturnValue({matches:false});
    browser.navigator.userAgent = "Mozilla iPhone";
    expect(detectDeviceMode(browser)).toBe("mobile");
    expect(detectDeviceMode(browser, "desktop")).toBe("desktop");
    browser.navigator.userAgent = "Desktop";
    expect(detectDeviceMode(browser, "mobile")).toBe("mobile");
  });

  it("loads the cached layout, restores the server preference, and reacts to resize and orientation", async () => {
    const f = fixture("auto", "mobile");
    mount(f.page, f.browser, f.fetcher);
    expect(f.root.dataset.deviceMode).toBe("mobile");
    await vi.waitFor(() => expect(f.root.dataset.deviceMode).toBe("desktop"));
    const handler = name => f.browser.addEventListener.mock.calls.find(([event]) => event === name)[1];
    f.browser.innerWidth = 390;
    handler("resize")();
    expect(f.root.dataset.deviceMode).toBe("mobile");
    f.browser.innerWidth = 1000;
    handler("orientationchange")();
    expect(f.root.dataset.deviceMode).toBe("desktop");
  });

  it("persists each Settings override and ignores resizing while forced", async () => {
    const f = fixture();
    f.browser.innerWidth = 390;
    mount(f.page, f.browser, f.fetcher);
    await vi.waitFor(() => expect(f.byId("summary").textContent).toBe("Ready"));
    f.dock[6].click();
    const controls = f.byId("view-modes").children;
    expect(controls.map(node=>node.textContent)).toEqual(["Auto", "Mobile", "Desktop"]);
    const resize = f.browser.addEventListener.mock.calls.find(([name])=>name === "resize")[1];
    for (const [index, width, expected] of [[2,390,"desktop"], [1,1440,"mobile"], [0,1440,"desktop"]]) {
      const node = controls[index];
      await node.click();
      f.browser.innerWidth = width;
      resize();
      expect(f.root.dataset.deviceMode).toBe(expected);
      expect(node.attributes["aria-pressed"]).toBe("true");
      expect(controls.filter(item=>item.attributes["aria-pressed"] === "true")).toEqual([node]);
      expect(f.fetcher).toHaveBeenCalledWith("/api/prefs", expect.objectContaining({body:JSON.stringify({view_mode:node.dataset.viewMode})}));
      expect(f.browser.localStorage.setItem).toHaveBeenLastCalledWith("jarvis-view-mode",node.dataset.viewMode);
    }
  });
});

describe("mounted command center", () => {
  it("submits both text forms with CSRF and renders replies", async () => {
    const f = fixture(); mount(f.page,f.browser,f.fetcher);
    for (const id of ["top-command", "live-command"]) {
      f.byId(id).elements.text.value = "status";
      await f.byId(id).submit();
      expect(f.fetcher).toHaveBeenCalledWith("/api/command",expect.objectContaining({method:"POST",headers:expect.objectContaining({"X-CSRF-Token":"fixture-csrf"}),body:JSON.stringify({text:"status",channel:"text"})}));
      expect(f.byId(id).elements.text.value).toBe("");
    }
    expect(f.byId("conversation").children).toHaveLength(1);
  });
  it("opens both creator flows and saves their registry kinds", async () => {
    const f = fixture(); mount(f.page,f.browser,f.fetcher);
    for (const [i, kind] of ["ops_watch", "daily_module"].entries()) {
      f.adds[i].click(); expect(f.byId("module-dialog").open).toBe(true);
      f.byId("module-form").elements.name.value = "Workshop";
      await f.byId("module-form").submit();
      expect(f.fetcher).toHaveBeenCalledWith("/api/modules",expect.objectContaining({body:JSON.stringify({kind,name:"Workshop",status:"Ready"})}));
      expect(f.byId("module-dialog").open).toBe(false);
    }
  });
  it("switches focus, relocks the vault on exit and persists settings", async () => {
    const f = fixture(); mount(f.page,f.browser,f.fetcher);
    f.dock[5].click(); expect(f.sections.filter(n=>!n.hidden).map(n=>n.dataset.section)).toEqual(["vault"]);
    f.dock[6].click(); expect(f.byId("financial-lock").listeners.click).toHaveBeenCalled();
    expect(f.sections.filter(n=>!n.hidden).map(n=>n.dataset.section)).toEqual(["settings"]);
    for (const node of f.byId("themes").children) {
      await node.click();
      expect(f.root.dataset.theme).toBe(node.dataset.theme);
      expect(f.fetcher).toHaveBeenCalledWith("/api/prefs",expect.objectContaining({body:JSON.stringify({theme:node.dataset.theme})}));
      expect(f.browser.localStorage.setItem).toHaveBeenLastCalledWith("jarvis-theme",node.dataset.theme);
    }
  });
});


it("submits the Council target and shows Thinking until the response arrives", async () => {
  const f = fixture();
  mount(f.page, f.browser, f.fetcher);
  await vi.waitFor(() => expect(f.byId("summary").textContent).toBe("Ready"));
  expect(f.byId("council-form").hidden).toBe(true);
  f.dock[1].click();
  expect(f.byId("council-form").hidden).toBe(false);
  f.byId("council-target").value = "grok";
  f.byId("council-input").value = "Explain tides";
  let finish;
  f.fetcher.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  const pending = f.byId("council-form").submit();
  expect(f.byId("voice-note").textContent).toBe("Thinking...");
  expect(f.byId("council-reply").textContent).toBe("Thinking...");
  expect(f.byId("council-ask").disabled).toBe(true);
  expect(f.fetcher).toHaveBeenCalledWith("/api/command", expect.objectContaining({
    body: JSON.stringify({text:"Explain tides",channel:"text",target:"grok"})
  }));
  finish({ok:true,json:async()=>({
    reply:"Tides are caused by gravity.",door:"Grok CLI",model:"Grok CLI",
    summary:{text:"Ready",pending_approvals:0,kill_active:false},
    conversation:[{command:"Explain tides",reply:"Tides are caused by gravity.",door:"Grok CLI"}]
  })});
  await pending;
  expect(f.byId("voice-note").textContent).toBe("");
  expect(f.byId("council-ask").disabled).toBe(false);
  expect(f.byId("council-reply").children.map(node=>node.textContent)).toEqual(["Grok CLI","Tides are caused by gravity."]);
  expect(f.byId("conversation").children).toHaveLength(1);
  f.dock[0].click();
  expect(f.byId("council-form").hidden).toBe(true);
});

it("keeps Stage 12 tools in focused views and submits local forms", async () => {
  const f = fixture();
  mount(f.page, f.browser, f.fetcher);
  await vi.waitFor(() => expect(f.byId("memory-summary").textContent).toContain("Owner"));
  expect(f.sections.find(n => n.dataset.section === "tasks").hidden).toBe(true);
  f.dock.find(n => n.dataset.view === "settings").click();
  f.byId("memory-form").elements.text.value = "Prefer concise replies";
  await f.byId("memory-form").submit();
  expect(f.fetcher).toHaveBeenCalledWith("/api/memory", expect.objectContaining({method:"POST"}));
  expect(f.byId("memory-list").children).toHaveLength(1);
  f.dock.find(n => n.dataset.view === "waves").click();
  expect(f.sections.find(n => n.dataset.section === "tasks").hidden).toBe(false);
  expect(f.sections.find(n => n.dataset.section === "settings").hidden).toBe(true);
  f.byId("task-form").elements.title.value = "Review clips";
  await f.byId("task-form").submit();
  expect(f.fetcher).toHaveBeenCalledWith("/api/tasks", expect.objectContaining({method:"POST"}));
  expect(f.byId("task-list").children).toHaveLength(1);
});
