/* global document, window, fetch */
import {mountAgentHub, callTarget} from "./agent_hub.js";
export const themes = {
  "stark-gold-ice": "Stark Gold & Ice", "stealth-pine": "Stealth Pine & Champagne",
  "royal-sapphire": "Royal Sapphire", "emerald-jade": "Deep Emerald Jade",
  "mk85-ruby": "Mk 85 Ruby & Gold", "platinum-chrome": "Platinum Chrome"
};

export function applyTheme(root, storage, theme) {
  if (!Object.hasOwn(themes, theme)) return false;
  root.dataset.theme = theme;
  try { storage.setItem("jarvis-theme", theme); } catch { /* storage may be disabled */ }
  return true;
}

const viewModes = {auto: "Auto", mobile: "Mobile", desktop: "Desktop"};

export function detectDeviceMode(browser, preference = "auto") {
  if (preference === "mobile" || preference === "desktop") return preference;
  const mobile = browser.innerWidth <= 900 ||
    browser.matchMedia?.("(pointer: coarse)").matches ||
    /iPhone|iPad|iPod|Android|Mobile/i.test(browser.navigator?.userAgent || "");
  return mobile ? "mobile" : "desktop";
}

export function createVoice(browser, update, send) {
  let active = false, muted = false, recognition, phase = "idle";
  const synth = browser.speechSynthesis;
  function report(state, note = "") {
    phase = state;
    update(state, active, muted, note);
  }
  function end() {
    active = false;
    const session = recognition;
    recognition = undefined;
    session?.abort();
    synth?.cancel();
    report("idle");
  }
  function fallback(note) { end(); report("idle", note); }
  function listen(session) {
    if (!active || recognition !== session) return;
    session.ended = false;
    report("listening");
    try { session.start(); } catch { fallback("Microphone unavailable. You can type instead."); }
  }
  function finish(session) {
    if (!active || recognition !== session || !session.pending) return;
    session.pending = false;
    if (session.ended) listen(session);
    else report("listening");
  }
  function start() {
    if (active) { end(); return; }
    const Recognition = browser.SpeechRecognition || browser.webkitSpeechRecognition;
    if (!Recognition || browser.isSecureContext === false) {
      report("idle", "Voice recognition unavailable here. You can type instead.");
      return;
    }
    try { recognition = new Recognition(); } catch { report("idle", "Microphone unavailable. You can type instead."); return; }
    const session = recognition;
    active = true;
    session.lang = "en-US";
    session.continuous = false;
    if ("processLocally" in session) session.processLocally = true;
    session.onerror = () => { if (recognition === session) fallback("Voice unavailable or permission denied. You can type instead."); };
    session.onend = () => {
      session.ended = true;
      if (!session.pending) listen(session);
    };
    session.onresult = async event => {
      if (!active || recognition !== session) return;
      session.pending = true;
      report("thinking");
      try {
        const reply = await send(event.results[0][0].transcript, "voice");
        if (!active || recognition !== session) return;
        if (!muted && synth && browser.SpeechSynthesisUtterance) {
          report("speaking");
          const speech = new browser.SpeechSynthesisUtterance(reply);
          speech.onend = speech.onerror = () => finish(session);
          synth.speak(speech);
        } else finish(session);
      } catch { if (recognition === session) fallback("Command unavailable. You can type instead."); }
    };
    listen(session);
  }
  function mute() {
    muted = !muted;
    if (muted && phase === "speaking") {
      synth?.cancel();
      finish(recognition);
    }
    report(phase);
  }
  return {start, end, mute};
}

export function visibleSections(view) {
  return {home: ["council", "watches", "live", "waves", "modules", "hardware", "mode", "kill", "opensky", "vault"],
    council: ["council", "watches"], waves: ["waves", "tasks"], approvals: ["approvals"],
    hardware: ["hardware", "mode", "kill", "opensky"], vault: ["vault"], settings: ["settings"], "agent-hub": ["agent-hub"]}[view] || [];
}

export function commandPayload(text, channel = "text") {
  return {text: text.trim(), channel};
}

export function modulePayload(kind, name, status) {
  return {kind, name: name.trim(), status};
}

export function mount(page, browser, fetcher) {
  const byId = id => page.getElementById(id);
  const all = selector => Array.from(page.querySelectorAll(selector));
  const csrf = page.querySelector('meta[name="csrf-token"]').content;
  const root = page.documentElement;
  let view = "home", moduleKind = "daily_module", snapshot, themeChanged = false;
  let busy = false, thinking = false, conversationVersion = 0, viewMode = "auto", layoutPending = false;
  let agentHub;

  function updateDeviceMode() {
    root.dataset.deviceMode = detectDeviceMode(browser, viewMode);
  }
  function applyViewMode(mode) {
    if (!Object.hasOwn(viewModes, mode)) return;
    viewMode = mode;
    updateDeviceMode();
    try { browser.localStorage.setItem("jarvis-view-mode", mode); } catch { /* optional cache */ }
    all("#view-modes button").forEach(node => node.setAttribute("aria-pressed", String(node.dataset.viewMode === mode)));
  }
  function element(tag, content, className) {
    const node = page.createElement(tag);
    if (content !== undefined) node.textContent = content;
    if (className) node.className = className;
    return node;
  }
  function button(label, action) {
    const node = element("button", label);
    node.type = "button";
    node.addEventListener("click", action);
    return node;
  }
  function notice(message) { byId("notice").textContent = message; }
  async function request(path, method = "GET", body) {
    const options = {method, credentials: "same-origin", cache: "no-store", redirect: "error"};
    if (method !== "GET") {
      options.headers = {"X-CSRF-Token": csrf, "Content-Type": "application/json"};
      options.body = JSON.stringify(body || {});
    }
    const response = await fetcher(path, options);
    if (!response.ok) throw new Error("Request unavailable");
    return response.json();
  }
  async function action(path, method, data, success) {
    try { const result = await request(path, method, data); notice(success || result.message || "Updated"); await refresh(); return result; }
    catch { notice("Request unavailable. Please try again."); return null; }
  }
  function dock(next) {
    if (view === "vault" || next !== "vault" && next !== "home") byId("financial-lock").click();
    view = next;
    byId("cockpit").dataset.view = next;
    byId("vault-controls").hidden = next !== "vault";
    byId("council-form").hidden = next !== "council";
    byId("open-vault").disabled = next === "vault";
    setConversation(false);
    const visible = visibleSections(next);
    all("[data-section]").forEach(node => { node.hidden = !visible.includes(node.dataset.section); });
    all(".dock [data-view]").forEach(node => {
      if (node.dataset.view === next) node.setAttribute("aria-current", "page"); else node.removeAttribute("aria-current");
    });
    if (next === "agent-hub") {
      if (agentHub) agentHub.refresh();
      else agentHub = mountAgentHub(page, browser, fetcher);
    }
  }
  function icon(name) {
    const ns = "http://www.w3.org/2000/svg";
    if (!page.createElementNS) return element("span", "", "icon");
    const svg = page.createElementNS(ns, "svg");
    const use = page.createElementNS(ns, "use");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    use.setAttribute("href", `#icon-${name}`);
    svg.append(use);
    return svg;
  }
  function row(name, status, detail, progress, symbol) {
    const node = element("div", undefined, "row"), line = element("div", undefined, "row-line");
    const pill = element("span", status, "status"); pill.dataset.status = status;
    if (symbol) line.append(icon(symbol));
    line.append(element("strong", name), pill); node.append(line);
    if (detail) node.append(element("p", detail, "detail"));
    if (typeof progress === "number" || progress === null) {
      const meter = element("progress", undefined, "meter");
      meter.max = 100;
      if (progress !== null) meter.value = progress;
      meter.setAttribute("aria-label", progress === null ? `${name}: usage unavailable` : name);
      node.append(meter);
    }
    return node;
  }
  function setConversation(open) {
    byId("transcript-popover").hidden = !open;
    byId("show-conversation").setAttribute("aria-expanded", String(open));
  }
  function showConversation(items) {
    const box = byId("conversation");
    if (!items.length) { box.replaceChildren(element("p", "Ask Jarvis about your system, waves or approvals.", "muted")); return; }
    box.replaceChildren(...items.map(item => {
      const p = element("p");
      if (item.command) p.append(element("span", `You · ${item.command}`, "conversation-command"));
      const door = item.door && item.door !== "Jarvis" ? item.door : "";
      const label = door ? (door === "Local Ollama" ? "Jarvis" : "Council") + " \u00b7 " + door : "Jarvis";
      p.append(element("strong", label + "\n", "conversation-door"), page.createTextNode(item.reply));
      return p;
    }));
    box.scrollTop = box.scrollHeight;
  }
  function showSummary(summary) {
    byId("summary").textContent = summary.text.replace(/\. (?=\d+ approvals waiting\.)/, ".\n");
    byId("approve-nav").textContent = `Approve (${summary.pending_approvals})`;
    byId("kill-state").textContent = summary.kill_active ? "Active" : "Armed";
    byId("kill-state").dataset.status = summary.kill_active ? "Active" : "Armed";
    byId("kill").disabled = summary.kill_active;
    const resume = byId("resume-runtime");
    if (resume) resume.hidden = !summary.kill_active;
  }
  function draw(data) {
    snapshot = data;
    showSummary(data.summary);
    const councilSymbols = ["terminal", "orbit", "spark", "hardware", "layers", "spark"];
    byId("council-list").replaceChildren(...data.council.map((c, i) => {
      const status = c.status === "Available" ? "Ready" : c.status === "Unavailable" ? "Offline" : c.status;
      const nodes = c.name === "Local Ollama" && c.detail.match(/^(\d+) healthy nodes/);
      const metric = c.name === "Local Ollama" && status === "Ready" ? (c.model_count ? `${c.model_count} Models` : `${c.healthy ?? nodes?.[1] ?? 0} Nodes`) :
        (c.name === "Codex CLI" || c.name === "Grok CLI" || c.name === "Gemini CLI") ? status : c.usage !== null ? `${c.usage}% ${c.name === "Tier 3 Overflow" ? "day" : "wk"}` : nodes && status === "Ready" ? `${nodes[1]} Nodes` : status;
      const node = row(c.name, metric, null, c.usage, councilSymbols[i]);
      node.title = `${c.status} · ${c.detail}${c.usage === null ? " · Usage unavailable" : ""}`;
      return node;
    }));
    const watchSymbols = {"Wave 1 Clipping":"film", "Vehicle Watch":"truck", "Supplies Watch":"paw", "Tech Digest & Learning":"news"};
    byId("watches").replaceChildren(...data.ops_watches.map(w => row(w.name, w.status, null, undefined, watchSymbols[w.name] || "orbit")));
    byId("waves").replaceChildren(...data.income_waves.map(w => {
      const node = row(w.name, `${w.progress}%`, null, w.progress);
      node.title = w.status;
      if (view === "waves") {
        const edit = element("input"); edit.type = "number"; edit.min = 0; edit.max = 100; edit.value = w.progress; edit.setAttribute("aria-label", `Progress for ${w.name}`);
        const status = element("select"); for (const value of ["Ready", "Live", "Waiting", "Daily", "Planned", "Paused", "Complete"]) { const option = element("option", value); status.append(option); } status.value = w.status;
        const save = button("Save", () => action("/api/waves/progress", "POST", {id:w.id, progress:Number(edit.value), status:status.value}));
        const controls = element("div", undefined, "action-bar"); controls.append(edit, status, save); node.append(controls);
      }
      return node;
    }));
    const tileSymbols = {Calendar:"calendar", Inbox:"inbox", Finance:"finance", "Project App":"driver", Notes:"notes", "Smart Home":"home"};
    byId("tiles").replaceChildren(...data.modules.filter(m => m.kind === "daily_module" && m.enabled).map(m => {
      const tile = element("button", undefined, "tile");
      tile.type = "button";
      tile.append(icon(tileSymbols[m.name] || "layers"), element("strong", m.name));
      tile.addEventListener("click", () => {
        if (m.name === "Finance") { dock("vault"); notice("Owner Private Vault"); return; }
        send(m.name + " status").catch(() => notice(m.name + ": " + m.status));
      });
      return tile;
    }), byId("add-tile"));
    const h = data.hardware, display = value => value ?? "N/A";
    const healthLabel = h.health_percent === null ? "N/A" : `${h.health_percent}%`;
    byId("health-value").textContent = healthLabel;
    byId("health-value").setAttribute("aria-label", `System health: ${healthLabel}`);
    byId("health-arc").setAttribute("stroke-dasharray", `${h.health_percent ?? 0} 100`);
    byId("hardware").replaceChildren(
      element("p", `GPU ${h.gpu_temp === null ? "N/A" : `${h.gpu_temp} °C`}`),
      element("p", `RAM ${display(h.ram_used_gb)}/${display(h.ram_total_gb)} GB`),
      element("p", `Tailscale ${h.tailscale}`),
      ...(view === "hardware" ? [element("p", `CPU ${display(h.cpu_percent)}${h.cpu_percent === null ? "" : "%"}`, "cpu-detail")] : [])
    );
    byId("approvals").replaceChildren(...(data.approvals.length ? data.approvals.map(a => {
      const node = row(a.label, "Waiting", "Review the original action before granting approval.");
      node.append(button("Approve", () => { if (browser.confirm("Approve this previously reviewed action?")) action("/api/approvals/decide", "POST", {id:a.id, decision:"approve"}); }), button("Reject", () => action("/api/approvals/decide", "POST", {id:a.id, decision:"reject"})));
      return node;
    }) : [element("p", "No pending approvals.", "muted")]));
    byId("manager").replaceChildren(...data.modules.map(m => {
      const node = row(m.name, m.enabled ? "Enabled" : "Disabled", m.kind === "ops_watch" ? "Watch" : "Daily module");
      node.append(button(m.enabled ? "Disable" : "Enable", () => action(`/api/modules/${m.id}`, "PATCH", {enabled: !m.enabled})), button("Delete", () => { if (browser.confirm(`Delete ${m.name}?`)) action(`/api/modules/${m.id}`, "DELETE"); })); return node;
    }));
    if (data.memory) {
      const profile = data.memory.owner_profile;
      byId("memory-summary").textContent = [profile.name, profile.location, profile.machine,
        profile.communication_style, profile.operating_style, data.memory.mission_and_waves.summary].join(" · ");
      byId("memory-list").replaceChildren(...data.memory.learned_facts.map(fact => {
        const node = row(fact.text, fact.category);
        node.append(button("Forget", () => action(`/api/memory/${fact.id}`, "DELETE")));
        return node;
      }));
    }
    if (data.tasks) {
      byId("task-list").replaceChildren(...data.tasks.map(task => {
        const node = row(task.title, `Wave ${task.wave} · ${task.status}`, task.priority);
        node.append(button(task.status === "done" ? "Open" : "Done", () =>
          action(`/api/tasks/${task.id}`, "PATCH", {status: task.status === "done" ? "open" : "done"})),
        button("Delete", () => action(`/api/tasks/${task.id}`, "DELETE")));
        return node;
      }));
    }
    showConversation(data.conversation);
    if (!layoutPending && data.prefs.view_mode !== viewMode) applyViewMode(data.prefs.view_mode || "auto");
    if (!themeChanged) applyTheme(root, browser.localStorage, data.prefs.theme);
    all("#themes button").forEach(node => node.setAttribute("aria-pressed", String(node.dataset.theme === root.dataset.theme)));
  }
  async function refresh() {
    if (busy || thinking) return;
    busy = true;
    const version = conversationVersion;
    try {
      const data = await request("/api/command-center");
      if (version === conversationVersion) draw(data);
    }
    catch { byId("summary").textContent = "Runtime unavailable."; byId("kill-state").textContent = "Unknown"; byId("kill-state").dataset.status = "Unknown"; byId("kill").disabled = true; }
    finally { busy = false; }
  }
  async function send(text, channel = "text", target) {
    const payload = commandPayload(text, channel);
    if (!payload.text || thinking) return "";
    const agent = callTarget(payload.text);
    if (!target && (view === "agent-hub" || agent)) {
      thinking = true;
      try {
        dock("agent-hub");
        const result = await agentHub.update("message", {...payload, target:agent || "active"});
        if (!result) return "";
        notice(result.reply || result.result);
        return result.reply;
      } finally {
        thinking = false;
      }
    }
    if (target) payload.target = target;
    if (!target) setConversation(true);
    thinking = true;
    conversationVersion++;
    byId("voice-note").textContent = "Thinking...";
    byId("council-ask").disabled = true;
    if (target) byId("council-reply").textContent = "Thinking...";
    try {
      const reply = await request("/api/command", "POST", payload);
      if (snapshot) snapshot = {...snapshot, summary:reply.summary, conversation:reply.conversation};
      showSummary(reply.summary); showConversation(reply.conversation);
      if (target) {
        const card = byId("council-reply");
        const label = reply.door === reply.model ? reply.door : [reply.door, reply.model].filter(Boolean).join(" \u00b7 ");
        card.replaceChildren(element("strong", label, "conversation-door"), element("p", reply.reply));
      }
      return reply.reply;
    } finally {
      thinking = false;
      byId("voice-note").textContent = "";
      byId("council-ask").disabled = false;
    }
  }
  byId("council-form").addEventListener("submit", async event => {
    event.preventDefault();
    const input = byId("council-input");
    if (thinking || !input.value.trim()) return;
    const text = input.value;
    input.value = "";
    try { await send(text, "text", byId("council-target").value); }
    catch { byId("council-reply").textContent = "Council unavailable. Please try again."; }
  });
  byId("clear-conversation").addEventListener("click", async () => {
    if (thinking) return;
    conversationVersion++;
    try {
      const state = await request("/api/conversation/clear", "POST", {});
      if (snapshot) snapshot = {...snapshot, conversation:state.conversation};
      showConversation(state.conversation);
      byId("council-reply").replaceChildren();
    } catch { notice("Conversation could not be cleared."); }
  });
  for (const id of ["top-command", "live-command"]) byId(id).addEventListener("submit", async event => {
    event.preventDefault(); const input = event.currentTarget.elements.text;
    if (thinking || !input.value.trim()) return;
    const text = input.value; input.value = "";
    try { await send(text); } catch { notice("Command unavailable. Please try again."); }
  });
  for (const id of ["top-command", "live-command"]) byId(id).addEventListener("input", () => setConversation(true));
  byId("show-conversation").addEventListener("click", () => setConversation(byId("transcript-popover").hidden));
  byId("close-conversation").addEventListener("click", () => setConversation(false));
  byId("open-vault").addEventListener("click", () => dock("vault"));
  const modeToggle = byId("mode-toggle");
  if (browser.MutationObserver) {
    const reflectMode = () => {
      const lite = byId("mode-status").textContent.startsWith("Lite Mode enabled");
      modeToggle.dataset.lite = String(lite);
      modeToggle.setAttribute("aria-label", modeToggle.textContent);
      modeToggle.setAttribute("aria-pressed", String(lite));
    };
    new browser.MutationObserver(reflectMode).observe(byId("mode-status"), {childList:true, subtree:true, characterData:true});
    reflectMode();
  }
  const voice = createVoice(browser, (state, active, muted, note) => {
    byId("waveform").dataset.state = state; byId("voice-state").textContent = state[0].toUpperCase() + state.slice(1);
    byId("mute").hidden = !active; byId("mute").textContent = muted ? "Unmute" : "Mute";
    byId("end-call").hidden = !active; byId("voice-note").textContent = thinking ? "Thinking..." : note;
    all(".voice-trigger span").forEach(node => { node.textContent = active ? "End Call" : "Talk to Jarvis"; });
  }, send);
  all(".voice-trigger").forEach(node => node.addEventListener("click", () => { setConversation(true); voice.start(); }));
  byId("mute").addEventListener("click", voice.mute); byId("end-call").addEventListener("click", voice.end);
  all(".dock [data-view]").forEach(node => node.addEventListener("click", () => { dock(node.dataset.view); if (snapshot) draw(snapshot); }));
  byId("approve-nav").addEventListener("click", () => dock("approvals"));
  all("[data-add]").forEach(node => node.addEventListener("click", () => { moduleKind = node.dataset.add; byId("module-title").textContent = moduleKind === "ops_watch" ? "Add Widget" : "Add Module"; byId("module-dialog").showModal(); }));
  all("[data-close]").forEach(node => node.addEventListener("click", () => byId(node.dataset.close).close()));
  byId("module-form").addEventListener("submit", async event => {
    event.preventDefault(); const form = event.currentTarget;
    if (await action("/api/modules", "POST", modulePayload(moduleKind, form.elements.name.value, form.elements.status.value))) { form.reset(); byId("module-dialog").close(); }
  });
  byId("memory-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    if (await action("/api/memory", "POST", {text: form.elements.text.value.trim()})) form.reset();
  });
  byId("task-form")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    if (await action("/api/tasks", "POST", {title: form.elements.title.value.trim(), wave: Number(form.elements.wave.value)})) form.reset();
  });
  byId("run-wave").addEventListener("click", () => action("/api/waves/run", "POST", {}));
  byId("kill").addEventListener("click", () => byId("kill-dialog").showModal());
  byId("confirm-kill").addEventListener("click", async () => { byId("kill-dialog").close(); await action("/api/control/kill", "POST", {}, "Kill switch activated"); if (browser.Event) page.dispatchEvent(new browser.Event("opensky-refresh")); });
  byId("resume-runtime")?.addEventListener("click", () => byId("resume-dialog").showModal());
  byId("confirm-resume")?.addEventListener("click", async () => { byId("resume-dialog").close(); await action("/api/scheduler/resume", "POST", {}, "Runtime resumed"); });
  try { applyTheme(root, browser.localStorage, browser.localStorage.getItem("jarvis-theme")); } catch { /* optional cache */ }
  byId("themes").replaceChildren(...Object.entries(themes).map(([id, label]) => {
    const node = button(label, async () => {
      themeChanged = true; applyTheme(root, browser.localStorage, id);
      all("#themes button").forEach(item => item.setAttribute("aria-pressed", String(item.dataset.theme === id)));
      if (!await action("/api/prefs", "POST", {theme:id})) { themeChanged = false; await refresh(); }
    }); node.dataset.theme = id; return node;
  }));
  try { viewMode = browser.localStorage.getItem("jarvis-view-mode") || "auto"; } catch { /* optional cache */ }
  if (!Object.hasOwn(viewModes, viewMode)) viewMode = "auto";
  byId("view-modes").replaceChildren(...Object.entries(viewModes).map(([id, label]) => {
    const node = button(label, async () => {
      if (layoutPending) return;
      const previous = viewMode;
      layoutPending = true;
      applyViewMode(id);
      const result = await action("/api/prefs", "POST", {view_mode:id});
      layoutPending = false;
      if (result) {
        if (snapshot) snapshot.prefs.view_mode = result.prefs.view_mode;
        applyViewMode(result.prefs.view_mode);
      } else {
        applyViewMode(previous);
        await refresh();
      }
    });
    node.dataset.viewMode = id;
    return node;
  }));
  applyViewMode(viewMode);
  browser.addEventListener("resize", updateDeviceMode);
  browser.addEventListener("orientationchange", updateDeviceMode);
  browser.matchMedia?.("(pointer: coarse)").addEventListener?.("change", updateDeviceMode);
  const clock = () => {
    const now = new Date();
    byId("clock").textContent = now.toLocaleTimeString([], {hour:"2-digit", minute:"2-digit"});
    byId("date").textContent = now.toLocaleDateString([], {month:"short", day:"numeric", weekday:"short"});
  };
  clock(); browser.setInterval(clock, 1000); browser.setInterval(() => { if (!page.hidden && view !== "waves") refresh(); }, 15000);
  browser.addEventListener("pagehide", voice.end);
  dock("home"); refresh();
  return {dock, send, refresh};
}

if (typeof document !== "undefined") mount(document, window, fetch);
