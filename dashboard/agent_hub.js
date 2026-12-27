export const callPhrase = /(?<![\p{L}\p{N}_])(?:hey,?\s+|@)(jarvis|claude|operator[\s_]*bot|dot|muse)(?![\p{L}\p{N}_])/iu;

export function callTarget(text) {
  const match = callPhrase.exec(text);
  return match ? match[1].toLowerCase().replace(/[\s_]+/g, "").replace("operatorbot", "operator_bot") : undefined;
}

export async function agentRequest(fetcher, csrf, action = "", body) {
  const options = {method: action ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error"};
  if (action) {
    options.headers = {"X-CSRF-Token": csrf, "Content-Type": "application/json"};
    options.body = JSON.stringify(body);
  }
  const response = await fetcher(`/api/agent-hub${action ? `/${action}` : ""}`, options);
  if (!response.ok) throw new Error("Agent Hub request unavailable");
  return response.json();
}

export function mountAgentHub(page, browser, fetcher) {
  const byId = id => page.getElementById(id);
  const csrf = page.querySelector('meta[name="csrf-token"]').content;
  const request = (action, body) => agentRequest(fetcher, csrf, action, body);
  let busy = false;
  let revision = 0;
  function node(tag, text) {
    const element = page.createElement(tag);
    element.textContent = text;
    return element;
  }
  function stream(id, items) {
    byId(id).replaceChildren(...items.slice().reverse().map(item => {
      const row = node("p", `${item.agent}${item.target ? ` → ${item.target}` : ""}${item.kind ? ` · ${item.kind}` : ""}: ${item.text}`);
      row.append(node("time", new Date(item.created_at).toLocaleString()));
      return row;
    }));
  }
  function render(state) {
    byId("agent-cards").replaceChildren(...state.agents.map(agent => {
      const button = node("button", agent.name);
      button.type = "button";
      button.disabled = busy;
      button.setAttribute("aria-pressed", String(agent.id === state.active_agent));
      button.append(node("strong", agent.status), node("small", agent.activity));
      if (agent.id === "claude") button.append(node("small", state.claude_guard_enabled ? "Guard locked" : "Guard unlocked"));
      if (["operator_bot", "dot", "muse"].includes(agent.id)) button.append(node("small", agent.configured ? "Bridge configured · local handoff" : "Local handoff only"));
      button.addEventListener("click", () => update("select", {active_agent:agent.id}));
      return button;
    }));
    byId("agent-guard").checked = state.claude_guard_enabled;
    stream("agent-room", state.shared_room);
    stream("agent-feed", state.activity_feed);
    byId("agent-playbook").replaceChildren(...state.playbook.map(item => node("li", item)));
  }
  async function refresh() {
    if (busy) return;
    const version = revision;
    try {
      const state = await request();
      if (version === revision) render(state);
    } catch { byId("agent-notice").textContent = "Agent Hub unavailable"; }
  }
  async function update(action, body) {
    if (busy) return false;
    let succeeded = false;
    busy = true;
    byId("agent-guard").disabled = true;
    for (const button of byId("agent-cards").children) button.disabled = true;
    revision++;
    try {
      const result = await request(action, body);
      byId("agent-notice").textContent = result.reply || "Updated";
      busy = false;
      revision++;
      render(result.snapshot || result);
      succeeded = true;
      return result;
    } catch {
      byId("agent-notice").textContent = "Request rejected or unavailable";
      return false;
    } finally {
      busy = false;
      byId("agent-guard").disabled = false;
      for (const button of byId("agent-cards").children) button.disabled = false;
      if (!succeeded) await refresh();
    }
  }
  async function send(target) {
    const input = byId("agent-text");
    const text = input.value.trim();
    if (!text) return;
    const approve = byId("agent-approve");
    if (await update("message", {text, target, approve_claude:approve.checked})) input.value = "";
    approve.checked = false;
  }
  byId("agent-message").addEventListener("submit", event => { event.preventDefault(); return send("active"); });
  byId("agent-broadcast").addEventListener("click", () => send("room"));
  byId("agent-guard").addEventListener("change", () => update("select", {claude_guard_enabled:byId("agent-guard").checked}));
  const timer = browser.setInterval(() => { if (!page.hidden && !byId("agent-hub").hidden) refresh(); }, 2000);
  browser.addEventListener("pagehide", () => browser.clearInterval(timer));
  refresh();
  return {refresh, send, update};
}
