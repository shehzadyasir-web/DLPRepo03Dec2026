// DataWarden legacy console - vanilla JS, no build step. All untrusted strings go through textContent (no innerHTML).
"use strict";
const $ = (s) => document.querySelector(s);
const state = { token: null, me: null, cursor: null, items: [], sel: new Set() };

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const can = (p) => state.me && state.me.permissions.includes(p);
const fmt = (ts) => (ts ? String(ts).replace("T", " ").replace(/\+00:00$|Z$/, " UTC").slice(0, 23) : "");

function store(k, v) { try { v === undefined ? sessionStorage.removeItem(k) : sessionStorage.setItem(k, v); } catch (e) { /* storage unavailable */ } }
function load(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } }

async function api(path, opts = {}, retried = false) {
  const headers = { Authorization: `Bearer ${state.token}` };
  let body = opts.body;
  if (body && typeof body !== "string") { headers["Content-Type"] = "application/json"; body = JSON.stringify(body); }
  const r = await fetch(path, { method: opts.method || "GET", headers, body });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && data.error === "step_up_required" && !retried) {
    await stepUp(data.method);                       // fresh MFA proof, then retry the action once
    return api(path, opts, true);
  }
  if (!r.ok) throw new Error(data.error || `${r.status}`);
  return data;
}

// unauthenticated JSON POST used by the sign-in steps (token = the step's single-purpose token)
async function authPost(path, payload, token) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch(path, { method: "POST", headers, body: JSON.stringify(payload || {}) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `${r.status}`);
  return data;
}

// ------------------------------------------------------------------ step-up (fresh MFA for sensitive actions)
function stepUp(method) {
  const dlg = $("#stepup");
  return new Promise((resolve, reject) => {
    $("#stepup-err").textContent = "";
    $("#stepup-code").value = "";
    const sso = method === "sso";
    $("#stepup-code").hidden = sso;
    $("#stepup-msg").textContent = sso ? "This action needs a fresh sign-in with your identity provider's MFA. You will return here; then repeat the action."
      : "This action needs a fresh two-step verification. Enter the code from your authenticator app.";
    $("#stepup-ok").textContent = sso ? "Re-authenticate" : "Verify";
    const done = (fn, v) => { $("#stepup-form").onsubmit = null; $("#stepup-cancel").onclick = null; dlg.close(); fn(v); };
    $("#stepup-cancel").onclick = () => done(reject, new Error("verification cancelled"));
    $("#stepup-form").onsubmit = async (e) => {
      e.preventDefault();
      if (sso) { ssoStart({ maxAge: 0 }); return; }
      try {
        await authPost("/api/auth/step-up", { code: $("#stepup-code").value.trim() }, state.token);
        done(resolve);
      } catch (err) { $("#stepup-err").textContent = err.message; }
    };
    dlg.showModal();
    $("#stepup-code").focus();
  });
}

// ------------------------------------------------------------------ login
async function showDevUsers() {
  try {
    const r = await fetch("/api/dev/users");
    if (!r.ok) return;
    const users = await r.json();
    const box = $("#dev-users");
    for (const [name, u] of Object.entries(users)) {
      if (u.roles.includes("ingest_service")) continue;
      box.append(h("button", { type: "button", onclick: () => login(u.token) }, name, h("small", {}, u.desc)));
    }
  } catch (e) { /* not in dev mode */ }
}

async function login(token) {
  state.token = token;
  try {
    state.me = await api("/api/me");
  } catch (e) {
    $("#login-error").textContent = "Sign-in failed: " + e.message;
    state.token = null; return;
  }
  store("dlp_token", token);
  $("#login").hidden = true; $("#tabs").hidden = false;
  document.body.classList.add("authed");
  const initials = state.me.username.split(/[.@\s_-]/).filter(Boolean).slice(0, 2).map((x) => x[0].toUpperCase()).join("");
  const who = $("#who"); who.replaceChildren(...[
    h("span", { class: "avatar", "aria-hidden": "true" }, initials || "?"),
    h("span", { class: "who-text", title: `${state.me.username}: ${state.me.roles.join(", ")}` }, `${state.me.username} · ${state.me.roles.join(", ")}` +
      (state.me.channels.length < 4 ? ` · channels: ${state.me.channels.join(", ")}` : "")),
    state.me.auth_method === "local-mfa" ? h("button", { class: "secondary", onclick: () => $("#account").showModal() }, "Account") : null,
    h("span", { class: `pill ${state.me.mfa ? "ok" : "bad"}`, title: `signed in via ${state.me.auth_method}` },
      state.me.mfa ? "MFA" : "no MFA (dev)"),
    h("button", { class: "secondary", onclick: logout }, "Sign out")].filter(Boolean));
  $("#load-fixtures").hidden = !(state.me.dev_mode && can("connector.manage"));
  renderViews();
  for (const b of document.querySelectorAll("#tabs button")) {
    const need = { overview: "incident.read", incidents: "incident.read", health: "incident.read", policy: "policy.read", audit: "audit.read", reports: "report.read",
      users: "user.manage", pci: "compliance.read", agents: "agent.manage" }[b.dataset.tab];
    b.hidden = need ? !can(need) : false;
  }
  const first = [...document.querySelectorAll("#tabs button")].find((b) => !b.hidden);
  showTab(first ? first.dataset.tab : "incidents");
}
function logout() {
  if (state.token && state.token.startsWith("dlps_")) {
    fetch("/api/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${state.token}` }, keepalive: true });
  }
  store("dlp_token");
  const cfg = state.authcfg && state.authcfg.oidc;
  if (cfg && cfg.end_session_endpoint && load("dlp_sso") === "1") {
    store("dlp_sso");
    const u = new URL(cfg.end_session_endpoint);
    u.searchParams.set("client_id", cfg.client_id);
    u.searchParams.set("post_logout_redirect_uri", location.origin + "/");
    location.assign(u.toString());
    return;
  }
  location.reload();
}

// ------------------------------------------------------------------ SSO: OIDC Authorization Code + PKCE (S256)
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function randomString(n = 32) { const a = new Uint8Array(n); crypto.getRandomValues(a); return b64url(a); }

async function ssoStart(opts = {}) {
  const cfg = state.authcfg.oidc;
  const verifier = randomString(48), st = randomString(16), nonce = randomString(16);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  store("pkce_verifier", verifier); store("pkce_state", st);
  const u = new URL(cfg.authorization_endpoint);
  for (const [k, v] of Object.entries({ response_type: "code", client_id: cfg.client_id, redirect_uri: location.origin + "/",
    scope: cfg.scope, state: st, nonce, code_challenge: challenge, code_challenge_method: "S256" })) u.searchParams.set(k, v);
  if (cfg.acr_values) u.searchParams.set("acr_values", cfg.acr_values);          // ask the IdP for MFA
  if (opts.maxAge === 0) { u.searchParams.set("max_age", "0"); u.searchParams.set("prompt", "login"); }
  location.assign(u.toString());
}

async function ssoComplete(params) {
  const cfg = state.authcfg.oidc;
  history.replaceState(null, "", "/");
  if (params.get("error")) throw new Error(params.get("error_description") || params.get("error"));
  if (!params.get("state") || params.get("state") !== load("pkce_state")) throw new Error("SSO state mismatch - please retry");
  const body = new URLSearchParams({ grant_type: "authorization_code", code: params.get("code"),
    redirect_uri: location.origin + "/", client_id: cfg.client_id, code_verifier: load("pkce_verifier") || "" });
  store("pkce_state"); store("pkce_verifier");
  const r = await fetch(cfg.token_endpoint, { method: "POST", body, headers: { "Content-Type": "application/x-www-form-urlencoded" } });
  const t = await r.json().catch(() => ({}));
  if (!r.ok || !t.access_token) throw new Error(t.error_description || t.error || `token endpoint ${r.status}`);
  store("dlp_sso", "1");
  await login(t.access_token);
}

async function initAuth() {
  try { state.authcfg = await (await fetch("/api/auth/config")).json(); } catch (e) { state.authcfg = { static_tokens: true }; }
  const oidc = state.authcfg && state.authcfg.oidc;
  $("#sso-box").hidden = !oidc;
  $("#token-form").hidden = $("#token-hint").hidden = $("#dev-users").hidden = !state.authcfg.static_tokens;
  $("#pw-form").hidden = !state.authcfg.local_accounts;
  initLocalLogin();
  if (oidc) $("#sso-login").addEventListener("click", () => ssoStart().catch((e) => { $("#login-error").textContent = e.message; }));
  const params = new URLSearchParams(location.search);
  if (oidc && (params.get("code") || params.get("error"))) {
    try { await ssoComplete(params); } catch (e) { $("#login-error").textContent = "Sign-in failed: " + e.message; }
    return true;
  }
  return false;
}

// ------------------------------------------------------------------ theme (per-viewer convenience; works without storage)
function applyTheme(t) {
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
function toggleTheme() {
  const cur = document.documentElement.dataset.theme
    || (window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const next = cur === "dark" ? "light" : "dark";
  applyTheme(next);
  try { localStorage.setItem("dlp_theme", next); } catch (e) { /* storage unavailable */ }
}
try { applyTheme(localStorage.getItem("dlp_theme")); } catch (e) { /* storage unavailable */ }

// ------------------------------------------------------------------ tabs
const PAGES = {
  overview: ["Overview", "Queue-first: open cases, what happened on the PC, and what would have happened if a gateway existed."],
  incidents: ["Incidents", "Case queue: filter, assign, investigate and close. Outcomes say whether data left the PC or only would have if a gateway existed."],
  reports: ["Reports", "Trends, top rules and users for a date range. Export as CSV or print to PDF."],
  policy: ["Policy", "Active rules, two-person change control, and Test this sample (classifier preview)."],
  health: ["Health & coverage", "What is actually covered: connectors, fail-open misses, unsigned builds, USB post-write, and channel limits."],
  agents: ["Endpoint agents", "Windows agents (console vs installed service), enrollment, signed releases and approval codes. Policy user groups come from a directory file dump, not live IdP sync."],
  pci: ["Compliance", "Malaysia PDPA, BNM RMiT evidence and PCI DSS v4.0.1 control status."],
  audit: ["Audit log", "Tamper-evident record of every sign-in, change and data access (hash-chained)."],
  users: ["Users", "Console accounts, roles, MFA. Policy groups are loaded from a JSON/SCIM file dump, not live directory sync."],
};
function showTab(name) {
  for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === name);
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== `view-${name}`;
  const [title, sub] = PAGES[name] || [name, ""];
  $("#page-title").textContent = title; $("#page-sub").textContent = sub;
  document.title = `${title} · DataWarden`;
  closeDrawer();
  ({ overview: refreshOverview, incidents: refreshIncidents, policy: refreshPolicy, health: refreshHealth, audit: refreshAudit,
     reports: () => window.DLPReports.show(), users: refreshUsers,
     pci: () => { refreshRmit(); refreshPdpa(); refreshPci(); }, agents: refreshAgents })[name]();
}

// ------------------------------------------------------------------ incidents
const VIEW_FIELDS = [["channel", "#f-channel"], ["severity", "#f-severity"], ["status", "#f-status"],
  ["outcome", "#f-outcome"], ["assignee", "#f-assignee"], ["q", "#f-q"]];
const INC_COLS = 10;
const QUEUES = [
  { id: "active", label: "Open queue", status: "open,in_progress", count: "active" },
  { id: "unassigned", label: "Unassigned", status: "open,in_progress", assignee: "__unassigned__", count: "unassigned" },
  { id: "mine", label: "My cases", assignee: "__me__" },
  { id: "hot", label: "High & critical", status: "open,in_progress", severity: "critical,high", count: "high_critical" },
  { id: "onpc", label: "Happened on the PC", outcome: "blocked,removed_after_write,completed" },
  { id: "gateway", label: "Simulated (no gateway)", outcome: "not_verified" },
];
function qs() {
  const p = new URLSearchParams();
  for (const [k, id] of VIEW_FIELDS) {
    let v = $(id).value.trim();
    if (k === "assignee" && v === "__me__") v = state.me.username;
    if (v) p.set(k, v);
  }
  return p;
}
function filterValues() { return Object.fromEntries(VIEW_FIELDS.map(([k, sel]) => [k, $(sel).value.trim()])); }
function setFilters(vals) {
  for (const [k, sel] of VIEW_FIELDS) $(sel).value = (vals && vals[k]) || "";
}
function queueMatches(q) {
  const f = filterValues();
  const expect = { channel: "", severity: q.severity || "", status: q.status || "", outcome: q.outcome || "",
    assignee: q.assignee || "", q: "" };
  return VIEW_FIELDS.every(([k]) => (f[k] || "") === (expect[k] || ""));
}
function applyQueue(q) {
  setFilters({ status: q.status || "", severity: q.severity || "", outcome: q.outcome || "", assignee: q.assignee || "" });
}
function showIncidents(vals = {}) {
  setFilters(vals);
  showTab("incidents");
}
function clearIncidentFilters() { setFilters({}); refreshIncidents(); }
function emptyState(title, detail, extra) {
  return h("div", { class: "empty-state" }, h("h4", {}, title), detail ? h("p", {}, detail) : null, extra || null);
}
function errorBanner(msg) { return h("div", { class: "error-state", role: "alert" }, msg); }
function renderQueueChips(el, counts, jump) {
  if (!el) return;
  el.replaceChildren(...QUEUES.map((q) => {
    const n = q.count && counts ? counts[q.count] : null;
    const on = queueMatches(q);
    return h("button", { type: "button", class: `queue-chip${on ? " on" : ""}`, id: `${el.id}-${q.id}`,
      onclick: () => {
        if (on) setFilters({});
        else applyQueue(q);
        if (jump) showTab("incidents");
        else refreshIncidents();
      } }, h("span", { class: "t" }, q.label), n == null ? null : h("span", { class: "n" }, String(n)));
  }));
}

const SEVS = ["critical", "high", "medium", "low"];
function icon(name, cls = "ico") {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", cls);
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", `#i-${name}`);
  svg.append(use);
  return svg;
}
function sevBar(counts) {            // stacked bar of open incidents by severity (widths via CSSOM: CSP-safe)
  const total = SEVS.reduce((a, s) => a + (counts[s] || 0), 0);
  const bar = h("div", { class: "sevbar", title: SEVS.map((s) => `${s}: ${counts[s] || 0}`).join(" · ") });
  for (const s of SEVS) {
    if (!counts[s]) continue;
    const seg = h("span", { class: s });
    seg.style.width = `${(100 * counts[s]) / total}%`;
    bar.append(seg);
  }
  return bar;
}

async function refreshTiles() {
  const s = await api("/api/stats");
  const agg = {}, all = {};
  for (const r of s.rows) {
    agg[r.channel] = agg[r.channel] || { total: 0, open: 0, crit: 0, sev: {} };
    agg[r.channel].total += r.n;
    if (["open", "in_progress"].includes(r.status)) {
      agg[r.channel].open += r.n;
      agg[r.channel].sev[r.severity] = (agg[r.channel].sev[r.severity] || 0) + r.n;
      all[r.severity] = (all[r.severity] || 0) + r.n;
    }
    if (["critical", "high"].includes(r.severity) && r.status === "open") agg[r.channel].crit += r.n;
  }
  const total = Object.values(agg).reduce((a, b) => a + b.open, 0);
  const hot = (all.critical || 0) + (all.high || 0);
  const tiles = [h("div", { class: "tile primary clickable", role: "button", tabindex: "0",
    onclick: () => showIncidents({ status: "open,in_progress" }) }, icon("alert"),
    h("div", { class: "k" }, "Open incidents"), h("div", { class: "v" }, total),
    h("div", { class: "s" }, `${hot} high or critical · all visible channels`), sevBar(all))];
  for (const ch of ["network", "email", "endpoint", "cloud"]) {
    if (!state.me.channels.includes(ch)) continue;
    const a = agg[ch] || { total: 0, open: 0, crit: 0, sev: {} };
    tiles.push(h("div", { class: `tile ${a.crit ? "t-high" : "t-ok"} clickable`, role: "button", tabindex: "0",
      onclick: () => showIncidents({ channel: ch, status: "open,in_progress" }) },
      h("div", { class: "k" }, h("span", { class: `chan ${ch}` }, ch)),
      h("div", { class: "v" }, a.open), h("div", { class: "s" }, `${a.crit} high/critical open · ${a.total} total`), sevBar(a.sev)));
  }
  $("#tiles").replaceChildren(...tiles);
  renderQueueChips($("#inc-queue"), s.queue);
}

function incRow(i) {
  const [day, time] = fmt(i.event_ts).split(" ");
  const box = h("input", { type: "checkbox", class: "row-sel", "aria-label": `Select ${i.id}`, onclick: (e) => e.stopPropagation(),
    onchange: (e) => { e.target.checked ? state.sel.add(i.id) : state.sel.delete(i.id); updateBulk(); } });
  box.checked = state.sel.has(i.id);
  const user = i.user
    ? (i.user.includes("@") ? [i.user.split("@")[0], h("wbr"), "@" + i.user.split("@").slice(1).join("@")] : i.user)
    : h("span", { class: "muted" }, "—");
  const take = can("incident.update") && i.assignee !== state.me.username
    ? h("button", { class: "secondary compact", type: "button", title: "Assign to me",
      onclick: (e) => { e.stopPropagation(); takeIncident(i.id); } }, "Take")
    : (can("incident.update") && i.assignee === state.me.username
      ? h("span", { class: "muted" }, "Yours") : null);
  return h("tr", { class: `clickable sev-${i.severity}`, onclick: () => openIncident(i.id) },
    h("td", { class: "sel", onclick: (e) => e.stopPropagation() }, can("incident.update") ? box : null),
    h("td", {}, h("code", {}, i.id)),
    h("td", { class: "nowrap" }, h("span", { class: "cell-main" }, day || "—"), h("span", { class: "cell-sub" }, time ? `${time} UTC` : "")),
    h("td", {}, h("span", { class: `chan ${i.channel}` }, i.channel)),
    h("td", {}, h("span", { class: `sev ${i.severity}` }, i.severity)),
    h("td", { class: "col-subject" }, h("span", { class: "cell-main" }, user),
      h("span", { class: "cell-sub" }, i.destination || "—")),
    h("td", {}, i.rules.map((r) => h("span", { class: "pill", title: r.name }, r.id))),
    h("td", { title: `${i.desired_action} → ${i.effective_action} (${i.mode})` }, outcomePill(i),
      h("div", {}, i.simulated ? h("span", { class: "pill sim" }, "simulated") : null,
        h("span", { class: `pill ${i.mode}` }, i.mode))),
    h("td", {}, h("span", { class: `pill ${i.status === "open" ? "ACTION" : i.status === "resolved" ? "PASS" : ""}` },
      i.status.replace("_", " ")), h("span", { class: "cell-sub" }, i.assignee || "unassigned")),
    h("td", { class: "col-case", onclick: (e) => e.stopPropagation() }, take));
}
async function takeIncident(id) {
  try {
    await api(`/api/incidents/${id}/assign`, { method: "POST", body: { assignee: state.me.username } });
    await refreshIncidents();
  } catch (e) {
    $("#bulk-bar").hidden = false;
    $("#bulk-msg").textContent = e.message;
  }
}

const OUTCOME = { completed: ["FAIL", "completed"], removed_after_write: ["ACTION", "removed after write"],
  blocked: ["PASS", "blocked"], allowed_override: ["ACTION", "override"], not_verified: ["INFO", "not verified"] };
function outcomePill(i) {
  const [cls, label] = OUTCOME[i.outcome] || ["INFO", i.outcome || "—"];
  return h("span", { class: `pill ${cls}`, title: i.outcome_detail || "" }, label, i.offline ? " · offline" : "");
}

async function refreshIncidents(append = false) {
  const p = qs(); p.set("limit", "50");
  if (append && state.cursor) p.set("cursor", state.cursor);
  try {
    if (!append) await refreshTiles();
    const r = await api(`/api/incidents?${p}`);
    state.items = append ? state.items.concat(r.items) : r.items;
    state.cursor = r.next_cursor;
    if (!append) state.sel.clear();
    const empty = emptyState("No incidents in this queue",
      "Nothing matches the current filters. Clear them, pick another queue, or load synthetic fixtures in development.",
      h("div", { class: "row center" },
        h("button", { class: "secondary", type: "button", onclick: clearIncidentFilters }, "Clear filters"),
        state.me.dev_mode && can("connector.manage")
          ? h("button", { class: "secondary", type: "button", onclick: () => $("#load-fixtures").click() }, "Load synthetic fixtures")
          : null));
    $("#inc-body").replaceChildren(...(state.items.length ? state.items.map(incRow)
      : [h("tr", {}, h("td", { colspan: INC_COLS }, empty))]));
    $("#more").hidden = !state.cursor;
    $("#inc-count").textContent = `${state.items.length} shown`;
    updateBulk();
    renderViews();
  } catch (e) {
    $("#inc-body").replaceChildren(h("tr", {}, h("td", { colspan: INC_COLS }, errorBanner(e.message))));
  }
}

// ------------------------------------------------------------------ bulk actions on selected incidents
function updateBulk() {
  const n = state.sel.size;
  $("#bulk-bar").hidden = !(n && can("incident.update"));
  $("#bulk-count").textContent = `${n} selected`;
  $("#sel-all").checked = n > 0 && state.items.every((i) => state.sel.has(i.id));
  $("#sel-all").disabled = !can("incident.update");
}
async function runBulk(payload) {
  const msg = $("#bulk-msg");
  try {
    const r = await api("/api/incidents/bulk", { method: "POST", body: { ids: [...state.sel], ...payload } });
    msg.textContent = `${r.changed.length} changed${r.skipped.length ? `, ${r.skipped.length} skipped (no access)` : ""}`;
    await refreshIncidents();
    $("#bulk-bar").hidden = false; setTimeout(() => updateBulk(), 2500);
  } catch (e) { msg.textContent = e.message; }
}

// ------------------------------------------------------------------ saved filter views (this browser only)
function viewsKey() { return `dlp_views_${state.me ? state.me.username : ""}`; }
function loadViews() { try { return JSON.parse(localStorage.getItem(viewsKey()) || "{}"); } catch (e) { return {}; } }
function saveViews(v) { try { localStorage.setItem(viewsKey(), JSON.stringify(v)); return true; } catch (e) { return false; } }
function viewMatches(saved) {
  const f = filterValues();
  return VIEW_FIELDS.every(([k]) => (f[k] || "") === ((saved && saved[k]) || ""));
}
function matchingViewName() {
  const v = loadViews();
  return Object.keys(v).sort().find((name) => viewMatches(v[name])) || "";
}
function renderViews() {
  const sel = $("#f-views"), chip = $("#f-view-chip"), del = $("#f-view-delete");
  if (!sel) return;
  const v = loadViews();
  const names = Object.keys(v).sort();
  const current = matchingViewName();
  sel.replaceChildren(h("option", { value: "" }, names.length ? "Saved views…" : "No saved views"),
    ...names.map((name) => h("option", { value: name, selected: name === current }, name)));
  if (!chip || !del) return;
  if (current) {
    chip.hidden = false;
    chip.replaceChildren(h("span", { class: "t" }, "View"), h("b", {}, current));
    del.hidden = false;
    del.dataset.view = current;
  } else {
    chip.hidden = true;
    chip.replaceChildren();
    del.hidden = true;
    delete del.dataset.view;
  }
}
function applyView(name) {
  if (!name) { renderViews(); return; }
  const f = loadViews()[name];
  if (!f) return;
  setFilters(f);
  refreshIncidents();
}
function saveCurrentView() {
  const name = (($("#f-view-name").value || "").trim() || matchingViewName());
  if (!name) { $("#f-view-name").focus(); return; }
  const v = loadViews();
  v[name] = filterValues();
  if (!saveViews(v)) { alert("This browser does not allow saving views (storage blocked)."); return; }
  $("#f-view-name").value = "";
  renderViews();
}
function deleteCurrentView() {
  const name = $("#f-view-delete").dataset.view;
  if (!name) return;
  const v = loadViews();
  delete v[name];
  saveViews(v);
  renderViews();
}

// ------------------------------------------------------------------ overview (home page)
async function refreshOverview() {
  let o;
  try { o = await api("/api/overview"); } catch (e) { $("#ov-tiles").replaceChildren(h("p", { class: "error" }, e.message)); return; }
  const hot = (o.open_by_severity.critical || 0) + (o.open_by_severity.high || 0);
  const tiles = [
    h("div", { class: "tile primary clickable", role: "button", tabindex: "0",
      onclick: () => showIncidents({ status: "open,in_progress" }) }, icon("alert"),
      h("div", { class: "k" }, "Open incidents"), h("div", { class: "v" }, o.open_total),
      h("div", { class: "s" }, `${hot} high or critical`), sevBar(o.open_by_severity)),
    h("div", { class: `tile ${o.new_24h ? "t-high" : "t-ok"} clickable`, role: "button", tabindex: "0",
      onclick: () => showIncidents({}) }, h("div", { class: "k" }, "New in 24 hours"), h("div", { class: "v" }, o.new_24h),
      h("div", { class: "s" }, `${o.days.reduce((a, d) => a + d.n, 0)} in 14 days`))];
  const pc = o.happened_on_pc, gw = o.would_have_if_gateway;
  if (pc) {
    const bits = Object.entries(pc.by_outcome || {}).filter(([, n]) => n).map(([k, n]) => `${n} ${k.replace(/_/g, " ")}`);
    if (pc.allowed_override) bits.push(`${pc.allowed_override} allowed override`);
    tiles.push(h("div", { class: "tile t-ok clickable", id: "ov-on-pc", role: "button", tabindex: "0",
      onclick: () => showIncidents({ outcome: "blocked,removed_after_write,completed" }) },
      h("div", { class: "k" }, "Happened on the PC"),
      h("div", { class: "v" }, pc.total), h("div", { class: "s", title: pc.note },
        bits.join(" · ") || "none in 14 days", pc.last_24h ? ` · ${pc.last_24h} in 24 h` : "")));
  }
  if (gw) tiles.push(h("div", { class: "tile t-info clickable", id: "ov-gateway", role: "button", tabindex: "0",
    onclick: () => showIncidents({ outcome: "not_verified" }) },
    h("div", { class: "k" }, "If a gateway existed"),
    h("div", { class: "v" }, gw.total), h("div", { class: "s", title: gw.note },
      `not verified (no mail/proxy/cloud gateway)${gw.last_24h ? ` · ${gw.last_24h} in 24 h` : ""}`)));
  if (o.agents) {
    const none = !o.agents.active && !o.agents.retired;
    tiles.push(h("div", { class: `tile ${none ? "t-info" : o.agents.stale ? "t-crit" : "t-ok"} clickable`,
      id: "ov-agents", role: "button", tabindex: "0", onclick: () => showTab("agents") },
      h("div", { class: "k" }, "Endpoint agents"),
      h("div", { class: "v" }, none ? "0" : o.agents.active),
      h("div", { class: "s" }, none ? "None enrolled · test PCs only, not a live fleet"
        : `${o.agents.stale} silent · ${o.agents.tampered} with tamper events`)));
  }
  if (o.pci) {
    const s = o.pci.summary, assessed = o.pci.controls - (s.INFO || 0);
    tiles.push(h("div", { class: `tile ${s.FAIL ? "t-crit" : s.ACTION ? "t-med" : "t-ok"} clickable`, role: "button", tabindex: "0",
      onclick: () => showTab("pci") }, h("div", { class: "k" }, "PCI DSS controls passing"),
      h("div", { class: "v" }, `${assessed ? Math.round((100 * s.PASS) / assessed) : 0}%`), h("div", { class: "s" }, `${s.FAIL} fail · ${s.ACTION} need action`)));
  }
  if (o.security_24h) tiles.push(h("div", { class: `tile ${o.security_24h.total ? "t-med" : "t-ok"} clickable`, role: "button", tabindex: "0",
    onclick: () => showTab("audit") }, h("div", { class: "k" }, "Security events, 24 h"),
    h("div", { class: "v" }, o.security_24h.total), h("div", { class: "s", title: JSON.stringify(o.security_24h.by_action) },
      Object.entries(o.security_24h.by_action).map(([k, v]) => `${k} ${v}`).join(" · ") || "none")));
  if ("integrations" in o) tiles.push(h("div", { class: `tile ${!o.integrations ? "t-info" : o.integrations.failed ? "t-crit" : "t-ok"} clickable`,
    role: "button", tabindex: "0", onclick: () => showTab("health") },
    h("div", { class: "k" }, "Alerts and SIEM"), h("div", { class: "v" }, o.integrations ? o.integrations.sent : "off"),
    h("div", { class: "s" }, o.integrations ? `sent · ${o.integrations.failed} failed` : "not configured")));
  $("#ov-tiles").replaceChildren(...tiles);
  renderQueueChips($("#ov-queue"), o.queue, true);
  api("/api/health").then((hl) => {
    const box = $("#ov-coverage");
    if (box) box.replaceChildren(...coverageChips(hl, false));
  }).catch(() => { /* health is best-effort on Overview */ });
  // trend: one bar per day (heights via CSSOM: CSP-safe)
  const max = Math.max(1, ...o.days.map((d) => d.n));
  const bars = h("div", { class: "ovbars", role: "img", "aria-label": `New incidents per day: ${o.days.map((d) => `${d.day} ${d.n}`).join(", ")}` },
    ...o.days.map((d) => { const c = h("div", { class: "col" }); c.style.height = `${(100 * d.n) / max}%`;
      return h("div", { class: "b", title: `${d.day}: ${d.n}` }, h("span", { class: "n" }, d.n || ""), c); }));
  $("#ov-trend").replaceChildren(bars, h("div", { class: "ovdays" }, ...o.days.map((d, i) => h("span", {}, i % 2 ? "" : d.day.slice(5)))));
  const rmax = Math.max(1, ...o.top_rules.map((r) => r.open));
  $("#ov-rules").replaceChildren(...(o.top_rules.length ? o.top_rules.map((r) => {
    const fill = h("div", { class: "fill" }); fill.style.width = `${(100 * r.open) / rmax}%`;
    return h("div", { class: "hbar" }, h("div", { class: "lab", title: r.name }, `${r.id} · ${r.name}`), h("div", { class: "track" }, fill), h("div", { class: "val" }, r.open));
  }) : [h("p", { class: "muted" }, "No open incidents.")]));
  $("#ov-latest").replaceChildren(...(o.latest.length ? o.latest.map((i) => h("tr", { class: `clickable sev-${i.severity}`, onclick: () => openIncident(i.id) },
    h("td", {}, h("code", {}, i.id)), h("td", { class: "nowrap" }, fmt(i.created_at)), h("td", {}, h("span", { class: `chan ${i.channel}` }, i.channel)),
    h("td", {}, h("span", { class: `sev ${i.severity}` }, i.severity)), h("td", {}, i.user || "—"),
    h("td", {}, i.rules.map((r) => h("span", { class: "pill", title: r.name }, r.id))), h("td", {}, outcomePill(i)),
    h("td", {}, i.status.replace("_", " ")))) : [h("tr", {}, h("td", { colspan: 8 }, emptyState("No incidents yet",
    "Load synthetic fixtures from the Incidents queue in development, or wait for agents to report.")))]));
}

function kv(pairs) { return h("div", { class: "kv" }, pairs.flatMap(([k, v]) => [h("div", {}, k), h("div", {}, v ?? "—")])); }

function caseBar(d) {
  const statusPill = h("span", { class: `pill ${d.status === "open" ? "ACTION" : d.status === "resolved" ? "PASS" : ""}` },
    d.status.replace("_", " "));
  if (!can("incident.update")) {
    return h("div", { class: "case-bar", id: "d-case" },
      h("div", { class: "case-bar-title" }, "Case"),
      h("div", { class: "row" }, statusPill,
        h("span", {}, d.assignee ? `Assigned to ${d.assignee}` : "Unassigned"),
        h("span", { class: "muted" }, "Your role cannot take or change cases (analyst permission).")));
  }
  const assignee = h("input", { id: "d-assign", value: d.assignee || "", placeholder: "assignee" });
  const status = h("select", { id: "d-status" },
    ["open", "in_progress", "resolved", "false_positive", "accepted_risk"].map((x) => h("option", { selected: x === d.status }, x)));
  const resolution = h("input", { id: "d-resolution", value: d.resolution || "", placeholder: "resolution note (required to close)" });
  const comment = h("textarea", { id: "d-note", placeholder: "Add a case note" });
  const msg = h("span", { class: "error", id: "d-case-msg" });
  const run = async (fn) => { try { await fn(); await openIncident(d.id); refreshIncidents(); } catch (e) { msg.textContent = e.message; } };
  return h("div", { class: "case-bar", id: "d-case" },
    h("div", { class: "case-bar-title" }, "Case actions"),
    h("div", { class: "row" }, statusPill, assignee,
      h("button", { id: "d-assign-btn", type: "button", onclick: () => run(() => api(`/api/incidents/${d.id}/assign`, { method: "POST", body: { assignee: assignee.value } })) }, "Assign"),
      h("button", { class: "secondary", type: "button", onclick: () => { assignee.value = state.me.username; } }, "Me")),
    h("div", { class: "row mt8" }, status, resolution,
      h("button", { id: "d-case-update", type: "button", onclick: () => run(() => api(`/api/incidents/${d.id}/status`, { method: "POST", body: { status: status.value, resolution: resolution.value } })) }, "Update status")),
    h("div", { class: "mt8" }, comment),
    h("div", { class: "row" }, h("button", { class: "secondary", type: "button", onclick: () => run(() => api(`/api/incidents/${d.id}/comments`, { method: "POST", body: { body: comment.value } })) }, "Add note"), msg));
}

async function openIncident(id) {
  const d = await api(`/api/incidents/${encodeURIComponent(id)}`);
  $("#d-title").textContent = `${d.id} · ${d.rules.map((r) => r.id).join(", ")}`;
  const s = d.summary;
  const body = [
    caseBar(d),
    d.simulated
      ? h("div", { class: "sim-callout" }, `SIMULATED ENFORCEMENT: policy wanted "${d.desired_action}", applied "${d.effective_action}". Network, email and cloud have no gateway in this prototype.`)
      : h("div", { class: "row" }, h("span", { class: "pill ok" }, "Action applied on the PC")),
    h("div", { class: "row" }, h("span", { class: `sev ${d.severity}` }, d.severity),
      h("span", { class: `pill ${d.mode}` }, `${d.channel} in ${d.mode} mode`),
      d.simulated ? h("span", { class: "pill sim" }, "simulated") : null),
    kv([["Event time", fmt(d.event_ts)], ["Detected", fmt(d.created_at)], ["User", d.user], ["Groups", (s.groups || []).join(", ")],
      ["Destination(s)", (s.destinations || []).join(", ")], ["Host", s.host], ["Source / type", `${d.source} / ${d.event_type}`],
      ["Transfer outcome", h("span", {}, outcomePill(d), " ", h("small", { class: "muted" }, d.outcome_detail || ""))],
      ["Visibility", d.visibility], ["Bytes out", s.bytes_out], ["Policy version", `v${d.policy_version ?? "—"}` +
        (d.agent_policy_version ? ` (agent cached v${d.agent_policy_version})` : "")],
      ["Duplicate deliveries", d.duplicate_deliveries], ["Retention until", fmt(d.retention_until)],
      ["Device", s.device ? `${s.device.vendor || ""} ${s.device.product || ""} (${s.device.kind || "?"}) vid ${s.device.vid}/pid ${s.device.pid}` : null],
      ["Attributes", Object.keys(s.attributes || {}).length ? JSON.stringify(s.attributes) : null]]),
    h("div", { class: "section-title" }, "Rules matched"),
    h("ul", { class: "tight" }, d.rules.map((r) => h("li", {}, `${r.id} - ${r.name} (${r.severity}, action ${r.action})`))),
    (d.compliance || []).length ? h("div", { class: "row", id: "d-compliance" }, h("span", { class: "muted" }, "Compliance:"),
      d.compliance.map((c) => h("span", { class: "pill pci" }, c.replace("PCI-DSS-4.0.1:", "PCI DSS 4.0.1 · ")))) : null,
    d.has_sad ? h("p", { class: "error" }, "Sensitive authentication data detected - it was NOT stored by the DLP (PCI DSS 3.3.1).") : null,
    h("div", { class: "section-title" }, "Findings (redacted)"),
    s.findings.length ? h("table", { class: "grid" }, h("thead", {}, h("tr", {}, h("th", {}, "Identifier"), h("th", {}, "Where"), h("th", {}, "Count"), h("th", {}, "Samples"))),
      h("tbody", {}, s.findings.map((f) => h("tr", {}, h("td", {}, f.detector), h("td", {}, f.part), h("td", {}, f.count), h("td", {}, h("code", {}, f.samples_redacted.join("  ")))))))
      : h("p", { class: "muted" }, "No content findings (metadata / behaviour rule)."),
    h("div", { class: "section-title" }, "Content parts"),
    h("ul", { class: "tight" }, s.parts.map((p) => h("li", {}, `${p.name} · ${p.size} B`, p.labels.length ? ` · labels: ${p.labels.join(", ")}` : "",
      p.inspectable ? "" : h("span", { class: "pill bad" }, ` not inspected: ${p.reason}`)))),
    d.notes.length ? [h("div", { class: "section-title" }, "Engine notes"), h("ul", { class: "tight" }, d.notes.map((n) => h("li", {}, n)))] : null,
    s.enforcement ? h("p", { class: "muted" }, s.enforcement) : null,
  ];

  if ((d.checklist || []).length) {
    const msg = h("span", { class: "error" });
    const editable = can("incident.update");
    body.push(h("div", { class: "section-title" }, "Response procedure (PCI DSS 12.10.7) - complete every step before closing"),
      h("ol", { class: "checklist", id: "d-checklist" }, d.checklist.map((c, idx) => {
        const note = h("input", { placeholder: "what was done (required)", class: "w320", value: c.note || "" });
        return h("li", { class: c.done ? "done" : "" },
          h("span", { class: `pill ${c.done ? "PASS" : "ACTION"}` }, c.done ? "done" : "open"),
          h("div", {}, h("span", { class: "item" }, c.item),
            c.done ? h("div", {}, h("small", { class: "muted" }, `${c.by}, ${fmt(c.at)}: ${c.note}`)) : null),
          editable && !c.done ? [note, h("button", { class: "secondary", onclick: async () => {
            try { await api(`/api/incidents/${id}/checklist`, { method: "POST", body: { index: idx, done: true, note: note.value } }); await openIncident(id); }
            catch (e) { msg.textContent = e.message; } } }, "Mark done")] : null);
      })), msg);
  }
  if (d.comments.length) body.push(h("div", { class: "section-title" }, "Notes"),
    h("ul", { class: "tight" }, d.comments.map((c) => h("li", {}, `${fmt(c.ts)} ${c.author}: ${c.body}`))));

  if (can("evidence.reveal")) {
    const reason = h("input", { placeholder: "justification (audited)", class: "w320" });
    const out = h("div");
    body.push(h("div", { class: "section-title" }, "Unredacted evidence"),
      h("div", { class: "row" }, reason, h("button", { class: "danger", onclick: async () => {
        try { const r = await api(`/api/incidents/${id}/reveal`, { method: "POST", body: { reason: reason.value } });
          out.replaceChildren(h("pre", { class: "evidence" }, JSON.stringify(r.evidence, null, 2)));
        } catch (e) { out.replaceChildren(h("p", { class: "error" }, e.message)); } } }, "Reveal")), out);
  } else {
    body.push(h("p", { class: "muted" }, "Evidence is redacted. Revealing it requires the investigator role and is audited."));
  }
  if (d.content) {
    const info = `${d.content.bytes} bytes${d.content.truncated ? " (truncated)" : ""}, deleted after ${fmt(d.content.expires_at)}`;
    if (can("evidence.content")) {
      const reason = h("input", { placeholder: "justification (audited)", class: "w320", id: "content-reason" });
      const out = h("div");
      body.push(h("div", { class: "section-title" }, "Captured full content"), h("p", { class: "muted" }, info),
        h("div", { class: "row" }, reason, h("button", { class: "danger", id: "content-view", onclick: async () => {
          try { const r = await api(`/api/incidents/${id}/content`, { method: "POST", body: { reason: reason.value } });
            out.replaceChildren(...r.parts.map((p) => h("div", {}, h("strong", {}, p.name), h("pre", { class: "evidence" }, p.text))));
          } catch (e) { out.replaceChildren(h("p", { class: "error" }, e.message)); } } }, "View content")), out);
    } else {
      body.push(h("p", { class: "muted" }, `Full content was captured (${info}); viewing it needs the evidence.content permission.`));
    }
  }
  $("#d-body").replaceChildren(...body.flat().filter(Boolean));
  $("#drawer").hidden = false;
  $("#drawer-backdrop").hidden = false;
}
function closeDrawer() { $("#drawer").hidden = true; $("#drawer-backdrop").hidden = true; }

// ------------------------------------------------------------------ policy
async function refreshPolicy() {
  const result = $("#pol-result"); result.textContent = "";
  const show = (x) => { result.textContent = typeof x === "string" ? x : JSON.stringify(x, null, 2); refreshPolicyLists(); };
  const fail = (e) => { result.textContent = "Error: " + e.message; };
  await refreshPolicyLists();
  const acts = [];
  if (can("policy.draft")) {
    const ch = h("select", {}, ["network", "email", "endpoint"].map((c) => h("option", {}, c)));
    const mode = h("select", {}, h("option", {}, "enforce"), h("option", {}, "monitor"));
    const cmt = h("input", { placeholder: "change reason / ticket" });
    acts.push(h("p", { class: "muted" }, "Propose enforcement change (creates a draft; needs a passing test and a different approver):"),
      h("div", { class: "row" }, ch, mode, cmt, h("button", { onclick: () => api("/api/policy/channel-mode", { method: "POST", body: { channel: ch.value, mode: mode.value, comment: cmt.value } }).then(show, fail) }, "Create draft")));
  }
  if (can("policy.approve")) {
    const to = h("input", { placeholder: "version", class: "w90" });
    const why = h("input", { placeholder: "reason (required)" });
    acts.push(h("p", { class: "muted" }, "Rollback / break-glass:"),
      h("div", { class: "row" }, to, why, h("button", { class: "secondary", onclick: () => api("/api/policy/rollback", { method: "POST", body: { to_version: Number(to.value), reason: why.value } }).then(show, fail) }, "Roll back to version"),
        h("button", { class: "danger", onclick: () => api("/api/policy/emergency-monitor", { method: "POST", body: { reason: why.value } }).then(show, fail) }, "Emergency: all channels to monitor")));
  }
  if (!acts.length) acts.push(h("p", { class: "muted" }, "Read-only: your role cannot change policy."));
  $("#pol-actions").replaceChildren(...acts);
  renderSampleTester();
}

function renderSampleTester() {
  const box = $("#pol-sample");
  if (!box) return;
  if (!can("policy.draft")) {
    box.replaceChildren(h("p", { class: "muted" }, "Testing a sample needs the policy.draft permission (policy author)."));
    return;
  }
  const text = h("textarea", { id: "pol-sample-text", placeholder: "Paste synthetic text (no live data)", rows: "6" });
  const file = h("input", { id: "pol-sample-file", type: "file" });
  const reason = h("input", { id: "pol-sample-reason", placeholder: "reason (audited, at least 10 characters)", class: "w320" });
  const msg = h("p", { class: "error", id: "pol-sample-err" });
  const out = h("div", { id: "pol-sample-out" });
  const run = async () => {
    msg.textContent = ""; out.replaceChildren();
    const why = reason.value.trim();
    if (why.length < 10) { msg.textContent = "Give a reason of at least 10 characters."; return; }
    const f = file.files && file.files[0];
    const body = { reason: why };
    try {
      if (f) {
        if (f.size > 5 * 1024 * 1024) { msg.textContent = "File larger than 5 MB."; return; }
        body.filename = f.name;
        body.file_b64 = await new Promise((resolve, reject) => {
          const r = new FileReader();
          r.onload = () => resolve(String(r.result).split(",")[1] || "");
          r.onerror = () => reject(new Error("could not read file"));
          r.readAsDataURL(f);
        });
      } else if (text.value.trim()) {
        body.text = text.value;
      } else { msg.textContent = "Paste text or choose a file."; return; }
      out.replaceChildren(renderSampleResult(await api("/api/policy/test-sample", { method: "POST", body })));
    } catch (e) { msg.textContent = e.message; }
  };
  box.replaceChildren(
    h("div", { class: "mt8" }, text),
    h("div", { class: "row mt8" }, file, reason, h("button", { id: "pol-sample-run", type: "button", onclick: run }, "Test sample")),
    msg, out);
}

function renderSampleResult(r) {
  const idents = r.identifiers.length
    ? h("table", { class: "grid", id: "pol-sample-idents" },
      h("thead", {}, h("tr", {}, h("th", {}, "Identifier"), h("th", {}, "Count"), h("th", {}, "Where"), h("th", {}, "Samples (redacted)"))),
      h("tbody", {}, r.identifiers.map((i) => h("tr", {}, h("td", {}, i.id), h("td", {}, i.count),
        h("td", {}, (i.parts || []).join(", ")), h("td", {}, h("code", {}, (i.samples_redacted || []).join("  ")))))))
    : h("p", { class: "muted" }, "No identifiers matched.");
  const rows = Object.entries(r.channels).map(([ch, c]) => h("tr", {},
    h("td", {}, h("span", { class: `chan ${ch}` }, ch)),
    h("td", {}, c.event_type),
    h("td", {}, (c.rules || []).map((x) => h("span", { class: "pill", title: x.name }, x.id))),
    h("td", {}, c.desired_action),
    h("td", {}, h("b", {}, c.effective_action),
      c.downgrade ? h("div", {}, h("small", { class: "muted" }, c.downgrade.note || `${c.downgrade.from} → ${c.downgrade.to}`)) : null),
    h("td", {}, (c.supported_actions || []).join(", "))));
  return h("div", {},
    h("p", {}, `Active policy v${r.policy_version} · ${r.policy_name}`,
      r.policy_stale ? h("span", { class: "pill bad" }, " stale") : null,
      h("span", { class: "muted" }, ` · ${r.source.kind}${r.source.filename ? `: ${r.source.filename}` : ""} (${r.source.bytes} bytes)`)),
    h("div", { class: "section-title" }, "Matched identifiers"), idents,
    h("div", { class: "section-title" }, "Per channel (desired vs effective)"),
    h("table", { class: "grid", id: "pol-sample-channels" },
      h("thead", {}, h("tr", {}, h("th", {}, "Channel"), h("th", {}, "Event type used"), h("th", {}, "Rules"),
        h("th", {}, "Desired"), h("th", {}, "Effective"), h("th", {}, "Channel can do"))),
      h("tbody", {}, rows)));
}

async function refreshPolicyLists() {
  const a = await api("/api/policy/active");
  $("#pol-active").replaceChildren(
    h("p", {}, `v${a.version} · ${a.name}`, a.stale ? h("span", { class: "pill bad" }, " policy service unavailable - last-known-good") : null),
    h("table", { class: "grid" }, h("thead", {}, h("tr", {}, h("th", {}, "Channel"), h("th", {}, "Mode"), h("th", {}, "If policy unavailable"))),
      h("tbody", {}, Object.entries(a.channels).map(([c, s]) => h("tr", {}, h("td", {}, c), h("td", {}, h("span", { class: `pill ${s.mode}` }, s.mode)), h("td", {}, s.failure_mode))))));
  const rulesBox = $("#pol-rules") || $("#pol-active");
  rulesBox.replaceChildren(
    h("div", { class: "section-title" }, `Rules (${a.rules.length})`),
    h("ul", { class: "tight" }, a.rules.map((r) => h("li", {}, `${r.id} ${r.name} - ${r.severity}, ${r.action} [${r.channels.join(", ")}]`))),
    h("div", { class: "section-title" }, "Exceptions"),
    h("ul", { class: "tight" }, a.exceptions.map((e) => {
      const live = new Date(e.starts) <= new Date() && new Date() < new Date(e.expires);
      return h("li", {}, `${e.id} on ${e.rule} · owner ${e.owner} · ${e.ticket || ""} · until ${fmt(e.expires)} `,
        h("span", { class: `pill ${live ? "ok" : "bad"}` }, live ? "active now" : "not active now"), h("div", { class: "muted" }, e.justification));
    })));
  if (!can("policy.read")) return;
  const v = await api("/api/policy/versions");
  const result = $("#pol-result");
  const show = (x) => { result.textContent = JSON.stringify(x, null, 2); refreshPolicyLists(); };
  const fail = (e) => { result.textContent = "Error: " + e.message; };
  const pilotStart = (r) => {
    const groups = prompt(`Pilot v${r.version} on which endpoint device groups? (comma-separated, e.g. laptop-test)`);
    if (!groups) return;
    const reason = prompt("Reason / change ticket (at least 10 characters):");
    if (!reason) return;
    api(`/api/policy/versions/${r.version}/pilot`, { method: "POST", body: { groups, reason } }).then(show, fail);
  };
  const pilotEnd = (r) => {
    const reason = prompt(`End the pilot of v${r.version}? Its groups go back to the active policy. Reason:`);
    if (reason) api(`/api/policy/versions/${r.version}/end-pilot`, { method: "POST", body: { reason } }).then(show, fail);
  };
  $("#pol-versions").replaceChildren(...v.versions.map((r) => h("tr", {},
    h("td", {}, r.version), h("td", {}, h("span", { class: `pill ${r.status === "active" ? "ok" : ""}` }, r.status),
      r.pilot_groups ? h("span", { class: "pill ACTION", title: `pilot since ${fmt(r.pilot_at)} by ${r.pilot_by}` }, `pilot: ${r.pilot_groups.join(", ")}`) : null),
    h("td", {}, r.author),
    h("td", {}, fmt(r.created_at)), h("td", {}, r.approved_by || "—"), h("td", {}, r.comment || ""),
    h("td", { class: "row" }, r.status === "draft" && can("policy.draft") ? h("button", { class: "secondary", onclick: () => api(`/api/policy/versions/${r.version}/test`, { method: "POST" }).then(show, fail) }, "Dry-run test") : null,
      r.status === "draft" && can("policy.approve") && !r.pilot_groups ? h("button", { class: "secondary", onclick: () => pilotStart(r) }, "Pilot on groups") : null,
      r.status === "draft" && can("policy.approve") && r.pilot_groups ? h("button", { class: "secondary", onclick: () => pilotEnd(r) }, "End pilot") : null,
      r.status === "draft" && can("policy.approve") ? h("button", { onclick: () => api(`/api/policy/versions/${r.version}/approve`, { method: "POST", body: {} }).then(show, fail) }, "Approve & activate") : null))));
}

// ------------------------------------------------------------------ health / coverage
function coverageChips(hl, withIds) {
  const chipsCov = hl.coverage || {};
  const fo = chipsCov.fail_open_misses || {};
  const usb = chipsCov.usb || {};
  const id = (x) => (withIds ? x : undefined);
  return [
    h("div", { class: `cov-chip ${fo.reported ? (fo.count ? "gap" : "ok") : "pending"}`, id: id("chip-fail-open"),
      title: fo.note || "" },
      h("div", { class: "t" }, "Fail-open misses"),
      h("div", { class: "v" }, fo.reported ? String(fo.count || 0) : "not reported yet"),
      h("div", { class: "s" }, fo.reported ? "inbox events from the PC" : "inbox event type not in this build")),
    h("div", { class: `cov-chip ${(chipsCov.unsigned_binaries && chipsCov.unsigned_binaries.warning) ? "warn" : "ok"}`,
      id: id("chip-unsigned"), title: (chipsCov.unsigned_binaries && chipsCov.unsigned_binaries.note) || "" },
      h("div", { class: "t" }, "Unsigned builds"),
      h("div", { class: "v" }, (chipsCov.unsigned_binaries && chipsCov.unsigned_binaries.warning) ? "warning" : "not flagged"),
      h("div", { class: "s" }, "Authenticode not present; not reported per agent")),
    h("div", { class: `cov-chip ${chipsCov.policy_stale_agents ? "gap" : "ok"}`, id: id("chip-policy-stale") },
      h("div", { class: "t" }, "Policy stale"),
      h("div", { class: "v" }, String(chipsCov.policy_stale_agents || 0)),
      h("div", { class: "s" }, "agents still on an older signed bundle")),
    h("div", { class: "cov-chip warn", id: id("chip-usb"), title: usb.note || "" },
      h("div", { class: "t" }, "USB"),
      h("div", { class: "v" }, (usb.enforcement || "removed_after_write").replace(/_/g, " ")),
      h("div", { class: "s" }, "post-write: the file reaches the stick first")),
  ];
}

async function refreshHealth() {
  let hl;
  try { hl = await api("/api/health"); }
  catch (e) { $("#health-chips").replaceChildren(errorBanner(e.message)); return; }
  const admin = can("connector.manage");
  $("#health-chips").replaceChildren(...coverageChips(hl, true));
  $("#health-conn").replaceChildren(h("table", { class: "grid" },
    h("thead", {}, h("tr", {}, h("th", {}, "Connector"), h("th", {}, "Channel"), h("th", {}, "Status"), h("th", {}, "Last event"), h("th", {}, "Buffered"), h("th", {}, ""))),
    h("tbody", {}, hl.connectors.map((c) => h("tr", {}, h("td", {}, c.connector), h("td", {}, c.channel),
      h("td", {}, h("span", { class: `pill ${c.available ? "ok" : "bad"}` }, c.available ? "available" : `down: ${c.detail}`), " ", h("span", { class: "pill sim" }, "simulated")),
      h("td", {}, fmt(c.last_event_at) || "—"), h("td", {}, c.buffered_batches),
      h("td", {}, admin ? h("button", { class: "secondary", onclick: () => api(`/api/admin/connectors/${c.channel}`, { method: "POST", body: { available: !c.available, reason: "simulated outage from console" } }).then(refreshHealth) }, c.available ? "Simulate outage" : "Restore + replay") : null))))));
  $("#health-pol").replaceChildren(kv([
    ["Policy service", h("span", { class: `pill ${hl.policy_service.available ? "ok" : "bad"}` }, hl.policy_service.available ? "available" : `unavailable: ${hl.policy_service.last_error}`)],
    ["Database", `${hl.database.dialect} (driver: ${hl.database.driver})`], ["Enforcement", h("span", { class: "pill sim" }, "simulated only")]]),
    admin ? h("button", { class: "secondary", onclick: () => api("/api/admin/policy-store", { method: "POST", body: { available: !hl.policy_service.available } }).then(refreshHealth) },
      hl.policy_service.available ? "Simulate policy store outage" : "Restore policy store") : "",
    integrationsBlock(hl.integrations, admin));
  $("#health-gaps").replaceChildren(hl.gaps.length ? h("table", { class: "grid" }, h("thead", {}, h("tr", {}, h("th", {}, "Opened"), h("th", {}, "Connector"), h("th", {}, "Detail"), h("th", {}, "Buffered events"), h("th", {}, "Resolved"))),
    h("tbody", {}, hl.gaps.map((g) => h("tr", {}, h("td", {}, fmt(g.ts)), h("td", {}, g.connector), h("td", {}, g.detail), h("td", {}, g.buffered_events), h("td", {}, fmt(g.resolved_at) || h("span", { class: "pill bad" }, "open"))))))
    : emptyState("No coverage gaps recorded", "Silent agents, fail-open misses and connector outages appear here."));
  const cov = await api("/api/coverage");
  const blocks = [];
  for (const [ch, c] of Object.entries(cov)) {
    blocks.push(h("div", { class: "section-title" }, `${ch} (${c.connector})`),
      kv([["Observe", c.observe.join("; ")], ["Inspect", c.inspect.join("; ")], ["Block", c.block.join("; ")], ["Cannot see", c.cannot.join("; ")]]));
    if (c.providers) {
      blocks.push(h("table", { class: "grid" }, h("thead", {}, h("tr", {}, ["Provider", "Observe", "Inspect", "Remediate (simulated)", "Production integration", "Permissions"].map((x) => h("th", {}, x)))),
        h("tbody", {}, Object.entries(c.providers).map(([p, m]) => h("tr", {}, h("td", {}, p), h("td", {}, m.observe), h("td", {}, m.inspect),
          h("td", {}, m.remediate), h("td", {}, m.integration), h("td", {}, h("code", {}, m.permissions)))))));
    }
    if (c.os_coverage) {
      const kinds = Object.keys(Object.values(c.os_coverage)[0]);
      blocks.push(h("table", { class: "grid matrix" }, h("thead", {}, h("tr", {}, h("th", {}, "OS"), h("th", {}, "Device type"), h("th", {}, "Connect"), h("th", {}, "File copy"), h("th", {}, "Content"), h("th", {}, "Block"))),
        h("tbody", {}, Object.entries(c.os_coverage).flatMap(([os, m]) => kinds.map((k) => h("tr", {}, h("td", {}, os), h("td", {}, k),
          ...["observe", "copy", "content", "block"].map((f) => m[k][f] === "after_write"
            ? h("td", { class: "partial", title: "the file reaches the device and is then removed - not pre-write blocking" }, "removed after write")
            : h("td", { class: m[k][f] }, m[k][f]))))))));
    }
  }
  $("#coverage").replaceChildren(...blocks);
}

function integrationsBlock(i, admin) {   // SIEM / webhook / e-mail alert status (dlp/notify.py)
  if (!i) return h("div", {}, h("div", { class: "section-title" }, "Alerts and SIEM"),
    h("p", { class: "muted" }, "No integration configured. Set DLP_SIEM_SYSLOG, DLP_WEBHOOK_URL or DLP_SMTP_HOST (see dlp/notify.py)."));
  const msg = h("span", { class: "muted" });
  return h("div", {}, h("div", { class: "section-title" }, "Alerts and SIEM"),
    kv([["SIEM (syslog)", i.siem ? `${i.siem}${i.siem_audit ? " + audit log" : ""}` : "off"], ["Webhook", i.webhook || "off"],
      ["E-mail recipients", String(i.email_recipients)], ["Alert threshold", `${i.alert_min_severity} and above`],
      ["Delivered", `${i.sent} sent · ${i.failed} failed · ${i.dropped} dropped · ${i.queue_depth} waiting`],
      ["Last error", i.last_error ? h("span", { class: "error" }, `${i.last_error} (${fmt(i.last_error_at)})`) : "none"]]),
    admin ? h("div", { class: "row" }, h("button", { class: "secondary", onclick: async () => {
      try { await api("/api/admin/integrations/test", { method: "POST" }); msg.textContent = "Test message queued - check the SIEM, channel or mailbox."; setTimeout(refreshHealth, 2500); }
      catch (e) { msg.textContent = e.message; } } }, "Send test message"), msg) : null);
}

// ------------------------------------------------------------------ audit
function auditCat(action) {
  if (action === "access.denied") return "denied";
  const p = String(action).split(".")[0];
  return ["auth", "user", "policy", "incident", "agent", "system", "dev"].includes(p) ? p : (p === "evidence" ? "incident" : "other");
}
function detailChips(detail) {        // readable key: value chips instead of raw JSON; long values keep a tooltip
  const out = [];
  for (const [k, v] of Object.entries(detail || {})) {
    if (k === "origin" || v === null || v === undefined || v === "") continue;
    const text = typeof v === "object" ? JSON.stringify(v) : String(v);
    out.push(h("span", { class: "dchip", title: `${k}: ${text}` }, h("b", {}, k), text));
  }
  return out.length ? out : [h("span", { class: "muted" }, "—")];
}
async function refreshAudit() {
  const r = await api("/api/audit?limit=300");
  state.audit = r.entries;
  const cats = [...new Set(r.entries.map((e) => auditCat(e.action)))].sort();
  const sel = $("#audit-cat"), keep = sel.value;
  sel.replaceChildren(h("option", { value: "" }, "All categories"), ...cats.map((c) => h("option", { value: c, selected: c === keep }, c)));
  const denied = r.entries.filter((e) => e.action === "access.denied").length;
  const actors = new Set(r.entries.map((e) => e.actor)).size;
  const last = r.entries[0];
  $("#audit-tiles").replaceChildren(
    h("div", { class: "tile t-accent" }, h("div", { class: "k" }, "Entries shown"), h("div", { class: "v" }, r.entries.length), h("div", { class: "s" }, "most recent first")),
    h("div", { class: "tile t-info" }, h("div", { class: "k" }, "Distinct actors"), h("div", { class: "v" }, actors), h("div", { class: "s" }, "people, services and system")),
    h("div", { class: `tile ${denied ? "t-crit" : "t-ok"}` }, h("div", { class: "k" }, "Access denied"), h("div", { class: "v" }, denied), h("div", { class: "s" }, "refused requests in this window")),
    h("div", { class: "tile t-info" }, h("div", { class: "k" }, "Latest event"), h("div", { class: "v" }, last ? fmt(last.ts).slice(11, 16) : "—"),
      h("div", { class: "s" }, last ? `${last.actor} · ${last.action}` : "no entries")));
  renderAudit();
}
function renderAudit() {
  const q = $("#audit-q").value.trim().toLowerCase(), cat = $("#audit-cat").value, deniedOnly = $("#audit-denied").checked;
  const rows = (state.audit || []).filter((e) => (!cat || auditCat(e.action) === cat) && (!deniedOnly || e.action === "access.denied")
    && (!q || [e.actor, e.action, e.target, JSON.stringify(e.detail)].join(" ").toLowerCase().includes(q)));
  $("#audit-body").replaceChildren(...(rows.length ? rows.map((e) => {
    const o = (e.detail || {}).origin || {};
    const [day, time] = fmt(e.ts).split(" ");
    return h("tr", {}, h("td", { class: "muted" }, e.seq),
      h("td", { class: "nowrap" }, h("span", { class: "cell-main" }, time || ""), h("span", { class: "cell-sub" }, day || "")),
      h("td", {}, h("span", { class: "cell-main" }, e.actor), o.ip ? h("span", { class: "origin", title: o.ua || "" }, ` from ${o.ip}`) : null),
      h("td", {}, h("span", { class: `act c-${auditCat(e.action)}` }, e.action)), h("td", {}, e.target || h("span", { class: "muted" }, "—")),
      h("td", {}, detailChips(e.detail)));
  }) : [h("tr", {}, h("td", { colspan: 6, class: "muted" }, "No entries match the filter."))]));
  $("#audit-count").textContent = `${rows.length} of ${(state.audit || []).length} entries`;
}

// ------------------------------------------------------------------ local sign-in: password -> (new password) -> TOTP
function showStep(id) {
  for (const s of ["#pw-form", "#newpw-form", "#enroll-box", "#codes-box", "#mfa-form"]) $(s).hidden = s !== id;
  const first = id === "#pw-form", cfg = state.authcfg || {};
  $("#sso-box").hidden = !(first && cfg.oidc);                          // other methods only on the first step
  $("#token-form").hidden = $("#token-hint").hidden = $("#dev-users").hidden = !(first && cfg.static_tokens);
  $("#login-error").textContent = "";
}

function initLocalLogin() {
  if (initLocalLogin.done) return;
  initLocalLogin.done = true;
  const err = (e) => { $("#login-error").textContent = e.message; };
  let enrollToken = null, mfaToken = null, pending = null;
  async function afterPassword(r) {
    if (r.status === "password_change_required") { showStep("#newpw-form"); return; }
    if (r.status === "enroll_required") {
      enrollToken = r.enroll_token;
      const e = await authPost("/api/auth/mfa/enroll/start", {}, enrollToken);
      $("#enroll-secret").textContent = e.secret.replace(/(.{4})/g, "$1 ").trim();
      $("#enroll-uri").setAttribute("href", e.otpauth_uri);
      if (e.qr_svg) { $("#enroll-qr").src = "data:image/svg+xml;base64," + btoa(e.qr_svg); $("#enroll-qr").hidden = false; }
      showStep("#enroll-box"); $("#enroll-code").focus(); return;
    }
    if (r.status === "mfa_required") { mfaToken = r.mfa_token; showStep("#mfa-form"); $("#mfa-code").focus(); }
  }
  $("#pw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    pending = { username: $("#lg-user").value.trim(), password: $("#lg-pass").value };
    try { await afterPassword(await authPost("/api/auth/login", pending)); } catch (x) { err(x); }
  });
  $("#newpw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if ($("#np-1").value !== $("#np-2").value) { err(new Error("passwords do not match")); return; }
    try { await afterPassword(await authPost("/api/auth/login", { ...pending, new_password: $("#np-1").value })); }
    catch (x) { err(x); }
  });
  $("#enroll-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = await authPost("/api/auth/mfa/enroll/finish", { code: $("#enroll-code").value.trim() }, enrollToken);
      $("#codes-list").textContent = r.recovery_codes.join("\n");
      showStep("#codes-box");
      $("#codes-done").onclick = () => { $("#lg-pass").value = ""; login(r.session_token); };
    } catch (x) { err(x); }
  });
  $("#mfa-toggle").addEventListener("click", (e) => {
    e.preventDefault();
    const rec = $("#mfa-recovery").hidden;
    $("#mfa-recovery").hidden = !rec; $("#mfa-code").hidden = rec;
    $("#mfa-toggle").textContent = rec ? "Use the authenticator app instead" : "Use a recovery code instead";
  });
  $("#mfa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = $("#mfa-recovery").hidden ? { code: $("#mfa-code").value.trim() } : { recovery_code: $("#mfa-recovery").value.trim() };
    try {
      const r = await authPost("/api/auth/mfa/verify", payload, mfaToken);
      $("#lg-pass").value = "";
      await login(r.session_token);
      if (r.recovery_codes_remaining <= 3) alert(`Only ${r.recovery_codes_remaining} recovery codes left - generate new ones under Account.`);
    } catch (x) { err(x); $("#mfa-code").value = ""; }
  });
  // my account
  $("#acct-close").addEventListener("click", () => $("#account").close());
  $("#acct-pw").addEventListener("submit", async (e) => {
    e.preventDefault();
    try { await authPost("/api/auth/password", { current: $("#acct-cur").value, new: $("#acct-new").value }, state.token);
      $("#acct-result").textContent = "Password changed. Other sessions were signed out."; }
    catch (x) { $("#acct-result").textContent = "Error: " + x.message; }
  });
  $("#acct-codes").addEventListener("click", async () => {
    try { const r = await api("/api/auth/recovery-codes", { method: "POST" });
      $("#acct-result").textContent = "New recovery codes (old ones no longer work):\n" + r.recovery_codes.join("\n"); }
    catch (x) { $("#acct-result").textContent = "Error: " + x.message; }
  });
}

// ------------------------------------------------------------------ users admin
const HUMAN_ROLES = ["viewer", "analyst", "investigator", "policy_author", "policy_approver", "auditor", "admin", "user_admin"];
async function refreshUsers() {
  if (!$("#u-roles").childElementCount) {
    $("#u-roles").replaceChildren(...HUMAN_ROLES.map((r) => h("label", {}, h("input", { type: "checkbox", value: r }), r)));
    $("#u-create").addEventListener("submit", async (e) => {
      e.preventDefault();
      const roles = [...document.querySelectorAll("#u-roles input:checked")].map((i) => i.value);
      const channels = $("#u-channels").value.split(",").map((x) => x.trim()).filter(Boolean);
      try {
        const r = await api("/api/admin/users", { method: "POST", body: { username: $("#u-name").value, roles, channels } });
        $("#u-result").textContent = `Created ${r.username}. Temporary password (shown once): ${r.temporary_password}\n${r.note}`;
        refreshUsers();
      } catch (x) { $("#u-result").textContent = "Error: " + x.message; }
    });
  }
  try {
    const rv = await api("/api/admin/access-review");
    const note = h("input", { placeholder: "review outcome, e.g. 'all 9 accounts confirmed with owners; removed bob'", class: "w320" });
    $("#u-review").className = `card ${rv.overdue ? "banner-warn" : ""}`;
    $("#u-review").replaceChildren(h("h3", {}, "Access review (PCI DSS 7.2.4 - every 6 months)"),
      h("p", {}, rv.last_review_at ? `Last review ${fmt(rv.last_review_at)} by ${rv.last_reviewer}.` : "No access review recorded yet.",
        rv.overdue ? h("strong", {}, " Review overdue.") : " Up to date."),
      h("div", { class: "row" }, note, h("button", { onclick: async () => {
        try { await api("/api/admin/access-review", { method: "POST", body: { note: note.value } }); refreshUsers(); }
        catch (x) { $("#u-result").textContent = "Error: " + x.message; } } }, "Record completed review")));
  } catch (x) { $("#u-review").replaceChildren(); }
  try {
    const d = await api("/api/directory");
    const src = (d.files || []).map((f) => `${f.kind}: ${f.path}`).join("; ") || "none";
    $("#u-dir-apply").hidden = !state.authcfg.local_accounts;
    $("#u-dir-meta").textContent = `${d.users || 0} users (${d.active_users || 0} active), ${d.groups || 0} groups from file (${d.kind || "empty"}). Live sync: no. Files: ${src}`;
    $("#u-dir-body").replaceChildren(...(d.subjects || []).map((s) => h("tr", {},
      h("td", {}, s.username), h("td", {}, (s.groups || []).join(", ") || "—"),
      h("td", {}, (s.roles || []).join(", ") || "—"),
      h("td", {}, s.active ? "yes" : "no"), h("td", {}, s.source || "file"))));
    if (!$("#u-dir-apply")._bound) {
      $("#u-dir-apply")._bound = true;
      $("#u-dir-apply").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          const res = await api("/api/directory/apply", { method: "POST",
            body: { reason: $("#u-dir-reason").value } });
          $("#u-result").textContent = `Applied from file (not live sync): updated ${res.updated.length}, unchanged ${res.unchanged.length}, skipped ${res.skipped.length}, unmatched ${res.unmatched.length}`;
          refreshUsers();
        } catch (x) { $("#u-result").textContent = "Error: " + x.message; }
      });
    }
  } catch (x) { $("#u-dir-meta").textContent = ""; }
  const r = await api("/api/admin/users");
  const act = (u, a, label, cls = "secondary") => h("button", { class: cls, onclick: async () => {
    try { const res = await api(`/api/admin/users/${encodeURIComponent(u.username)}/${a}`, { method: "POST" });
      $("#u-result").textContent = res.temporary_password ? `New temporary password for ${u.username} (shown once): ${res.temporary_password}` : `${a}: ${u.username} done`;
      refreshUsers(); } catch (x) { $("#u-result").textContent = "Error: " + x.message; } } }, label);
  $("#u-body").replaceChildren(...r.users.map((u) => h("tr", {}, h("td", {}, u.username), h("td", {}, u.roles.join(", ")),
    h("td", {}, u.channels.length ? u.channels.join(", ") : "all"),
    h("td", {}, h("span", { class: `pill ${u.mfa_enrolled ? "ok" : "bad"}` }, u.mfa_enrolled ? "enrolled" : "pending")),
    h("td", {}, u.disabled ? h("span", { class: "pill bad" }, "disabled") : u.locked ? h("span", { class: "pill bad" }, "locked") : "active"),
    h("td", {}, fmt(u.last_login_at) || "—"),
    h("td", { class: "row" }, u.username === state.me.username ? h("span", { class: "muted" }, "you (use Account)") : [
      act(u, "reset-mfa", "Reset MFA"), act(u, "reset-password", "Reset password"),
      u.locked ? act(u, "unlock", "Unlock") : null,
      act(u, u.disabled ? "enable" : "disable", u.disabled ? "Enable" : "Disable", u.disabled ? "secondary" : "danger")]))));
}

// ------------------------------------------------------------------ endpoint agents
async function refreshAgents() {
  const r = await api("/api/agents");
  const s = r.summary;
  const msg = $("#ag-msg");
  const run = async (fn) => { msg.textContent = ""; try { await fn(); } catch (e) { msg.textContent = e.message; } };
  if (!r.items.length) {
    $("#ag-summary").replaceChildren(h("div", { class: "tile t-info", id: "ag-empty-tile" },
      h("div", { class: "k" }, "Endpoint agents"), h("div", { class: "v" }, "0"),
      h("div", { class: "s" }, "None enrolled in this lab")));
    $("#ag-body").replaceChildren(h("tr", { id: "ag-empty-row" }, h("td", { colspan: 12 },
      emptyState("No Windows agents enrolled",
        "This lab has no endpoint fleet. Create an enrollment token below and install on a test PC with synthetic data only. Do not install on real endpoints without owner approval. After the first heartbeat the row shows console mode versus installed service.",
        h("button", { class: "secondary", type: "button", id: "ag-empty-enroll",
          onclick: () => $("#ag-en-label").focus() }, "Create an enrollment token")))));
  } else {
    $("#ag-summary").replaceChildren(...[["Active", s.active, "t-ok"], ["Silent (coverage gap)", s.stale, s.stale ? "t-crit" : "t-ok"],
      ["With tamper events", s.tampered, s.tampered ? "t-high" : "t-ok"], ["Retired", s.retired, "t-info"]].map(([k, v, c]) =>
      h("div", { class: `tile ${c}` }, h("div", { class: "k" }, k), h("div", { class: "v" }, String(v)))));
    $("#ag-body").replaceChildren(...r.items.map((a) => {
    const prot = Object.entries(a.protection || {});
    const okProt = prot.length && prot.every(([, v]) => v);
    const status = a.status === "retired" ? h("span", { class: "pill INFO" }, "retired")
      : a.stale ? h("span", { class: "pill FAIL" }, "silent") : h("span", { class: "pill PASS" }, "reporting");
    const reason = h("input", { placeholder: "change ticket / reason", class: "w320" });
    const action = h("select", { class: "ag-action" }, h("option", { value: "uninstall" }, "uninstall"), h("option", { value: "stop" }, "stop (until reboot)"));
    const reqs = (a.pending_requests || []).map((q) => h("div", { class: "row" },
      h("span", { class: `pill ${q.status === "approved" ? "PASS" : "ACTION"}` }, `${q.action}: ${q.status}`),
      h("small", { class: "muted" }, `${q.id} by ${q.requester} - ${q.reason}`),
      q.status === "pending" && can("agent.approve") && q.requester !== state.me.username ? [
        h("button", { onclick: () => run(async () => {
          const d = await api(`/api/agent-requests/${q.id}/decision`, { method: "POST", body: { approve: true } });
          const box = $("#ag-code");
          box.hidden = false;
          box.replaceChildren(h("h3", {}, `Approval code for ${d.host} (${d.action})`),
            h("p", {}, `Valid once, until ${fmt(d.expires_at)}. It is shown only now - give it to the technician at the PC, who runs:`),
            h("code", { id: "ag-code-cmd" }, `dlp-agent ${d.action} --code ${d.code}`));
          refreshAgents();
        }) }, "Approve"),
        h("button", { class: "secondary", onclick: () => run(async () => {
          await api(`/api/agent-requests/${q.id}/decision`, { method: "POST", body: { approve: false } }); refreshAgents(); }) }, "Reject")] : null));
    const enrolled = a.auth_method === "device_credential";
    const pol = a.policy_version == null ? h("span", { class: "pill FAIL" }, "no policy")
      : h("span", { class: `pill ${a.policy_stale ? "FAIL" : a.policy_current ? "PASS" : "ACTION"}` },
        `v${a.policy_version}${a.policy_stale ? " stale" : a.policy_current ? "" : " behind"}`);
    const chans = Object.entries(a.channels || {}).map(([k, v]) => h("span", { class: `pill ${v ? "PASS" : "INFO"}`, title: String(v) }, k));
    const revoke = a.status !== "retired" && enrolled && can("agent.manage") ? h("button", { class: "danger",
      onclick: () => run(async () => {
        const why = prompt(`Revoke the device credential of ${a.host}? It must re-enroll. Reason:`);
        if (!why) return;
        await api(`/api/agents/${a.agent_id}/revoke`, { method: "POST", body: { reason: why } }); refreshAgents(); }) }, "Revoke") : null;
    return h("tr", {}, h("td", {}, a.host, h("div", {}, h("small", { class: "muted" }, a.agent_id))), h("td", {}, a.last_user || "-"),
      h("td", {}, a.device_group || "-", h("div", {}, h("span", { class: `pill ${enrolled ? "PASS" : "FAIL"}` },
        a.revoked_at ? "revoked" : enrolled ? "device credential" : "shared token"))),
      h("td", {}, `${a.version} (${a.arch})`, ringSel(a, run),
        a.update_status ? h("div", {}, h("span", { class: `pill ${{ healthy: "PASS", rolled_back: "FAIL", failed: "FAIL" }[a.update_status] || "ACTION"}`,
          title: a.update_detail || "" }, `update ${a.update_serial}: ${a.update_status}`)) : null),
      h("td", {}, fmt(a.last_seen)), h("td", {}, status),
      h("td", {}, a.run_mode === "installed-service" ? h("span", { class: "pill PASS" }, "installed service")
        : a.run_mode === "console" ? h("span", { class: "pill ACTION" }, "console mode")
          : h("span", { class: "pill INFO", title: a.run_mode_note || "heartbeat did not send run_mode" }, "not reported")),
      h("td", {}, pol, a.policy_fetched_at ? h("div", {}, h("small", { class: "muted" }, `fetched ${fmt(a.policy_fetched_at)}`)) : null),
      h("td", {}, h("div", { class: "row" }, chans.length ? chans : "-")),
      h("td", {}, h("span", { class: `pill ${okProt ? "PASS" : "FAIL"}` }, okProt ? "protected" : "weakened")),
      h("td", {}, String(a.tamper_count), a.last_tamper ? h("div", {}, h("small", { class: "muted" }, fmt(a.last_tamper))) : null),
      h("td", {}, a.status === "retired" ? "-" : [h("div", { class: "row" }, revoke, action, reason, h("button", { class: "secondary",
        onclick: () => run(async () => {
          await api(`/api/agents/${a.agent_id}/requests`, { method: "POST", body: { action: action.value, reason: reason.value } });
          refreshAgents(); }) }, "Request code")), ...reqs]));
    }));
  }
  $("#ag-override-card").hidden = !can("agent.approve");
  const rel = await api("/api/agent-releases").catch(() => ({ items: [] }));
  $("#ag-rel-body").replaceChildren(...rel.items.map((x) => h("tr", {}, h("td", {}, String(x.serial)),
    h("td", {}, x.version, x.rollback ? h("div", {}, h("small", { class: "muted" }, `rollback of ${x.rollback_of}`)) : null),
    h("td", {}, h("span", { class: `pill ${x.ring === "broad" ? "PASS" : "ACTION"}` }, x.ring)),
    h("td", {}, Object.entries(x.agents || {}).map(([k, v]) => `${k}: ${v}`).join(", ") || "-"),
    h("td", {}, `${x.created_by}, ${fmt(x.created_at)}`),
    h("td", {}, h("code", {}, (x.files.x64 || x.files.x86 || {}).sha256?.slice(0, 16) || "-")),
    h("td", { class: "row" }, can("agent.approve") ? [
      x.ring === "pilot" ? h("button", { onclick: () => run(async () => {
        await api(`/api/agent-releases/${x.serial}/promote`, { method: "POST" }); refreshAgents(); }) }, "Promote to all") : null,
      h("button", { class: "secondary", onclick: () => run(async () => {
        if (!confirm(`Roll the fleet back to ${x.version} (release ${x.serial})?`)) return;
        await api(`/api/agent-releases/${x.serial}/rollback`, { method: "POST", body: { ring: "broad" } }); refreshAgents(); }) },
        "Roll back to this")] : null))));
  if (!rel.items.length) $("#ag-rel-body").replaceChildren(emptyRow(7, "No signed releases published yet."));
  const en = await api("/api/agent-enrollment-tokens").catch(() => ({ items: [] }));
  $("#ag-en-body").replaceChildren(...en.items.map((t) => h("tr", {}, h("td", {}, t.label), h("td", {}, t.device_group || "-"),
    h("td", {}, t.revoked ? h("span", { class: "pill INFO" }, "revoked") : String(t.uses_left)), h("td", {}, fmt(t.expires_at)),
    h("td", {}, t.created_by), h("td", {}, t.revoked ? "" : h("button", { class: "secondary", onclick: () => run(async () => {
      await api(`/api/agent-enrollment-tokens/${t.id}/revoke`, { method: "POST" }); refreshAgents(); }) }, "Revoke")))));
  if (!en.items.length) $("#ag-en-body").replaceChildren(emptyRow(6, "No enrollment tokens yet."));
}
function emptyRow(span, text) { return h("tr", {}, h("td", { colspan: span, class: "empty center-text" }, text)); }

function ringSel(a, run) {
  if (!can("agent.manage") || a.status === "retired") return null;
  const s = h("select", { title: "update ring", onchange: () => run(async () => {
    await api(`/api/agents/${a.agent_id}/ring`, { method: "POST", body: { ring: s.value } }); refreshAgents(); }) },
  ...["broad", "pilot"].map((r) => h("option", { value: r, selected: (a.update_ring || "broad") === r }, `ring: ${r}`)));
  return h("div", {}, s);
}

function initAgentForms() {
  const show = (sel, lines) => { const el = $(sel); el.hidden = false; el.textContent = lines.join("\n"); };
  const guard = (sel, fn) => async (e) => {
    e.preventDefault();
    try { await fn(); } catch (err) { show(sel, [`Error: ${err.message}`]); }
  };
  $("#ag-enroll").addEventListener("submit", guard("#ag-en-result", async () => {
    const t = await api("/api/agent-enrollment-tokens", { method: "POST", body: { label: $("#ag-en-label").value,
      device_group: $("#ag-en-group").value, uses: Number($("#ag-en-uses").value), days: Number($("#ag-en-days").value) } });
    show("#ag-en-result", [`Token (shown once, ${t.uses} uses, until ${fmt(t.expires_at)}):`, t.token, "",
      `Install-DLPAgent.ps1 -Server https://dlp.acme.example -EnrollToken ${t.token}`]);
    refreshAgents();
  }));
  $("#ag-override").addEventListener("submit", guard("#ag-ov-result", async () => {
    const o = await api("/api/agent-overrides", { method: "POST", body: { user: $("#ag-ov-user").value,
      host: $("#ag-ov-host").value, minutes: Number($("#ag-ov-min").value), reason: $("#ag-ov-reason").value } });
    show("#ag-ov-result", [`Override code for ${o.user}${o.host ? " on " + o.host : ""}, valid until ${fmt(o.expires_at)}:`, o.code]);
  }));
}

// ------------------------------------------------------------------ Compliance (PDPA, RMiT, PCI)
async function refreshPdpa() {
  const meta = $("#pdpa-meta");
  const body = $("#pdpa-body");
  $("#pdpa-csv").hidden = true;
  meta.textContent = "Loading PDPA evidence…";
  body.replaceChildren();
  try {
    const r = await api("/api/compliance/pdpa");
    meta.textContent = `Policy ${r.policy_state} · Generated ${fmt(r.generated_at)}`;
    $("#pdpa-disclaimer").textContent = r.disclaimer || "";
    body.replaceChildren(...r.controls.map((c) => h("tr", {},
      h("td", {}, c.reference),
      h("td", {}, c.topic),
      h("td", {}, c.related || ""),
      h("td", {}, c.application_evidence),
      h("td", {}, c.institution_review))));
    $("#pdpa-csv").hidden = !can("report.export");
  } catch {
    meta.textContent = "PDPA evidence is unavailable.";
  }
}

async function refreshRmit() {
  const meta = $("#rmit-meta");
  const body = $("#rmit-body");
  $("#rmit-csv").hidden = true;
  meta.textContent = "Loading RMiT evidence…";
  body.replaceChildren();
  try {
    const r = await api("/api/compliance/rmit");
    meta.textContent = `Edition ${r.edition} · Policy ${r.policy_state} · Generated ${fmt(r.generated_at)}`;
    body.replaceChildren(...r.controls.map((c) => h("tr", {},
      h("td", {}, `${c.reference} · ${c.topic}`),
      h("td", {}, [c.nist_csf_2 && `NIST ${c.nist_csf_2}`, c.pci_dss_4_0_1 && `PCI DSS ${c.pci_dss_4_0_1}`].filter(Boolean).join(" · ")),
      h("td", {}, c.application_evidence),
      h("td", {}, c.institution_review))));
    $("#rmit-csv").hidden = !can("report.export");
  } catch {
    meta.textContent = "RMiT evidence is unavailable.";
  }
}

async function refreshPci() {
  const r = await api("/api/compliance/pci");
  $("#pci-standard").textContent = `${r.standard.name} v${r.standard.version} (${r.standard.notes}). Generated ${fmt(r.generated_at)}.`;
  $("#pci-disclaimer").textContent = r.disclaimer;
  $("#pci-csv").hidden = !can("report.export");
  const ST = { PASS: ["t-ok", "controls met"], FAIL: ["t-crit", "need fixing"], ACTION: ["t-med", "need a person to act"], INFO: ["t-info", "shared / informational"] };
  $("#pci-summary").replaceChildren(...["PASS", "FAIL", "ACTION", "INFO"].map((s) =>
    h("div", { class: `tile ${ST[s][0]}` }, h("div", { class: "k" }, s), h("div", { class: "v" }, String(r.summary[s])), h("div", { class: "s" }, ST[s][1]))));
  const n = r.controls.length, assessed = n - (r.summary.INFO || 0);
  const bar = h("div", { class: "bar", title: ["PASS", "FAIL", "ACTION", "INFO"].map((s) => `${s} ${r.summary[s]}`).join(" · ") });
  for (const s of ["PASS", "ACTION", "FAIL", "INFO"]) {
    if (!r.summary[s]) continue;
    const seg = h("span", { class: s }); seg.style.width = `${(100 * r.summary[s]) / n}%`; bar.append(seg);
  }
  $("#pci-score").replaceChildren(h("div", { class: "big" }, `${assessed ? Math.round((100 * r.summary.PASS) / assessed) : 0}%`), bar,
    h("div", { class: "lbl" }, `${r.summary.PASS} of ${assessed} assessed controls pass · ${r.summary.FAIL} fail · ${r.summary.ACTION} need action · ${r.summary.INFO} informational (shared responsibility)`));
  const filt = state.pciFilter || "";
  const chip = (s, label) => h("button", { type: "button", class: filt === s ? "on" : "", onclick: () => { state.pciFilter = s; refreshPci(); } }, label);
  $("#pci-filter").replaceChildren(chip("", `All (${n})`), ...["FAIL", "ACTION", "PASS", "INFO"].map((s) => chip(s, `${s} (${r.summary[s]})`)));
  $("#pci-body").replaceChildren(...r.controls.filter((c) => !filt || c.status === filt).map((c) => h("tr", { class: `st-${c.status}` },
    h("td", {}, h("code", {}, c.requirement)), h("td", { class: "cell-main" }, c.title),
    h("td", {}, h("span", { class: `pill ${c.status}` }, c.status)), h("td", {}, c.evidence), h("td", { class: "muted" }, c.responsibility))));
  const d = r.discovery;
  $("#pci-disc").replaceChildren(d.pan_outside_cde.length ? h("table", { class: "grid" },
    h("thead", {}, h("tr", {}, ...["Location", "Channel", "Incidents", "Open", "With SAD", "Last seen"].map((x) => h("th", {}, x)))),
    h("tbody", {}, d.pan_outside_cde.map((x) => h("tr", {}, h("td", {}, x.location), h("td", {}, x.channel), h("td", {}, x.incidents),
      h("td", {}, x.open), h("td", {}, x.with_sad), h("td", {}, fmt(x.last_seen))))))
    : h("p", { class: "muted" }, "No PAN found outside the defined CDE."),
    h("p", { class: "muted" }, `SAD incidents: ${d.sad.incidents} (${d.sad.open} open).`));
  const o = d.response_12_10_7;
  $("#pci-open").replaceChildren(o.items.length ? h("ul", { class: "tight" }, o.items.map((x) => h("li", {},
    h("a", { href: "#", onclick: (e) => { e.preventDefault(); openIncident(x.id); } }, x.id),
    ` ${x.location} - ${x.steps_done}/${x.steps} steps done`))) : h("p", { class: "muted" }, "None open."));
}

// shared with reports.js
window.DLP = { h, api, can, fmt, kv, state };

// ------------------------------------------------------------------ wiring
document.addEventListener("DOMContentLoaded", () => {
  $("#token-form").addEventListener("submit", (e) => { e.preventDefault(); login($("#token").value.trim()); });
  for (const b of document.querySelectorAll("#tabs button")) b.addEventListener("click", () => showTab(b.dataset.tab));
  $("#f-apply").addEventListener("click", () => refreshIncidents());
  $("#f-q").addEventListener("keydown", (e) => { if (e.key === "Enter") refreshIncidents(); });
  $("#more").addEventListener("click", () => refreshIncidents(true));
  $("#d-close").addEventListener("click", closeDrawer);
  $("#drawer-backdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#drawer").hidden) closeDrawer(); });
  $("#theme-toggle").addEventListener("click", toggleTheme);
  for (const id of ["#audit-q", "#audit-cat", "#audit-denied"]) $(id).addEventListener("input", renderAudit);
  $("#audit-refresh").addEventListener("click", refreshAudit);
  $("#ov-all").addEventListener("click", () => showIncidents({}));
  $("#ov-health").addEventListener("click", () => showTab("health"));
  $("#f-clear").addEventListener("click", clearIncidentFilters);
  for (const id of ["#f-channel", "#f-severity", "#f-status", "#f-outcome", "#f-assignee"]) {
    $(id).addEventListener("change", () => refreshIncidents());
  }
  $("#sel-all").addEventListener("change", (e) => {
    for (const i of state.items) e.target.checked ? state.sel.add(i.id) : state.sel.delete(i.id);
    for (const b of document.querySelectorAll("#inc-body .row-sel")) b.checked = e.target.checked;
    updateBulk();
  });
  $("#bulk-me").addEventListener("click", () => runBulk({ action: "assign", assignee: state.me.username }));
  $("#bulk-assign").addEventListener("click", () => runBulk({ action: "assign", assignee: $("#bulk-assignee").value.trim() }));
  $("#bulk-apply").addEventListener("click", () => runBulk({ action: "status", status: $("#bulk-status").value, resolution: $("#bulk-resolution").value.trim() }));
  $("#bulk-clear").addEventListener("click", () => { state.sel.clear(); for (const b of document.querySelectorAll("#inc-body .row-sel")) b.checked = false; updateBulk(); });
  $("#f-views").addEventListener("change", (e) => applyView(e.target.value));
  $("#f-save").addEventListener("click", saveCurrentView);
  $("#f-view-delete").addEventListener("click", deleteCurrentView);
  $("#f-view-name").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); saveCurrentView(); } });
  for (const [id, endpoint, name] of [
    ["pci-csv", "/api/compliance/pci.csv", "pci-dss-4.0.1-evidence.csv"],
    ["rmit-csv", "/api/compliance/rmit.csv", "bnm-rmit-evidence.csv"],
    ["pdpa-csv", "/api/compliance/pdpa.csv", "pdpa-evidence.csv"],
  ]) $(`#${id}`).addEventListener("click", async (e) => {
    e.preventDefault();
    const res = await fetch(endpoint, { headers: { Authorization: `Bearer ${state.token}` } });
    if (!res.ok) return;
    const url = URL.createObjectURL(await res.blob());
    const a = h("a", { href: url, download: name }); document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  $("#load-fixtures").addEventListener("click", async () => { await api("/api/dev/load-fixtures", { method: "POST" }); refreshIncidents(); });
  $("#audit-verify").addEventListener("click", async () => {
    const v = await api("/api/audit/verify");
    const el = $("#audit-verify-result");
    el.hidden = false;
    el.className = `verify-result ${v.ok ? "ok" : "bad"}`;
    el.textContent = v.ok ? `✓ Hash chain intact: all ${v.checked} entries verified, nothing altered or removed.`
      : `✗ TAMPERING DETECTED at entry #${v.first_bad_seq}. Preserve the database and start the incident procedure.`;
  });
  initAgentForms();
  showDevUsers();
  initAuth().then((handled) => { if (!handled) { const t = load("dlp_token"); if (t) login(t); } });
});
