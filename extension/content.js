// DataWarden Browser Guard - content script. Intercepts pastes, file uploads (file pickers and drag-and-drop), web-form
// submissions and AI-chat prompt submissions BEFORE the page receives them, asks the local DLP agent for a verdict,
// and only then lets the action continue. Verdicts: allow | alert | warn | justify | block_override | block.
(() => {
  if (window.__companyDlp) return;
  window.__companyDlp = true;
  const MAX_FILE = 20 * 1024 * 1024;
  const replayed = new WeakSet();          // events we re-dispatch after an "allow" must not be re-inspected
  let approved = { text: null, until: 0 }; // prompt text approved for the send that follows (1.5 s window)
  let aiDomains = null;

  const send = (msg) => new Promise((res) => {
    try { chrome.runtime.sendMessage(msg, (r) => res(r || { verdict: "allow", ok: false })); }
    catch (e) { res({ verdict: "allow", ok: false, error: String(e) }); }
  });
  const newId = () => `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  const isAiSite = () => {
    const h = location.hostname.toLowerCase();
    return (aiDomains || []).some((d) => h === d || h.endsWith("." + d));
  };
  send({ type: "ping" }).then((r) => { aiDomains = (r && r.ai_domains) || []; });

  function b64(buf) {
    let s = ""; const a = new Uint8Array(buf); const step = 0x8000;
    for (let i = 0; i < a.length; i += step) s += String.fromCharCode.apply(null, a.subarray(i, i + step));
    return btoa(s);
  }

  // ------------------------------------------------------------------ user dialog (shadow DOM)
  function dialog(verdict, message) {
    return new Promise((resolve) => {
      const host = document.createElement("div");
      host.setAttribute("data-dlp-dialog", verdict);
      const root = host.attachShadow({ mode: "open" });
      const title = { block: "Blocked by company policy", block_override: "Blocked by company policy",
        justify: "Business justification required", warn: "Sensitive data warning" }[verdict] || "Company policy";
      root.innerHTML = `<style>
        .bg{position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:2147483647;display:flex;align-items:center;justify-content:center;font:14px system-ui,sans-serif}
        .box{background:#fff;color:#1b1b1b;max-width:460px;border-radius:10px;padding:20px 22px;box-shadow:0 8px 30px rgba(0,0,0,.3)}
        h2{font-size:16px;margin:0 0 8px} p{margin:6px 0} textarea,input{width:100%;box-sizing:border-box;margin-top:8px;padding:6px}
        .row{display:flex;gap:8px;justify-content:flex-end;margin-top:14px} button{padding:6px 12px;border-radius:6px;border:1px solid #888;background:#fff;cursor:pointer}
        button.primary{background:#1f4fd1;border-color:#1f4fd1;color:#fff} .err{color:#b3261e;min-height:1em}</style>
        <div class="bg"><div class="box" role="dialog" aria-modal="true"><h2></h2><p class="msg"></p><p class="small"></p>
        <div class="extra"></div><p class="err"></p><div class="row"></div></div></div>`;
      root.querySelector("h2").textContent = title;
      root.querySelector(".msg").textContent = "This content matches: " + (message || "a data protection rule") + ".";
      const extra = root.querySelector(".extra"), row = root.querySelector(".row"), err = root.querySelector(".err");
      let input = null;
      if (verdict === "justify") {
        root.querySelector(".small").textContent = "You can continue if there is a business reason. Your justification is recorded with the incident.";
        input = document.createElement("textarea"); input.placeholder = "Business justification (at least 10 characters)"; input.id = "dlp-justification";
        extra.append(input);
      } else if (verdict === "block_override") {
        root.querySelector(".small").textContent = "IT can issue an override code for an approved business need.";
        input = document.createElement("input"); input.placeholder = "Override code from IT"; input.id = "dlp-override";
        extra.append(input);
      } else if (verdict === "warn") {
        root.querySelector(".small").textContent = "Continue only if sharing this data here is allowed. Your decision is recorded.";
      } else {
        root.querySelector(".small").textContent = "This was not sent. Contact the help desk if you need to share this data.";
      }
      const close = (v) => { host.remove(); resolve(v); };
      const btn = (label, cls, fn) => { const b = document.createElement("button"); b.textContent = label; b.className = cls; b.onclick = fn; row.append(b); return b; };
      if (verdict === "block") { btn("OK", "primary", () => close({ proceed: false })); }
      else {
        btn("Cancel", "", () => close({ proceed: false }));
        btn(verdict === "warn" ? "Continue anyway" : "Continue", "primary", async () => {
          const value = input ? input.value.trim() : "";
          if (verdict === "justify" && value.length < 10) { err.textContent = "Enter a justification of at least 10 characters."; return; }
          if (verdict === "block_override" && !value) { err.textContent = "Enter the override code from IT."; return; }
          close({ proceed: true, value, retry: (e) => { err.textContent = e; } });
        });
      }
      (document.body || document.documentElement).append(host);
      if (input) input.focus();
    });
  }

  // Ask the agent, run the dialog if needed, report the outcome. Resolves true when the action may continue.
  async function decide(kind, payload) {
    const id = newId();
    const r = await send({ type: "inspect", id, kind, url: location.href, ...payload });
    const v = (r && r.verdict) || "allow";
    if (v === "allow") return true;
    if (v === "alert") { send({ type: "outcome", id, outcome: "completed" }); return true; }
    for (;;) {
      const d = await dialog(v, r.message);
      if (!d.proceed) { await send({ type: "outcome", id, outcome: "blocked" }); return false; }
      const res = await send({ type: "outcome", id, outcome: "allowed_override",
        justification: v === "justify" ? d.value : "", override_code: v === "block_override" ? d.value : "" });
      if (res && res.ok) return true;
      if (v === "block") return false;
      alert((res && res.error) || "The DLP agent did not accept this."); // invalid code / too-short reason: ask again
    }
  }

  async function inspectFiles(files, kind) {
    for (const f of files) {
      if (f.size > MAX_FILE) {
        if (!(await decide(kind, { file_name: f.name, text: "", file_b64: "" }))) return false;
        continue;
      }
      const buf = await f.arrayBuffer();
      if (!(await decide(kind, { file_name: f.name, file_b64: b64(buf) }))) return false;
    }
    return true;
  }

  // ------------------------------------------------------------------ paste
  window.addEventListener("paste", (e) => {
    if (replayed.has(e)) return;
    const dt = e.clipboardData;
    if (!dt) return;
    const text = dt.getData("text/plain");
    const files = [...(dt.files || [])];
    const items = dt.items ? [...dt.items] : [];
    if (!text && !files.length && !items.some((i) => i.type && i.type.startsWith("image/"))) return;
    e.preventDefault(); e.stopImmediatePropagation();
    const target = e.target;
    (async () => {
      if (text && !(await decide("browser_paste", { text }))) return;
      for (const item of items) {
        if (!item.type || !item.type.startsWith("image/")) continue;
        const blob = item.getAsFile();
        if (!blob) continue;
        if (blob.size > 5 * 1024 * 1024) {
          if (!(await decide("browser_paste", { file_name: "paste.png", text: "", image_b64: "" }))) return;
          continue;
        }
        const buf = await blob.arrayBuffer();
        if (!(await decide("browser_paste", { file_name: "paste.png", image_b64: b64(buf) }))) return;
      }
      if (files.length && !(await inspectFiles(files, "browser_paste"))) return;
      if (text && !files.length) {
        target.focus && target.focus();
        if (!document.execCommand("insertText", false, text)) {
          if ("value" in target) target.value += text;
        }
      } else {
        const ndt = new DataTransfer(); files.forEach((f) => ndt.items.add(f)); if (text) ndt.setData("text/plain", text);
        const ev = new ClipboardEvent("paste", { clipboardData: ndt, bubbles: true, cancelable: true });
        replayed.add(ev); target.dispatchEvent(ev);
      }
    })();
  }, true);

  // ------------------------------------------------------------------ file picker uploads
  window.addEventListener("change", (e) => {
    const t = e.target;
    if (replayed.has(e) || !(t instanceof HTMLInputElement) || t.type !== "file" || !t.files || !t.files.length) return;
    e.stopImmediatePropagation();
    const files = [...t.files];
    (async () => {
      if (await inspectFiles(files, "browser_upload")) {
        const ev = new Event("change", { bubbles: true }); replayed.add(ev); t.dispatchEvent(ev);
      } else {
        t.value = "";       // the page never saw the file
      }
    })();
  }, true);

  // ------------------------------------------------------------------ drag and drop uploads
  window.addEventListener("drop", (e) => {
    if (replayed.has(e) || !e.dataTransfer || !e.dataTransfer.files.length) return;
    e.preventDefault(); e.stopImmediatePropagation();
    const files = [...e.dataTransfer.files], target = e.target;
    (async () => {
      if (!(await inspectFiles(files, "browser_upload"))) return;
      const ndt = new DataTransfer(); files.forEach((f) => ndt.items.add(f));
      const ev = new DragEvent("drop", { dataTransfer: ndt, bubbles: true, cancelable: true }); replayed.add(ev); target.dispatchEvent(ev);
    })();
  }, true);

  // ------------------------------------------------------------------ AI prompt submission (AI sites only)
  const promptOf = (el) => {
    const box = (el && el.closest && (el.closest("textarea,[contenteditable=''],[contenteditable='true']")))
      || document.querySelector("textarea, [contenteditable='true']");
    if (!box) return ["", null];
    return [box.value !== undefined && box.tagName === "TEXTAREA" ? box.value : box.innerText || "", box];
  };
  function resubmit(box, button) {
    if (button) { button.click(); return; }
    const form = box && box.closest("form");
    if (form && form.requestSubmit) { form.requestSubmit(); return; }
    const ev = new KeyboardEvent("keydown", { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true });
    replayed.add(ev); box && box.dispatchEvent(ev);
  }
  async function guardPrompt(e, box, text, button) {
    if (!text.trim() || (approved.text === text && Date.now() < approved.until)) return;
    e.preventDefault(); e.stopImmediatePropagation();
    if (await decide("ai_prompt", { text })) { approved = { text, until: Date.now() + 1500 }; resubmit(box, button); }
  }
  window.addEventListener("keydown", (e) => {
    if (replayed.has(e) || !isAiSite() || e.key !== "Enter" || e.shiftKey || e.isComposing) return;
    const [text, box] = promptOf(e.target);
    if (box && (box === e.target || box.contains(e.target))) guardPrompt(e, box, text, null);
  }, true);
  window.addEventListener("click", (e) => {
    if (!isAiSite()) return;
    const b = e.target && e.target.closest && e.target.closest("button[type=submit], button[aria-label*='end' i], button[data-testid*='send' i]");
    if (!b) return;
    const [text, box] = promptOf(b.closest("form") || b);
    guardPrompt(e, box, text, b);
  }, true);
  window.addEventListener("submit", (e) => {
    if (!isAiSite()) return;
    const [text, box] = promptOf(e.target);
    guardPrompt(e, box, text, null);
  }, true);

  // ------------------------------------------------------------------ web-form submissions (all other sites)
  // Text TYPED into a form never passes through paste or upload, so the form is checked when it is submitted.
  // Password fields are not read. Not covered: form.submit() called by script (no submit event) and data a page
  // sends with fetch/XHR without a form.
  const FORM_FIELDS = "textarea, input:not([type]), input[type=text], input[type=email], input[type=search], " +
    "input[type=tel], input[type=url], input[type=number], [contenteditable=''], [contenteditable='true']";
  const MAX_FORM_TEXT = 1024 * 1024;
  const approvedForms = new WeakMap();     // one synchronous replay of the inspected submission
  function formText(form) {
    const parts = [];
    for (const el of form.querySelectorAll(FORM_FIELDS)) {
      if (el.disabled) continue;
      const v = el.tagName === "TEXTAREA" || el.tagName === "INPUT" ? el.value : el.innerText;
      if (v && v.trim()) parts.push(v);
    }
    return parts.join("\n").slice(0, MAX_FORM_TEXT);
  }
  window.addEventListener("submit", (e) => {
    if (isAiSite()) return;                // AI sites: the prompt guard above
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const text = formText(form);
    if (!text.trim()) return;
    const submitter = e.submitter && e.submitter.form === form ? e.submitter : null;
    const action = submitter?.hasAttribute("formaction") ? submitter.getAttribute("formaction") : form.getAttribute("action");
    // Only the receiving origin is needed for hostname policy. Omit query strings and credentials.
    let url = location.origin;
    try {
      const dest = new URL(action || location.href, document.baseURI);
      if (["http:", "https:"].includes(dest.protocol)) url = dest.origin;
    } catch { /* invalid action: inspect against the page before invoking its handlers */ }
    const ok = approvedForms.get(form);
    if (ok && ok.text === text && ok.url === url && ok.submitter === submitter) {
      approvedForms.delete(form);
      return;
    }
    e.preventDefault(); e.stopImmediatePropagation();
    (async () => {
      if (!(await decide("browser_form", { text, url }))) return;
      if (submitter && submitter.form !== form) return;
      approvedForms.set(form, { text, url, submitter });
      try {
        HTMLFormElement.prototype.requestSubmit.call(form, submitter || undefined);
      } finally {
        approvedForms.delete(form);
      }
    })();
  }, true);
})();
