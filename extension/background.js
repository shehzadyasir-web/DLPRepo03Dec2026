// DataWarden Browser Guard - background service worker. Relays inspection requests from pages to the local DLP agent
// (native-messaging host "com.acme.dlp") and returns its verdict. Nothing is sent anywhere else.
const HOST = "com.acme.dlp";
let port = null;
const waiting = new Map();
let seq = 0;

function connect() {
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener((msg) => {
    const w = waiting.get(msg.id);
    if (w) { waiting.delete(msg.id); w(msg); }
  });
  port.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError ? chrome.runtime.lastError.message : "disconnected";
    for (const [id, w] of waiting) w({ id, verdict: "allow", ok: false, error: "DLP agent unavailable: " + err });
    waiting.clear();
    port = null;
  });
}

// fail-open after 15 s: still tell the agent so Health records a coverage gap (inspection_missed / host_timeout).
function reportMissed(msg, reason) {
  try {
    if (!port) connect();
    if (!port) return;
    port.postMessage({
      type: "missed", id: `miss-${Date.now()}-${++seq}`, kind: msg.kind || "", url: msg.url || "",
      destination: msg.destination || "", detail: reason || "host_timeout",
      file_name: msg.file_name || "", app: "browser"
    });
  } catch (e) { /* host gone: silent-agent coverage gap still fires */ }
}

function ask(msg) {
  return new Promise((resolve) => {
    if (!port) { try { connect(); } catch (e) { resolve({ verdict: "allow", ok: false, error: String(e) }); return; } }
    const id = msg.id || `r${Date.now()}-${++seq}`;
    waiting.set(id, resolve);
    // agent not answering within 15 s -> fail open, and emit inspection_missed (coverage gap)
    setTimeout(() => {
      if (waiting.has(id)) {
        waiting.delete(id);
        if (msg.type === "inspect") reportMissed(msg, "host_timeout");
        resolve({ id, verdict: "allow", ok: false, error: "timeout" });
      }
    }, 15000);
    try { port.postMessage({ ...msg, id }); } catch (e) { waiting.delete(id); resolve({ id, verdict: "allow", ok: false, error: String(e) }); }
  });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !["inspect", "outcome", "ping"].includes(msg.type)) return false;
  ask(msg).then(sendResponse);
  return true;   // async response
});
