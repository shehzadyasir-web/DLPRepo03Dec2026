// Reports tab: KPI tiles, daily trend (stacked bars by channel), top-N lists, impact, quality, exceptions.
// Charts are plain SVG/HTML. Colors: validated categorical slots 1-3, one per channel, fixed by entity
// (filtering channels never repaints the rest). Identity is never color-alone: legend + tooltip + table view.
"use strict";
(function () {
  const { h, api, can, fmt, state } = window.DLP;
  const $ = (s) => document.querySelector(s);
  const CH = ["network", "email", "endpoint", "cloud"];
  // validated categorical slots 1-4 in fixed order (validate_palette.js: worst adjacent CVD ΔE 11.8, normal ΔE 23.8);
  // same values as --series-* in app.css. Contrast < 3:1 for slots 2-4 -> legend + tooltip + table view.
  const COLOR = { network: "#257de0", email: "#f47230", endpoint: "#00b894", cloud: "#f2a600" };
  const NS = "http://www.w3.org/2000/svg";
  const nf = new Intl.NumberFormat("en-US");
  let last = null;

  function s(tag, attrs = {}, ...kids) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) el.setAttribute(k, v);
    for (const k of kids) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
    return el;
  }
  const isoDay = (d) => d.toISOString().slice(0, 10);

  // ------------------------------------------------------------------ tooltip
  const tip = () => $("#tooltip");
  function showTip(evt, title, rows) {
    const t = tip();
    t.replaceChildren(h("div", { class: "t" }, title), ...rows.map(([sw, k, v]) =>
      h("div", { class: "r" }, h("span", {}, sw ? h("span", { class: "sw", "data-color": sw }) : null, k), h("b", {}, v))));
    for (const el of t.querySelectorAll(".sw")) el.style.background = el.dataset.color; // CSSOM, CSP-safe
    t.hidden = false;
    const x = Math.min(evt.clientX + 14, window.innerWidth - t.offsetWidth - 8);
    const y = Math.min(evt.clientY + 14, window.innerHeight - t.offsetHeight - 8);
    t.style.left = `${x}px`; t.style.top = `${y}px`;
  }
  const hideTip = () => { tip().hidden = true; };

  // ------------------------------------------------------------------ controls
  function initControls() {
    if ($("#r-channels").childElementCount) return;
    const mine = state.me.channels;
    $("#r-channels").replaceChildren(...CH.filter((c) => mine.includes(c)).map((c) =>
      h("label", {}, h("input", { type: "checkbox", value: c, checked: true }), c)));
    const preset = () => {
      const v = $("#r-preset").value;
      const custom = v === "custom";
      $("#r-from").disabled = $("#r-to").disabled = !custom;
      if (!custom) {
        const to = new Date(); const from = new Date(to.getTime() - (Number(v) - 1) * 86400000);
        $("#r-to").value = isoDay(to); $("#r-from").value = isoDay(from);
      }
    };
    $("#r-preset").addEventListener("change", preset); preset();
    $("#r-apply").addEventListener("click", run);
    $("#r-print").addEventListener("click", () => window.print());
    $("#r-csv-summary").hidden = $("#r-csv-incidents").hidden = !can("report.export");
    $("#r-csv-summary").addEventListener("click", () => download("summary.csv"));
    $("#r-csv-incidents").addEventListener("click", () => download("incidents.csv"));
  }

  function query() {
    const p = new URLSearchParams();
    p.set("from", $("#r-from").value); p.set("to", $("#r-to").value);
    const chans = [...document.querySelectorAll("#r-channels input:checked")].map((i) => i.value);
    p.set("channel", chans.join(",") || "none");
    return p;
  }

  async function download(kind) {
    $("#r-error").textContent = "";
    try {
      const r = await fetch(`/api/reports/${kind}?${query()}`, { headers: { Authorization: `Bearer ${state.token}` } });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.status);
      const name = (r.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || `dlp-${kind}`;
      const url = URL.createObjectURL(await r.blob());
      const a = h("a", { href: url, download: name }); document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (e) { $("#r-error").textContent = "Export failed: " + e.message; }
  }

  async function run() {
    $("#r-error").textContent = "";
    if ([...document.querySelectorAll("#r-channels input:checked")].length === 0) {
      $("#r-error").textContent = "Select at least one channel."; return;
    }
    try {
      last = await api(`/api/reports/summary?${query()}`);
      render(last);
    } catch (e) { $("#r-error").textContent = e.message; $("#r-body").replaceChildren(); }
  }

  // ------------------------------------------------------------------ building blocks
  const card = (title, ...kids) => h("div", { class: "card" }, h("h3", {}, title), ...kids);
  const tile = (k, v, sub) => h("div", { class: "tile" }, h("div", { class: "k" }, k), h("div", { class: "v" }, v), h("div", { class: "s" }, sub));
  function table(cols, rows, numeric = []) {
    return h("table", { class: "grid" }, h("thead", {}, h("tr", {}, cols.map((c, i) => h("th", { class: numeric.includes(i) ? "num" : "" }, c)))),
      h("tbody", {}, rows.length ? rows.map((r) => h("tr", {}, r.map((v, i) => h("td", { class: numeric.includes(i) ? "num" : "" }, v ?? "—"))))
        : [h("tr", {}, h("td", { colspan: cols.length, class: "empty" }, "No data in this range."))]));
  }
  function legend(chans) {
    const el = h("div", { class: "legend" }, chans.map((c) => h("span", {}, h("span", { class: "sw", "data-color": COLOR[c] }), c)));
    for (const sw of el.querySelectorAll(".sw")) sw.style.background = sw.dataset.color;
    return el;
  }

  // Stacked daily bars. 2px surface gap between segments; rounded 4px on the top segment only.
  function trendChart(trend, chans) {
    // draw at the container's real pixel width so 11px text stays 11px (no viewBox scaling)
    const W = Math.max(480, ($("#r-body").clientWidth || 1100) - 34), H = 240, L = 36, R = 8, T = 8, B = 26;
    const totals = trend.map((d) => chans.reduce((a, c) => a + d[c], 0));
    const max = Math.max(1, ...totals);
    const step = niceStep(max); const top = Math.ceil(max / step) * step;
    const y = (v) => T + (H - T - B) * (1 - v / top);
    const bw = (W - L - R) / trend.length;
    const barW = Math.max(2, Math.min(28, bw * 0.7));
    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": "Incidents per day by channel" });
    for (let v = 0; v <= top; v += step) {
      svg.append(s("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), stroke: "var(--grid)", "stroke-width": 1 }));
      svg.append(s("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end" }, nf.format(v)));
    }
    const every = Math.ceil(trend.length / 10);
    trend.forEach((d, i) => {
      const cx = L + bw * i + bw / 2;
      let acc = 0;
      const live = chans.filter((c) => d[c] > 0);
      live.forEach((c, j) => {
        const y0 = y(acc), y1 = y(acc + d[c]); acc += d[c];
        const gap = j < live.length - 1 ? 2 : 0;          // 2px surface gap above each non-top segment
        const hgt = Math.max(1, y0 - y1 - (j > 0 ? 2 : 0));
        const isTop = j === live.length - 1;
        const x = cx - barW / 2, yy = y1;
        const path = isTop && hgt > 4
          ? `M${x},${yy + hgt} V${yy + 4} Q${x},${yy} ${x + 4},${yy} H${x + barW - 4} Q${x + barW},${yy} ${x + barW},${yy + 4} V${yy + hgt} Z`
          : `M${x},${yy} H${x + barW} V${yy + hgt} H${x} Z`;
        svg.append(s("path", { d: path, fill: COLOR[c], "data-gap": gap }));
      });
      if (i % every === 0) svg.append(s("text", { x: cx, y: H - 8, "text-anchor": "middle" }, d.day.slice(5)));
      const hit = s("rect", { x: L + bw * i, y: T, width: bw, height: H - T - B, fill: "transparent", "data-day": d.day });
      hit.addEventListener("mousemove", (e) => showTip(e, d.day,
        [...chans.map((c) => [COLOR[c], c, nf.format(d[c])]), [null, "Total", nf.format(totals[i])]]));
      hit.addEventListener("mouseleave", hideTip);
      svg.append(hit);
    });
    svg.append(s("line", { x1: L, x2: W - R, y1: y(0), y2: y(0), stroke: "#c9ced6", "stroke-width": 1 }));
    return h("div", { class: "chart" }, svg);
  }
  function niceStep(max) {
    const raw = max / 4; const mag = 10 ** Math.floor(Math.log10(raw || 1));
    return [1, 2, 5, 10].map((m) => m * mag).find((x) => x >= raw) || mag;
  }

  function hbars(items, label, value, tipRows) {
    if (!items.length) return h("div", { class: "empty" }, "No data in this range.");
    const max = Math.max(...items.map(value), 1);
    return h("div", {}, items.map((it) => {
      const fill = h("div", { class: "fill" });
      fill.style.width = `${(100 * value(it)) / max}%`;
      const row = h("div", { class: "hbar" }, h("div", { class: "lab", title: label(it) }, label(it)), h("div", { class: "track" }, fill),
        h("div", { class: "val" }, nf.format(value(it))));
      row.addEventListener("mousemove", (e) => showTip(e, label(it), tipRows(it)));
      row.addEventListener("mouseleave", hideTip);
      return row;
    }));
  }

  // ------------------------------------------------------------------ render
  function render(r) {
    const t = r.totals, q = r.quality, chans = r.channels;
    const would = r.enforcement_impact.would_have_been_stopped_in_monitor_mode;
    const wouldTotal = chans.reduce((a, c) => a + would[c].block + would[c].quarantine, 0);
    const days = r.trend.length;
    const body = [
      h("div", { class: "report-head" },
        h("h2", {}, "DLP management report"),
        h("span", { class: "muted" }, `${r.range.from.slice(0, 10)} to ${fmt(new Date(Date.parse(r.range.to) - 1000).toISOString()).slice(0, 10)} · ${days} day(s) · channels: ${chans.join(", ")} · event time, UTC`)),
      h("p", { class: "print-only muted" }, `Generated ${fmt(r.generated_at)} by ${state.me.username}. Enforcement simulated; values redacted.`),
      h("div", { class: "kpis" },
        tile("Incidents", nf.format(t.incidents), `${nf.format(t.open)} open · ${nf.format(t.closed)} closed`),
        tile("High / critical", nf.format(t.high_or_critical), t.incidents ? `${Math.round((100 * t.high_or_critical) / t.incidents)}% of incidents` : "—"),
        tile("Would have been stopped", nf.format(wouldTotal), "monitor-mode block/quarantine"),
        tile("False-positive rate", q.false_positive_rate === null ? "—" : `${(q.false_positive_rate * 100).toFixed(1)}%`, `${q.false_positives} of ${q.closed} closed`),
        tile("Median time to close", q.median_hours_to_close === null ? "—" : `${q.median_hours_to_close} h`, q.mean_hours_to_close === null ? "no closed incidents" : `mean ${q.mean_hours_to_close} h`),
        tile("Exception-allowed transfers", nf.format(r.exceptions.reduce((a, e) => a + e.transfers_allowed, 0)), `${r.exceptions.length} exception(s) used`)),
      card("Incidents per day by channel", legend(chans), trendChart(r.trend, chans),
        h("details", { class: "tableview" }, h("summary", {}, "Show table"),
          table(["Day", ...chans, "Total"], r.trend.filter((d) => chans.some((c) => d[c])).map((d) => [d.day, ...chans.map((c) => d[c]), chans.reduce((a, c) => a + d[c], 0)]),
            chans.map((_, i) => i + 1).concat([chans.length + 1])))),
      h("div", { class: "report-grid" },
        card("Top rules", hbars(r.top_rules, (x) => `${x.rule} · ${x.name}`, (x) => x.incidents,
          (x) => [[null, "Incidents", x.incidents], [null, "High/critical", x.high_or_critical], [null, "False positives", x.false_positives]])),
        card("Channel × severity", table(["Channel", "Critical", "High", "Medium", "Low", "Total"],
          chans.map((c) => [c, ...["critical", "high", "medium", "low"].map((sv) => t.channel_by_severity[c][sv]), t.by_channel[c]]), [1, 2, 3, 4, 5]),
          h("div", { class: "section-title" }, "Status"),
          table(["Open", "In progress", "Resolved", "False positive", "Accepted risk"], [["open", "in_progress", "resolved", "false_positive", "accepted_risk"].map((k) => t.by_status[k])], [0, 1, 2, 3, 4])),
        card("Top users", table(["User", "Incidents", "High/critical", "Channels"], r.top_users.map((x) => [x.key, x.incidents, x.high_or_critical, x.channels]), [1, 2, 3])),
        card("Top external destinations", table(["Destination (first external recipient / host)", "Incidents", "High/critical"], r.top_destinations.map((x) => [x.key, x.incidents, x.high_or_critical]), [1, 2])),
        card("Top removable devices (serials redacted)", table(["Device (vid:pid:serial)", "Incidents", "High/critical"], r.top_devices.map((x) => [x.key, x.incidents, x.high_or_critical]), [1, 2])),
        card("Enforcement impact",
          h("p", { class: "muted" }, r.enforcement_impact.note),
          table(["Channel", "Would block", "Would quarantine", "Blocked (enforce, sim.)", "Quarantined (enforce, sim.)"],
            chans.map((c) => [c, would[c].block, would[c].quarantine, r.enforcement_impact.applied_in_enforce_mode_simulated[c].block,
              r.enforcement_impact.applied_in_enforce_mode_simulated[c].quarantine]), [1, 2, 3, 4])),
        card("What could not be inspected",
          table(["Channel", "Content inspected", "Metadata only", "Uninspectable"], chans.map((c) => [c, r.visibility[c].content, r.visibility[c].metadata, r.visibility[c].uninspectable]), [1, 2, 3]),
          h("div", { class: "section-title" }, "Coverage gaps overlapping the range"),
          table(["Connector", "Opened", "Resolved", "Buffered events"], r.coverage_gaps.map((g) => [g.connector, fmt(g.ts), g.resolved_at ? fmt(g.resolved_at) : "open", g.buffered_events]), [3])),
        card("Exception usage",
          table(["Exception", "Rule", "Transfers allowed", "Users", "Last used"], r.exceptions.map((e) => [e.exception, e.rule, e.transfers_allowed, e.distinct_users, fmt(e.last)]), [2, 3]))),
    ];
    $("#r-body").replaceChildren(...body);
  }

  window.DLPReports = { show() { initControls(); run(); }, last: () => last };
})();
