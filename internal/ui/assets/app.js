"use strict";
const $ = id => document.getElementById(id);
const scenarios = [
  ["DNS slowdown", "candidate.pcap"],
  ["Unchanged timing", "unchanged.pcap"],
  ["Retransmissions", "retries.pcap"],
  ["Ambiguous pairing", "ambiguous.pcap"]
];
const sides = ["baseline", "candidate"];
const selection = { baseline: "baseline.pcap", candidate: "candidate.pcap" };
let result = null;
let pending = null;
let opener = null;

function node(tag, text, className) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (className) el.className = className;
  return el;
}
function number(value) {
  return new Intl.NumberFormat(undefined, {maximumFractionDigits: 6}).format(value);
}
function timing(value, signed = false) {
  if (value == null) return "—";
  return (signed && value > 0 ? "+" : "") + number(value) + " ms";
}
function filename(side) {
  const source = selection[side];
  return typeof source === "string" ? source : source.name;
}
function updateFiles() {
  sides.forEach(side => $(side + "-name").textContent = filename(side));
  [...$("presets").children].forEach((button, i) => {
    button.setAttribute("aria-pressed", selection.baseline === "baseline.pcap" && selection.candidate === scenarios[i][1]);
  });
}
function setBusy(busy) {
  $("compare").disabled = busy;
  $("compare").firstChild.textContent = busy ? "Reading… " : "Compare ";
  $("results").setAttribute("aria-busy", String(busy));
}
async function compare() {
  pending?.abort();
  const request = new AbortController();
  pending = request;
  const data = new FormData();
  for (const side of sides) {
    const value = selection[side];
    data.append(typeof value === "string" ? side + "_demo" : side, value);
  }
  setBusy(true);
  $("results").hidden = true;
  $("notice").textContent = "Reading captures with TShark…";
  try {
    const response = await fetch("/api/compare", {method:"POST", headers:{"X-PacketAtlas":"compare"}, body:data, signal:request.signal});
    if (!response.ok) throw Error(await response.text());
    const next = await response.json();
    if (pending !== request) return;
    result = next;
    $("filter").value = "all";
    render();
    $("notice").textContent = "";
    $("results").hidden = false;
    $("results").classList.remove("result-in");
    requestAnimationFrame(() => $("results").classList.add("result-in"));
  } catch (error) {
    if (pending === request) $("notice").textContent = error.message || "Could not read the selected captures.";
  } finally {
    if (pending === request) { pending = null; setBusy(false); }
  }
}
function render() {
  const groups = result.groups;
  const matched = groups.filter(g => g.status === "matched");
  const pair = groups.length === 2 && matched.length === 2 && groups[0].protocol !== groups[1].protocol;
  let headline = "Inspect exchanges";
  if (pair) {
    const [dns, tcp] = groups;
    const sum = dns.delta_ms + tcp.delta_ms;
    if (sum <= 0) headline = sum === 0 ? "No net change" : "Faster overall";
    else if (dns.delta_ms === tcp.delta_ms) headline = "Equal increase";
    else headline = (dns.delta_ms > tcp.delta_ms ? "DNS" : "TCP") + " slowdown";
  } else if (!groups.length) headline = "No exchanges";
  $("headline").textContent = headline;
  $("conclusion").textContent = result.conclusion;
  const plotted = matched.slice(0, 3);
  const scale = Math.max(0.000001, ...plotted.flatMap(g => [g.baseline[0].duration_ms, g.candidate[0].duration_ms]));
  const plot = $("bars");
  plot.replaceChildren();
  for (const g of plotted) {
    const button = node("button", undefined, "plot");
    button.setAttribute("aria-label", "Inspect " + g.protocol + " timing for " + g.key);
    const label = node("div", g.protocol);
    label.append(node("span", number(g.baseline[0].duration_ms) + " → " + number(g.candidate[0].duration_ms) + " ms"));
    button.append(label);
    for (const side of sides) {
      const bar = node("i", undefined, side === "baseline" ? "track" : "track light");
      bar.style.width = (100 * g[side][0].duration_ms / scale) + "%";
      button.append(bar);
    }
    button.onclick = () => showEvidence(g, button);
    plot.append(button);
  }
  if (!plotted.length) plot.append(node("p", "No matched timings to plot."));
  document.querySelector(".legend").hidden = !plotted.length;
  document.querySelector(".chart-head strong").textContent = matched.length > 3 ? "First three matched exchanges" : "Exchange duration";
  renderRows();
}
function renderRows() {
  const groups = result.groups;
  const shown = groups.filter(g => $("filter").value === "all" || g.status === $("filter").value || ($("filter").value === "incomplete" && [...g.baseline, ...g.candidate].some(e => e.duration_ms == null)));
  $("count").textContent = shown.length + " of " + groups.length + " exchange groups";
  $("empty").hidden = shown.length !== 0;
  $("empty").textContent = groups.length ? "No exchanges match this filter." : "Neither capture contains a supported DNS query or TCP handshake.";
  const rows = $("rows");
  rows.replaceChildren();
  for (const g of shown) {
    const row = node("tr", undefined, "exchange-row");
    const name = node("td");
    name.append(node("strong", g.protocol === "TCP" ? "TCP handshake" : "DNS lookup"), node("small", g.key));
    row.append(name);
    for (const side of sides) {
      const attempts = g[side];
      row.append(node("td", attempts.length > 1 ? attempts.length + " attempts" : timing(attempts[0]?.duration_ms)));
    }
    row.append(node("td", timing(g.delta_ms, true)));
    const status = node("td");
    status.append(node("span", g.status, "status" + (g.status === "matched" ? "" : " issue")));
    const action = node("td");
    const button = node("button", "↗", "inspect");
    button.setAttribute("aria-label", "Inspect " + g.protocol + " packets for " + g.key);
    action.append(button);
    row.append(status, action);
    row.onclick = () => showEvidence(g, button);
    rows.append(row);
  }
}
function showEvidence(group, trigger) {
  opener = trigger;
  $("detail-title").textContent = group.protocol === "TCP" ? "TCP handshake" : "DNS lookup";
  $("detail-key").textContent = group.key + " · " + group.status;
  const body = $("detail-body");
  body.replaceChildren();
  for (const side of sides) {
    const section = node("section", undefined, "side");
    section.append(node("h3", side === "baseline" ? "Baseline" : "Candidate"), node("small", result[side + "_file"], "mono"));
    if (!group[side].length) section.append(node("p", "No exchange in this capture.", "muted"));
    group[side].forEach((exchange, i) => {
      const prefix = group[side].length > 1 ? "Attempt " + (i + 1) + " · " : "";
      section.append(node("h4", prefix + (exchange.duration_ms == null ? exchange.note : timing(exchange.duration_ms))));
      for (const packet of exchange.packets) {
        const line = node("div", undefined, "packet");
        const details = node("span", packet.role);
        details.append(node("small", packet.from + " → " + packet.to));
        line.append(node("b", "#" + packet.number), details);
        section.append(line);
      }
    });
    body.append(section);
  }
  $("evidence").showModal();
  $("evidence").scrollTop = 0;
}
scenarios.forEach(([name, fixture]) => {
  const button = node("button", name, "preset");
  button.onclick = () => {
    selection.baseline = "baseline.pcap";
    selection.candidate = fixture;
    sides.forEach(side => $(side).value = "");
    updateFiles();
    compare();
  };
  $("presets").append(button);
});
sides.forEach(side => {
  $(side).onchange = () => {
    const file = $(side).files[0];
    if (!file) return;
    pending?.abort(); pending = null;
    selection[side] = file;
    updateFiles(); setBusy(false);
    $("results").hidden = true;
    $("notice").textContent = "Capture selection changed. Choose Compare to inspect timings.";
  };
});
$("filter").onchange = renderRows;
$("compare").onclick = compare;
$("close").onclick = () => $("evidence").close();
$("evidence").onclick = event => {
  if (event.target !== $("evidence")) return;
  const box = $("evidence").getBoundingClientRect();
  if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) $("evidence").close();
};
$("evidence").onclose = () => opener?.focus();
function highlightNav() {
  document.querySelectorAll(".navlink").forEach(link => link.classList.toggle("active", link.hash === (location.hash || "#top")));
}
window.addEventListener("hashchange", highlightNav);
highlightNav();
updateFiles();
compare();
