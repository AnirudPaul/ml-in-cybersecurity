/* CSD6011 SOC dashboard - live replay of real records through trained models. */

const PIDS = ["p1", "p2", "p3", "p4"];
const state = {};            // per-practical runtime counters + timer
let summary = {};

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const pct = v => (v === null || v === undefined) ? "—" : (v * 100).toFixed(1) + "%";
const num = v => (v === null || v === undefined) ? "—" : v.toFixed(4);

/* ---------------- theme + clock ---------------- */
$("#theme").onclick = () => {
  const cur = document.documentElement.getAttribute("data-theme");
  document.documentElement.setAttribute("data-theme", cur === "light" ? "dark" : "light");
};
setInterval(() => { $("#clock").textContent = new Date().toLocaleTimeString(); }, 1000);

/* ---------------- tabs ---------------- */
$$(".tab").forEach(t => t.onclick = () => {
  $$(".tab").forEach(x => x.classList.remove("active"));
  $$(".view").forEach(x => x.classList.remove("active"));
  t.classList.add("active");
  $("#view-" + t.dataset.view).classList.add("active");
});

/* ---------------- boot ---------------- */
init();

async function init() {
  summary = await (await fetch("/api/summary")).json();
  renderGlobal();
  renderOverview();
  PIDS.forEach(pid => {
    state[pid] = { timer: null, total: 0, flagged: 0, correct: 0 };
    renderPanelHead(pid);
    renderSideMetrics(pid);
  });
  wireControls();
}

/* ---------------- overview ---------------- */
function renderGlobal() {
  const models = Object.values(summary).flatMap(p => p.models);
  const ready = Object.values(summary).filter(p => p.available).length;
  const best = models.filter(m => m.f1 != null).sort((a, b) => b.f1 - a.f1)[0];
  const avgF1 = models.length
    ? models.reduce((s, m) => s + (m.f1 || 0), 0) / models.length : 0;

  $("#global-stats").innerHTML = [
    tile("Practicals ready", `${ready}/4`, "trained detectors", ready === 4 ? "ok" : "warn"),
    tile("Models evaluated", models.length, "across all views"),
    tile("Best F1", best ? best.f1.toFixed(4) : "—", best ? best.name : ""),
    tile("Mean F1", avgF1.toFixed(4), "all reported models"),
  ].join("");
}

function tile(k, v, s, cls = "") {
  return `<div class="stat"><div class="k">${k}</div>
    <div class="v ${cls}">${v}</div><div class="s">${s || ""}</div></div>`;
}

function renderOverview() {
  $("#overview-cards").innerHTML = PIDS.map(pid => {
    const p = summary[pid];
    const m = p.models[0];
    const metrics = m ? `
      <div class="metrics">
        <div class="metric"><b>${pct(m.accuracy)}</b><span>Acc</span></div>
        <div class="metric"><b>${pct(m.precision)}</b><span>Prec</span></div>
        <div class="metric"><b>${pct(m.recall)}</b><span>Rec</span></div>
        <div class="metric"><b>${m.f1 != null ? m.f1.toFixed(3) : "—"}</b><span>F1</span></div>
      </div>` : `<p class="muted" style="font-size:12px">Not trained yet — run the practical's train script.</p>`;
    return `<div class="card" data-goto="${pid}">
      <div class="top"><h2>${p.title}</h2><span class="owner">${p.owner}</span></div>
      <div class="ds">${p.subtitle} · <b>${p.dataset}</b></div>
      ${metrics}</div>`;
  }).join("");

  $$("[data-goto]").forEach(c => c.onclick = () =>
    $(`.tab[data-view="${c.dataset.goto}"]`).click());
}

/* ---------------- per-practical chrome ---------------- */
function renderPanelHead(pid) {
  const p = summary[pid];
  $(`#${pid}-title`).textContent = p.title;
  $(`#${pid}-sub`).textContent = `${p.subtitle} · ${p.dataset} · owner: ${p.owner}`;
  renderStats(pid);
}

function renderStats(pid) {
  const s = state[pid], p = summary[pid];
  const acc = s.total ? s.correct / s.total : null;
  $(`#${pid}-stats`).innerHTML = [
    tile(`${p.unit}s replayed`, s.total, "streamed from dataset"),
    tile("Flagged malicious", s.flagged, "model raised an alert", s.flagged ? "bad" : ""),
    tile("Live accuracy", acc === null ? "—" : pct(acc), "vs ground-truth label",
         acc === null ? "" : (acc > 0.9 ? "ok" : "warn")),
    tile("Detection rate", s.total ? pct(s.flagged / s.total) : "—", "of replayed sample"),
  ].join("");
}

function renderSideMetrics(pid) {
  const models = summary[pid].models;
  $(`#${pid}-models`).innerHTML = models.length ? models.map(m => `
    <div class="mrow"><span class="n">${m.name.replace(/^p\d_/, "")}</span>
      <span class="val">F1 ${m.f1 != null ? m.f1.toFixed(4) : "—"}</span></div>
    <div class="mrow"><span class="n">&nbsp;&nbsp;precision / recall</span>
      <span class="val">${pct(m.precision)} / ${pct(m.recall)}</span></div>
    ${m.roc_auc != null ? `<div class="mrow"><span class="n">&nbsp;&nbsp;ROC AUC</span>
      <span class="val">${num(m.roc_auc)}</span></div>` : ""}
    ${m.fpr != null ? `<div class="mrow"><span class="n">&nbsp;&nbsp;false-positive rate</span>
      <span class="val">${pct(m.fpr)}</span></div>` : ""}
  `).join("") : `<p class="muted" style="font-size:12px">No report yet.</p>`;

  const cm = models[0]?.confusion_matrix, labels = models[0]?.labels;
  $(`#${pid}-cm`).innerHTML = cm ? renderCM(cm, labels) : `<p class="muted" style="font-size:12px">—</p>`;
}

function renderCM(cm, labels) {
  const short = labels.map(l => l.length > 9 ? l.slice(0, 8) + "…" : l);
  let h = `<table class="cm"><tr><th></th>${short.map(l => `<th>${l}</th>`).join("")}</tr>`;
  cm.forEach((row, i) => {
    h += `<tr><th style="text-align:right">${short[i]}</th>` +
      row.map((v, j) => `<td class="${i === j ? "hit" : (v > 0 ? "miss" : "")}">${v.toLocaleString()}</td>`).join("") +
      `</tr>`;
  });
  return h + "</table>";
}

/* ---------------- simulation ---------------- */
function wireControls() {
  $$(".start").forEach(b => b.onclick = () => toggle(b.dataset.pid, b));
  $$(".clear").forEach(b => b.onclick = () => {
    const pid = b.dataset.pid;
    state[pid].total = state[pid].flagged = state[pid].correct = 0;
    $(`#${pid}-feed`).innerHTML = `<div class="empty">Cleared.</div>`;
    renderStats(pid);
  });
}

function toggle(pid, btn) {
  const s = state[pid];
  if (s.timer) {
    clearInterval(s.timer); s.timer = null;
    btn.textContent = "▶ Start simulation";
    btn.classList.remove("running");
    $(`#${pid}-status`).textContent = "paused";
    $(`#${pid}-status`).classList.remove("live");
    return;
  }
  const ms = +$(`.interval[data-pid="${pid}"]`).value;
  btn.textContent = "■ Stop";
  btn.classList.add("running");
  $(`#${pid}-status`).textContent = "live";
  $(`#${pid}-status`).classList.add("live");
  tick(pid);
  s.timer = setInterval(() => tick(pid), ms);
}

async function tick(pid) {
  let data;
  try {
    data = await (await fetch(`/api/replay/${pid}?n=3`)).json();
  } catch { return; }

  const feed = $(`#${pid}-feed`);
  if (data.error) {
    feed.innerHTML = `<div class="empty">${data.error}</div>`;
    return;
  }
  $(".empty", feed)?.remove();

  data.items.forEach(it => {
    const s = state[pid];
    s.total++;
    if (it.malicious) s.flagged++;
    if (it.correct) s.correct++;
    feed.prepend(alertEl(it));
  });
  while (feed.children.length > 60) feed.lastChild.remove();
  renderStats(pid);
}

function alertEl(it) {
  const el = document.createElement("div");
  // "miss" = model disagreed with the dataset's own label.
  el.className = "alert " + (!it.correct ? "miss" : it.malicious ? "bad" : "ok");

  const kv = Object.entries(it.detail)
    .map(([k, v]) => `<span>${k}: <b>${v}</b></span>`).join("");

  const reasons = (it.reasons && it.reasons.length) ? `
    <div class="reasons">
      ${it.reasons.map(r => `<div class="r"><b>${r.feature}</b>
        <span>value ${r.value} · weight +${r.contribution}</span></div>`).join("")}
    </div>` : "";

  el.innerHTML = `
    <div class="hd">
      <span class="verdict ${it.malicious ? "bad" : "ok"}">
        ${it.malicious ? "⚠ " : "✓ "}${it.predicted}
      </span>
      <span class="conf">
        ${!it.correct ? `<span class="tag wrong">truth: ${it.truth}</span> ` : ""}
        conf ${(it.confidence * 100).toFixed(1)}%
      </span>
    </div>
    <div class="kv">${kv}</div>
    ${reasons}`;
  return el;
}
