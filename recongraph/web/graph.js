/* ReconGraph front-end: Cytoscape graph + Qt WebChannel bridge to Python transforms. */
const STYLE = {
  Domain:       { color: "#3b82f6", shape: "round-rectangle" },
  IP:           { color: "#f59e0b", shape: "ellipse" },
  URL:          { color: "#06b6d4", shape: "round-tag" },
  Email:        { color: "#ec4899", shape: "round-diamond" },
  ASN:          { color: "#8b5cf6", shape: "hexagon" },
  Netblock:     { color: "#c084fc", shape: "round-octagon" },
  Organization: { color: "#a3e635", shape: "barrel" },
  Port:         { color: "#ef4444", shape: "round-triangle" },
  Technology:   { color: "#14b8a6", shape: "round-pentagon" },
  Registrar:    { color: "#eab308", shape: "barrel" },
  Location:     { color: "#f97316", shape: "star" },
  Certificate:  { color: "#22c55e", shape: "round-heptagon" },
  Repository:   { color: "#78716c", shape: "round-rectangle" },
  CodeFile:     { color: "#94a3b8", shape: "round-tag" },
  Hash:         { color: "#64748b", shape: "round-diamond" },
};
const MAX_PARALLEL = 6;
const $ = (id) => document.getElementById(id);
let bridge = null, jobSeq = 0, dirty = false, stopGen = 0;
let graphGen = 0; const jobGen = new Map();
let caseNotes = "";  // the project's case notes (Notes tab), saved in the file
let offerRestore = null;  // autosaved session found at startup: offered on the home screen until the graph changes
function graphReplaced() { graphGen++; hidePath(); }  // bumped when the whole graph is replaced (new / open / delete project): older results are dropped
let batchTotal = 0, batchDone = 0;            // progress of the current burst of work
const JOB_TIMEOUT_MS = 180000;                // a job still running after this is given up on
const pending = new Map();   // jobId -> { nodeId, resolve }
const queue = [];            // waiting jobs
const undoStack = [], redoStack = [];

if (typeof cytoscapeFcose !== "undefined") cytoscape.use(cytoscapeFcose);
const BIG = 1000;  // above this many elements, trade visual niceties for speed
const cy = cytoscape({
  container: $("cy"),
  maxZoom: 1.6, minZoom: 0.05,
  style: [
    { selector: "node", style: {
        "background-color": (n) => (STYLE[n.data("type")] || {}).color || "#94a3b8",
        "shape": (n) => (STYLE[n.data("type")] || {}).shape || "ellipse",
        "label": (n) => (n.data("label") || "") + (n.data("tagmark") || ""), "color": "#d7deea", "font-size": 10,
        "text-valign": "bottom", "text-margin-y": 5, "text-wrap": "ellipsis", "text-max-width": 160,
        "width": 30, "height": 30, "border-width": 2, "border-color": "#0f1218",
        "min-zoomed-font-size": 7 } },
    { selector: "node[icon]", style: {    // entity icon drawn inside the coloured node
        "background-image": "data(icon)", "background-width": "60%", "background-height": "60%",
        "background-position-x": "50%", "background-position-y": "50%", "background-clip": "none",
        "background-image-containment": "over" } },
    { selector: "node[?group]", style: {  // collapsed group of same-type leaves
        "background-color": "#1e293b", "shape": "round-rectangle", "border-color": "#64748b",
        "border-width": 2, "border-style": "double", "width": 64, "height": 38,
        "font-size": 11, "text-valign": "center", "text-margin-y": 0, "color": "#e2e8f0" } },
    { selector: "node[?group][flagged > 0]", style: { "border-color": "#ef4444" } },
    { selector: "node[shot]", style: {    // URL node with a screenshot: show it as a larger thumbnail
        "background-image": "data(shot)", "background-fit": "cover", "background-image-opacity": 1,
        "background-width": "100%", "background-height": "100%",   // undo the icon's 60% sizing
        "shape": "round-rectangle", "width": 90, "height": 60 } },
    { selector: "node[?flag]", style: { "border-color": "#ef4444", "border-width": 4 } },
    { selector: "node[?dismissed]", style: { "opacity": 0.4 } },  // false positives fade back
    { selector: "node[?hasNotes]", style: { "underlay-color": "#facc15", "underlay-opacity": 0.25, "underlay-padding": 6 } },
    { selector: "node:selected", style: { "border-color": "#fff", "border-width": 3 } },
    { selector: "node.busy", style: { "border-color": "#facc15", "border-style": "dashed", "border-width": 3 } },
    { selector: "node.dim, edge.dim", style: { "opacity": 0.15 } },
    { selector: "node.new", style: { "underlay-color": "#22c55e", "underlay-opacity": 0.45, "underlay-padding": 8 } },
    { selector: "node.path", style: { "border-color": "#a855f7", "border-width": 4 } },
    { selector: "edge.path", style: { "line-color": "#a855f7", "target-arrow-color": "#a855f7", "width": 3 } },
    { selector: "node.hit", style: { "border-color": "#facc15", "border-width": 4 } },
    { selector: "edge", style: {
        "width": 1.3, "line-color": "#334155", "target-arrow-color": "#334155",
        "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.8,
        "label": "data(label)", "font-size": 8, "color": "#64748b",
        "text-rotation": "autorotate", "text-background-color": "#0f1218",
        "text-background-opacity": 1, "text-background-padding": 1, "min-zoomed-font-size": 9 } },
    { selector: "edge[?manual]", style: { "line-style": "dashed", "line-color": "#facc15", "target-arrow-color": "#facc15" } },
    { selector: "edge:selected", style: { "line-color": "#3b82f6", "target-arrow-color": "#3b82f6" } },
  ],
});

/* ---------- helpers ---------- */
let logBuf = [], logFlush = null;
function log(msg, cls = "") {
  const d = document.createElement("div");
  d.className = cls;
  d.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
  logBuf.push(d);
  if (!logFlush) logFlush = requestAnimationFrame(flushLog);  // one DOM update per frame
}
function flushLog() {
  logFlush = null;
  const box = $("log"), frag = document.createDocumentFragment();
  logBuf.splice(0).forEach((d) => frag.appendChild(d));
  box.appendChild(frag);
  while (box.childElementCount > 1500) box.firstChild.remove();
  box.scrollTop = box.scrollHeight;
}
const entityId = (type, value) => `${type}:${value.trim().toLowerCase()}`;


// red border for nodes carrying something worth a look
/* ---------- tags ---------- */
const TAGS = [  // built-in tags: id, symbol shown after the node's name, key to toggle it
  { id: "reviewed", glyph: "✓", key: "1", color: "#22c55e", hint: "you've looked at this" },
  { id: "interesting", glyph: "★", key: "2", color: "#f59e0b", hint: "worth a closer look" },
  { id: "false positive", glyph: "✗", key: "3", color: "#94a3b8", hint: "not a real issue: hidden from flags, report and dashboard" },
  { id: "in scope", glyph: "◎", key: "4", color: "#3b82f6", hint: "part of what you're allowed to test" },
];
const TAG_BY_ID = Object.fromEntries(TAGS.map((t) => [t.id, t]));
function tagsOf(p) { return Array.isArray(p && p.tags) ? p.tags.filter((t) => typeof t === "string") : []; }
function tagGlyphs(tags) { return tags.map((t) => (TAG_BY_ID[t] ? TAG_BY_ID[t].glyph : "#")).join(""); }
function toggleTag(tag, nodes) {
  tag = String(tag || "").trim().toLowerCase().slice(0, 40);
  nodes = (nodes || cy.nodes(":selected")).filter((n) => !n.data("group"));
  if (!tag || !nodes.length) return;
  const allHave = nodes.every((n) => tagsOf(n.data("props")).includes(tag));
  snapshot();
  nodes.forEach((n) => {
    const p = { ...(n.data("props") || {}) };
    const t = tagsOf(p).filter((x) => x !== tag);
    if (!allHave) t.push(tag);
    if (t.length) p.tags = t; else delete p.tags;
    setProps(n, p);
  });
  log(`${allHave ? "Removed" : "Tagged"} ${nodes.length} entit${nodes.length > 1 ? "ies" : "y"} ${allHave ? "from" : "as"} "${tag}"`, "ok");
  tipCache.clear();
  scheduleList();
  showDetails();
}
function allTagsInUse() {
  const set = new Set(TAGS.map((t) => t.id));
  allEntityData().forEach((e) => tagsOf(e.data.props).forEach((t) => set.add(t)));
  return [...set];
}

function renderTagChips(nodes) {
  const box = $("dTags");
  box.replaceChildren();
  if (!nodes.length) return;
  const has = (tag) => nodes.every((n) => tagsOf(n.data("props")).includes(tag));
  const custom = [...new Set(nodes.flatMap((n) => tagsOf(n.data("props"))))].filter((t) => !TAG_BY_ID[t]);
  [...TAGS, ...custom.map((id) => ({ id, glyph: "#", key: "", hint: "your tag" }))].forEach((t) => {
    const b = document.createElement("button");
    b.className = "tagchip" + (has(t.id) ? " on" : "");
    b.textContent = `${t.glyph} ${t.id}`;  // text only
    b.title = `${t.hint}${t.key ? ` · key ${t.key}` : ""}`;
    b.setAttribute("aria-pressed", has(t.id) ? "true" : "false");
    if (TAG_BY_ID[t.id] && has(t.id)) b.style.borderColor = TAG_BY_ID[t.id].color;
    b.onclick = () => toggleTag(t.id, nodes);
    box.appendChild(b);
  });
  const add = document.createElement("input");
  add.className = "tagadd"; add.placeholder = "+ tag"; add.maxLength = 40; add.spellcheck = false;
  add.title = "Type your own tag and press Enter";
  add.onkeydown = (e) => { if (e.key === "Enter" && add.value.trim()) { toggleTag(add.value, nodes); } };
  box.appendChild(add);
}

function isFlagged(p) {
  if (tagsOf(p).includes("false positive")) return false;  // dismissed by the user
  return !!((p.vulns && p.vulns.length) || p.tls_error || p.vt_malicious > 0 ||
            p.takeover_risk || p.email_grade === "poor" || p.axfr_vulnerable ||
            (p.exposed_files && p.exposed_files.length) || p.exposure || p.phishing_risk ||
            (p.risky_ports && p.risky_ports.length) || p.leak || p.ti_malicious);
}
function setProps(node, props) {
  node.data("props", props);
  node.data("flag", isFlagged(props));
  node.data("hasNotes", !!(props.notes && props.notes.trim()));
  const tags = tagsOf(props);
  node.data("tagmark", tags.length ? "  " + tagGlyphs(tags) : "");
  node.data("dismissed", tags.includes("false positive"));
  if (props.screenshot) node.data("shot", props.screenshot);  // show saved screenshots on reload
}

// text of a node's properties for searching — without the screenshot's base64, which matches anything
function searchableProps(n) {
  const { screenshot, ...rest } = n.data("props") || {};
  return JSON.stringify(rest).toLowerCase();
}
let shotQueue = [];
function takeScreenshot(node) {
  shotQueue.push(node.id());
  node.addClass("busy");
  log(`Screenshot → ${node.data("value")}`);
  bridge.screenshot(node.data("value"));
}
function onScreenshot(url, dataUrl, error) {
  const node = cy.nodes().filter((n) => n.data("value") === url && shotQueue.includes(n.id())).first();
  shotQueue = shotQueue.filter((id) => !node.nonempty() || id !== node.id());
  if (node.empty()) return;
  node.removeClass("busy");
  if (error || !dataUrl) { log(`Screenshot failed for ${url}: ${error || "no image"}`, "err"); return; }
  snapshot();
  setProps(node, Object.assign({}, node.data("props"), { screenshot: dataUrl }));
  node.data("shot", dataUrl);
  log(`Screenshot captured for ${url}`, "ok");
  if (node.selected()) showDetails();
}

// origin: how this entity was first found ("To subdomains (cert logs) on acme.test", "added by you"…)
function addEntity(ent, near, origin) {
  const id = ent.id || entityId(ent.type, ent.value);
  let node = cy.getElementById(id);
  if (node.nonempty()) {
    setProps(node, Object.assign({}, node.data("props"), ent.props || {}));
    return { node, isNew: false };
  }
  const centre = () => { const ext = cy.extent(); return { x: (ext.x1 + ext.x2) / 2, y: (ext.y1 + ext.y2) / 2 }; };
  const pos = near ? { x: near.x, y: near.y } : freeSpotNear(centre());
  node = cy.add({ group: "nodes", position: pos,
    data: { id, type: ent.type, value: ent.value, label: ent.value, props: {},
            icon: ICONS[ent.type] || null } });
  const props = { ...(ent.props || {}) };
  if (origin && !props.found_by) { props.found_by = origin; props.found_at = new Date().toISOString(); }
  setProps(node, props);
  return { node, isNew: true };
}

function addEdge(src, tgt, label, manual = false) {
  const id = `${src}->${tgt}:${label}`;
  if (cy.getElementById(id).empty()) cy.add({ group: "edges", data: { id, source: src, target: tgt, label, manual } });
}

const MIN_GAP = 70;  // px between node centres when placing new nodes
// Spatial hash of node positions: free-space checks look at 9 cells instead of every node.
class Grid {
  constructor(ignore) {
    this.cells = new Map();
    cy.nodes().forEach((n) => { if (!ignore.has(n.id())) this.put(n.position()); });
  }
  key(x, y) { return `${Math.floor(x / MIN_GAP)},${Math.floor(y / MIN_GAP)}`; }
  put(p) { const k = this.key(p.x, p.y); (this.cells.get(k) || this.cells.set(k, []).get(k)).push({ x: p.x, y: p.y }); }
  free(p) {
    const cx = Math.floor(p.x / MIN_GAP), cyy = Math.floor(p.y / MIN_GAP);
    for (let dx = -1; dx <= 1; dx++) for (let dy = -1; dy <= 1; dy++) {
      for (const q of this.cells.get(`${cx + dx},${cyy + dy}`) || [])
        if (Math.hypot(q.x - p.x, q.y - p.y) < MIN_GAP) return false;
    }
    return true;
  }
}
function freeSpotNear(c, ignore = new Set(), startR = 0, grid = null) {
  grid = grid || new Grid(ignore);
  // spiral outwards from c until a spot with no node nearby is found
  for (let r = startR, step = 0; step < 400; step++, r += 6) {
    const tries = Math.max(1, Math.round((2 * Math.PI * r) / MIN_GAP));
    const off = Math.random() * Math.PI * 2;
    for (let k = 0; k < tries; k++) {
      const a = off + (2 * Math.PI * k) / tries;
      const pos = { x: c.x + r * Math.cos(a), y: c.y + r * Math.sin(a) };
      if (grid.free(pos)) return pos;
    }
  }
  return { x: c.x + (Math.random() - .5) * 400, y: c.y + (Math.random() - .5) * 400 };
}
function fanOut(source, nodes) {
  // Place new nodes on rings around `source`, filling each ring's free slots before moving outward.
  // Every candidate spot is checked once against a spatial grid, so this is linear in the number of
  // nodes (the old per-node spiral search took ~8 s for 1,000 results and froze the app on big imports).
  nodes = cy.collection(nodes).filter((n) => !n.removed());
  if (!nodes.length) return;
  const c = source.position();
  const grid = new Grid(new Set(nodes.map((n) => n.id())));  // existing nodes only
  const offset = Math.random() * Math.PI * 2;
  let r = 110 + Math.min(nodes.length, 40) * 5, i = 0, guard = 0;
  cy.batch(() => {
    while (i < nodes.length && guard++ < 5000) {
      const cap = Math.max(6, Math.floor((2 * Math.PI * r) / MIN_GAP));
      const slots = Math.min(cap, nodes.length - i);  // spread what's left evenly round this ring
      for (let k = 0; k < slots && i < nodes.length; k++) {
        const a = offset + (2 * Math.PI * k) / slots;
        const pos = { x: c.x + r * Math.cos(a), y: c.y + r * Math.sin(a) };
        if (!grid.free(pos)) continue;
        nodes[i++].position(pos);
        grid.put(pos);
      }
      r += MIN_GAP;
    }
    for (; i < nodes.length; i++) nodes[i].position(freeSpotNear(c, new Set([nodes[i].id()])));  // pathological fallback
  });
}

/* ---------- grouping: collapse a parent's many same-type leaf children into one "+N" node ---------- */
let GROUP_THRESHOLD = 25;        // offer to collapse when a parent gains more than this of one type
let groupSeq = 0;
// A group node has: data.group = true, data.gtype, data.gparent (source id), data.members (array of JSONs + edges).
function leafChildrenByType(parentId, type) {
  const p = cy.getElementById(parentId);
  if (p.empty()) return cy.collection();
  // flagged nodes are never hidden in a group: a finding must stay visible
  return p.outgoers("node").filter((n) => n.data("type") === type && !n.data("group") && !n.data("flag") &&
    n.outgoers("node").length === 0 && n.indegree() === 1);
}
// every entity's data, including the ones folded inside "+N" groups (for search, lists, compare)
function allEntityData() {
  const out = [];
  cy.nodes().forEach((n) => {
    if (n.data("group")) (n.data("members") || []).forEach((m) => out.push({ data: m.node.data, group: n }));
    else out.push({ data: n.data(), node: n });
  });
  return out;
}
// unpack groups under `parent` whose type is `type` (or any type), quietly — used by machines
function expandGroupsUnder(parent, type) {
  parent.outgoers("node[?group]").forEach((g) => {
    if (!type || g.data("gtype") === type) expandGroup(g, { quiet: true });
  });
}
let machinesRunning = 0;  // auto-grouping waits until no machine is running
function groupLabel(count, type, flagged) {
  return `+${count} ${type}${count > 1 ? "s" : ""}` + (flagged ? ` (${flagged}⚑)` : "");
}
function collapseGroup(parentId, type) {
  const members = leafChildrenByType(parentId, type);
  const parent = cy.getElementById(parentId);
  // one group per parent and type: new members join an existing group instead of starting a second one
  const existing = parent.outgoers("node[?group]").filter((g) => g.data("gparent") === parentId && g.data("gtype") === type);
  if (members.length < (existing.length ? 1 : 2)) return null;
  snapshot();
  const stored = members.map((n) => ({ node: n.json(), edges: n.connectedEdges().map((e) => e.json()) }));
  const flagged = members.filter((n) => n.data("flag")).length;
  let g;
  if (existing.length) {
    g = existing[0];
    const count = g.data("count") + members.length, allFlagged = (g.data("flagged") || 0) + flagged;
    g.data({ members: [...(g.data("members") || []), ...stored], count, flagged: allFlagged,
             label: groupLabel(count, type, allFlagged) });
    parent.edgesTo(g).remove();  // the link label carries the count
    addEdge(parentId, g.id(), `${count} ${type}s`);
    members.remove();
  } else {
    const id = `group:${parentId}:${type}:${++groupSeq}`;
    g = cy.add({ group: "nodes", position: { x: parent.position("x"), y: parent.position("y") },
      data: { id, group: true, gtype: type, gparent: parentId, count: members.length, flagged,
              members: stored, label: groupLabel(members.length, type, flagged), type } });
    addEdge(parentId, id, `${members.length} ${type}s`);
    members.remove();
    fanOut(parent, g);
  }
  log(`Grouped ${members.length} ${type} nodes under ${parent.data("value")} — double-click to expand`, "ok");
  updateCounts();
  return g;
}
function expandGroup(g, { quiet = false } = {}) {
  if (!g.data("group")) return;
  if (!quiet) snapshot();
  const parent = cy.getElementById(g.data("gparent"));
  const restored = [];
  cy.batch(() => {
    g.data("members").forEach((m) => {
      if (cy.getElementById(m.node.data.id).empty()) { cy.add(m.node); restored.push(cy.getElementById(m.node.data.id)); }
    });
    g.data("members").forEach((m) => m.edges.forEach((e) => {
      if (cy.getElementById(e.data.source).nonempty() && cy.getElementById(e.data.target).nonempty()
          && cy.getElementById(e.data.id).empty()) cy.add(e);
    }));
  });
  g.remove();
  cy.collection(restored).forEach((n) => {
    setProps(n, n.data("props") || {});
    if (!n.data("icon")) n.data("icon", ICONS[n.data("type")] || null);  // icons aren't saved; re-derive
  });
  if (parent.nonempty()) fanOut(parent, cy.collection(restored));
  if (!quiet) log(`Expanded ${restored.length} ${g.data("gtype")} nodes`, "ok");
  updateCounts();
}
function maybeAutoGroup(parentId, freshNodes) {
  // after a fan-out, if one type now exceeds the threshold, collapse it automatically
  if (machinesRunning > 0) return;  // a machine is about to work on these nodes; group when it's done
  const byType = {};
  freshNodes.forEach((n) => { byType[n.data("type")] = (byType[n.data("type")] || 0) + 1; });
  Object.keys(byType).forEach((type) => {
    if (leafChildrenByType(parentId, type).length > GROUP_THRESHOLD) collapseGroup(parentId, type);
  });
}

let renderModeTimer = null;
function updateCounts() {
  clearTimeout(renderModeTimer);
  renderModeTimer = setTimeout(updateRenderMode, 500);
  const busy = pending.size + queue.length;
  if (!busy) { batchTotal = 0; batchDone = 0; }
  const groups = cy.nodes("[?group]");
  const hidden = groups.reduce((s, g) => s + (g.data("count") || 0), 0);
  const real = cy.nodes().length - groups.length + hidden;
  $("counts").textContent = `${real} entities · ${cy.edges().length} links` +
    (hidden ? ` · ${hidden} grouped` : "") + (busy ? ` · ${batchDone}/${batchTotal} done` : "");
  $("stopBtn").hidden = !busy;
}
function stopAll() {
  stopGen++;                                   // running machines stop at their next step
  const dropped = queue.splice(0);
  dropped.forEach((q) => q.resolve(null));
  batchTotal -= dropped.length;
  log(`Stopped: ${dropped.length} queued job(s) cancelled` +
      (pending.size ? `, ${pending.size} already running will finish` : ""), "warn");
  updateCounts();
}
setInterval(() => {                            // watchdog: never leave a node spinning forever
  const now = Date.now();
  pending.forEach((p, job) => {
    if (now - p.started < JOB_TIMEOUT_MS) return;
    pending.delete(job);
    batchDone++;
    const n = cy.getElementById(p.nodeId);
    if (n.nonempty() && ![...pending.values()].some((x) => x.nodeId === p.nodeId)) n.removeClass("busy");
    log(`${p.name} on ${p.value} is taking too long — gave up waiting (results will still be added if they arrive)`, "warn");
    p.resolve(null);
    pump();
  });
}, 5000);

/* ---------- undo ---------- */
let unsaved = false;  // changed since last save/open (window title shows •)
let currentFile = "";  // name of the open investigation file ("" = not saved yet)
let recentFiles = [];
function updateTitle() {
  const name = currentFile || "Untitled investigation";
  if (bridge) bridge.setTitle(`${unsaved ? "• " : ""}${name} — ReconGraph`);
  $("fileName").textContent = name + (unsaved ? " •" : "");
  $("fileName").title = unsaved ? "Unsaved changes (autosaved every 20 s; Ctrl+S saves to the file)" : "All changes saved";
}
function onFileState(raw) {
  const st = JSON.parse(raw);
  if (st.error) { log(st.error, "err"); if (!$("home").hidden) $("homeMsg").textContent = st.error; return; }
  currentFile = st.name;
  unsaved = !st.saved;
  if (st.saved && st.name) log(`Saved/opened ${st.name}`, "ok");
  renderRecent(st.recent || []);
  $("projDelete").disabled = !currentFile;
  $("projDelete").title = currentFile ? `Delete ${currentFile} (moves it to the bin)` : "Save the project first — there's no file to delete yet";
  updateTitle();
}
function renderRecent(list) {
  recentFiles = list;
  const grp = $("recentGroup");
  const clash = (name) => recentFiles.filter((f) => f.name === name).length > 1;
  grp.replaceChildren(...recentFiles.map((f, i) => {
    const folder = f.path.split(/[\\/]/).slice(-2, -1)[0] || "";
    const o = new Option(clash(f.name) ? `${f.name} — ${folder}` : f.name, `recent:${i}`);  // text only
    o.title = f.path;
    return o;
  }));
  grp.hidden = !recentFiles.length;
}
function markDirty() {
  offerRestore = null;  // the next autosave overwrites the old session: stop offering it
  dirty = true;  // autosave
  if (!unsaved) { unsaved = true; updateTitle(); }
}
function graphState() {
  // Cytoscape's element JSON can share nested data with the live graph.
  return { els: structuredClone(cy.elements().jsons()), notes: caseNotes };
}
function historyCap() {
  return cy.elements().length > 3000 ? 8 : cy.elements().length > BIG ? 15 : 40;
}
function snapshot() {
  markDirty();
  undoStack.push(graphState());
  while (undoStack.length > historyCap()) undoStack.shift();
  redoStack.length = 0;  // a new change starts a new branch: nothing left to redo
}
function restoreState(state) {
  cy.elements().remove();
  cy.add(Array.isArray(state) ? state : state.els);
  if (!Array.isArray(state)) setCaseNotes(state.notes);
  cy.nodes().removeClass("busy");
  markDirty();
  updateCounts(); showDetails();
}
// internal = recovering from a failed load/import: that broken state must not become a "redo"
function undo({ internal = false } = {}) {
  const snap = undoStack.pop();
  if (!snap) return log("Nothing to undo", "warn");
  if (!internal) {
    redoStack.push(graphState());
    while (redoStack.length > historyCap()) redoStack.shift();
  }
  restoreState(snap);
}
function redo() {
  const next = redoStack.pop();
  if (!next) return log("Nothing to redo", "warn");
  undoStack.push(graphState());
  restoreState(next);
}
function removeSelected() {
  const sel = cy.$(":selected");
  if (sel.empty()) return;
  snapshot(); sel.remove(); updateCounts();
}

/* ---------- transforms ---------- */
function transformsFor(type) {
  return new Promise((res) => bridge.listTransforms(type, (s) => res(JSON.parse(s))));
}

function runTransform(node, name, force = false) {
  return new Promise((resolve) => {
    queue.push({ node, name, resolve, force });
    batchTotal++;
    pump();
  });
}
function pump() {
  while (pending.size < MAX_PARALLEL && queue.length) {
    const { node, name, resolve, force } = queue.shift();
    if (node.removed()) { resolve(null); continue; }
    const job = String(++jobSeq);
    pending.set(job, { nodeId: node.id(), resolve, started: Date.now(), name, value: node.data("value") });
    jobGen.set(job, graphGen);
    node.addClass("busy");
    log(`${name}${force ? " (fresh)" : ""} → ${node.data("value")}`);
    bridge.runTransform(job, JSON.stringify({
      id: node.id(), type: node.data("type"), value: node.data("value"), props: node.data("props") }), name, !!force);
  }
  updateCounts();
}

let activeConfirmed = false;
async function activeAllowed(name, type, nodes) {
  const t = (await transformsFor(type)).find((x) => x.name === name);
  if (!t || !t.active) return true;
  const scope = await new Promise((res) => bridge.scopeInfo((s) => res(JSON.parse(s))));
  if (scope.length || activeConfirmed) return true;  // with a scope set, Python enforces it per target
  const ok = confirm(`"${name}" is an ACTIVE transform: it sends traffic directly to ` +
    `${nodes.length === 1 ? nodes[0].data("value") : nodes.length + " targets"}.\n\n` +
    "Only run it on systems you own or are authorised to test.\n" +
    "Tip: set a Scope in ⚙ Settings and out-of-scope targets are blocked automatically.\n\nContinue?");
  if (ok) activeConfirmed = true;
  return ok;
}
async function runOnSelection(name, type, force = false) {
  const nodes = cy.nodes(":selected").filter((n) => n.data("type") === type);
  if (!nodes.length || !(await activeAllowed(name, type, nodes))) return;
  nodes.forEach((n) => runTransform(n, name, force));
}
function ago(ts) {
  const m = Math.round((Date.now() / 1000 - ts) / 60);
  return m < 60 ? `${m} min ago` : `${Math.round(m / 60)} h ago`;
}

async function runAll(node, { skipKeyed = true } = {}) {
  const ts = (await transformsFor(node.data("type"))).filter((t) => (t.hasKey || !skipKeyed) && !t.active);
  return Promise.all(ts.map((t) => runTransform(node, t.name)));
}

function finishJob(r) {
  const job = pending.get(r.jobId);
  if (job) batchDone++;                        // late results after a watchdog give-up aren't double counted
  pending.delete(r.jobId);
  // a result from before the graph was replaced belongs to the old project, even if this one has the same entity
  const gen = jobGen.get(r.jobId); jobGen.delete(r.jobId);
  const src = gen === graphGen ? cy.getElementById(r.sourceId) : cy.collection();
  if (src.nonempty() && ![...pending.values()].some((p) => p.nodeId === r.sourceId)) src.removeClass("busy");
  setTimeout(pump, 0);
  return { src, resolve: job ? job.resolve : () => {} };
}

function onDone(payload) {
  const r = JSON.parse(payload);
  const { src, resolve } = finishJob(r);
  if (src.empty()) return resolve(null);
  snapshot();
  if (r.props && Object.keys(r.props).length)
    setProps(src, Object.assign({}, src.data("props"), r.props));
  const fresh = [];
  cy.batch(() => {
    r.children.forEach(({ entity, label }) => {
      const { node, isNew } = addEntity(entity, src.position(), `${r.transform} on ${src.data("value")}`);
      if (isNew) fresh.push(node);
      if (label !== null && node.id() !== src.id()) addEdge(src.id(), node.id(), label);
    });
    (r.links || []).forEach(([a, b, label]) => {
      if (cy.getElementById(a).nonempty() && cy.getElementById(b).nonempty()) addEdge(a, b, label);
    });
  });
  fanOut(src, fresh);
  maybeAutoGroup(src.id(), fresh);
  log(`${r.transform} on ${src.data("value")}: ${r.children.length} result(s), ${fresh.length} new` +
      (r.cachedAt ? ` (cached ${ago(r.cachedAt)} — Shift+click to refresh)` : ""),
      r.children.length || Object.keys(r.props || {}).length ? "ok" : "warn");
  updateCounts();
  if (src.selected()) showDetails();
  resolve(fresh);
}

function onFail(payload) {
  const r = JSON.parse(payload);
  const { src, resolve } = finishJob(r);
  log(`${r.transform} on ${src.nonempty() ? src.data("value") : r.sourceId} failed: ${r.error}`, "err");
  updateCounts();
  resolve(null);
}

/* ---------- machines: run the specs defined once in Python (engine.MACHINE_SPECS) ---------- */
let MACHINE_SPECS = {};
const MACHINES = {};   // type -> [[label, fn]] for menus
function buildMachines(data) {
  MACHINE_SPECS = data.specs;
  data.gui.forEach((name) => {
    const spec = data.specs[name];
    (MACHINES[spec.type] = MACHINES[spec.type] || []).push([`⚙ ${spec.label}`, (node) => runSpec(name, node)]);
  });
}
function selectNodes(sel, root, named) {
  if (sel === "root") return [root];
  (sel.from || ["root"]).forEach((src) =>      // groups hide nodes; machines must see them
    (src === "root" ? [root] : named[src] || []).forEach((n) => { if (!n.removed()) expandGroupsUnder(n, sel.type); }));
  const base = root.data("value").toLowerCase();
  const out = [], seen = new Set();
  (sel.from || ["root"]).forEach((src) => {
    (src === "root" ? [root] : named[src] || []).forEach((n) => {
      if (n.removed()) return;
      n.outgoers("node").forEach((c) => {
        if (sel.type && c.data("type") !== sel.type) return;
        if (sel.sub && !c.data("value").toLowerCase().endsWith("." + base)) return;
        if (!seen.has(c.id())) { seen.add(c.id()); out.push(c); }
      });
    });
  });
  return out.slice(0, sel.limit || 10000);
}
async function runSpec(name, root) {
  machinesRunning++;
  try { await runSpecInner(name, root); } finally {
    machinesRunning--;
    if (!machinesRunning && !root.removed()) regroupUnder(root);
  }
}
function regroupUnder(root) {
  const types = new Set(root.outgoers("node[!group]").map((n) => n.data("type")));
  types.forEach((t) => { if (leafChildrenByType(root.id(), t).length > GROUP_THRESHOLD) collapseGroup(root.id(), t); });
}
async function runSpecInner(name, root) {
  const spec = MACHINE_SPECS[name], gen = stopGen;
  const before = new Set(cy.nodes().map((n) => n.id()));
  const flaggedBefore = new Set(cy.nodes("[?flag]").map((n) => n.id()));
  log(`⚙ ${spec.label} → ${root.data("value")}`, "ok");
  const named = {};
  for (const step of spec.steps) {
    if (gen !== stopGen || root.removed()) return log(`⚙ ${spec.label} stopped`, "warn");
    if (step.if_empty && selectNodes(step.if_empty, root, named).length) continue;
    const targets = selectNodes(step.on, root, named);
    if (step.as) named[step.as] = targets;
    await Promise.all(targets.flatMap((t) => step.run.map((tr) => runTransform(t, tr))));
  }
  if (gen !== stopGen) return log(`⚙ ${spec.label} stopped`, "warn");
  const added = cy.nodes().filter((n) => !before.has(n.id())).length;
  const newFlags = cy.nodes("[?flag]").filter((n) => !flaggedBefore.has(n.id()));
  log(`⚙ ${spec.label} done on ${root.data("value")}: ${added} new entities, ${newFlags.length} flagged`,
      newFlags.length ? "err" : "ok");
  if (newFlags.length) { cy.nodes().unselect(); newFlags.select(); }
  if (added > 3) layout();
}
function runMachine(fn, type) {
  cy.nodes(":selected").filter((n) => n.data("type") === type).forEach((n) => fn(n));
}

/* ---------- side panel ---------- */
/* ---------- plain-English explanations ---------- */
function plainData(n) {
  const { screenshot, ...props } = n.data("props") || {};  // the image is useless here and large
  return { id: n.id(), type: n.data("type"), value: n.data("value"), props };
}
// links the explanations actually use; on a hub with thousands of subdomains these must not be cut off
const KEY_LINKS = new Set(["NS", "MX", "A", "AAAA", "CNAME", "PTR", "announced by", "located in", "owned by",
                           "open port", "resolves to", "registrar", "certificate"]);
function explainPayload(n, cap = 300) {
  const nodes = new Map([[n.id(), plainData(n)]]), edges = [];
  const take = (e) => {
    const s = e.source(), t = e.target();
    if (s.data("group") || t.data("group")) return;
    nodes.set(s.id(), plainData(s)); nodes.set(t.id(), plainData(t));
    edges.push({ source: s.id(), target: t.id(), label: e.data("label") });
  };
  // one step out: important links always, the rest (e.g. 1,500 subdomains) only up to the cap
  const direct = n.connectedEdges();
  direct.filter((e) => KEY_LINKS.has(e.data("label"))).forEach(take);
  direct.filter((e) => !KEY_LINKS.has(e.data("label"))).slice(0, cap).forEach(take);
  // two steps out, only where it's needed: who hosts the IPs this points to (domain -> IP -> ASN)
  n.outgoers("node[type = 'IP']").forEach((ip) =>
    ip.outgoers("edge").filter((e) => KEY_LINKS.has(e.data("label"))).forEach(take));
  n.incomers("node[type = 'IP']").forEach((ip) => ip.outgoers("edge").filter((e) => e.data("label") === "announced by").forEach(take));
  return { node: plainData(n), nodes: [...nodes.values()], edges };
}
function askExplain(payload) {
  return new Promise((res) => bridge.explain(JSON.stringify(payload), (s) => res(JSON.parse(s))));
}
// everything is set as text, never HTML: values come from outside
function renderExplain({ what = "", facts = [], flags = [], why = "", tech = "" }) {
  const box = $("dExplain");
  box.querySelector(".ex-what").textContent = what;
  box.querySelector(".ex-flags").replaceChildren(...flags.map((f) => Object.assign(document.createElement("li"), { textContent: "⚑ " + f })));
  box.querySelector(".ex-facts").replaceChildren(...facts.map((f) => Object.assign(document.createElement("li"), { textContent: f })));
  box.querySelector(".ex-why").textContent = why ? "Why it matters: " + why : "";
  $("dTech").querySelector(".ex-techtext").textContent = tech;
  box.hidden = !(what || facts.length || flags.length);
}
async function showLinkDetails(edge, token) {
  const src = edge.source(), tgt = edge.target(), label = edge.data("label") || "";
  $("empty").hidden = true; $("details").hidden = false;
  $("dNodeOnly").hidden = true; $("dShot").hidden = true;
  $("dType").textContent = "Link";
  $("dValue").textContent = `${src.data("value") || src.data("label")} → ${tgt.data("value") || tgt.data("label")}`;
  $("dProps").textContent = JSON.stringify({ label, from: src.id(), to: tgt.id(), manual: !!edge.data("manual") }, null, 2);
  renderExplain({});
  if (src.data("group") || tgt.data("group")) {
    return renderExplain({ what: `${tgt.data("label")} folded under ${src.data("value")}. Expand the group to see each link.` });
  }
  const x = await askExplain({ link: { label }, source: plainData(src), target: plainData(tgt) });
  if (token !== detailsToken) return;
  renderExplain({ what: x.plain || "", tech: [label && `Link label: "${label}".`, x.tech].filter(Boolean).join(" ") });
}

let detailsToken = 0;
async function showDetails() {
  const token = ++detailsToken;  // later calls win; stale async renders bail out
  $("pathHint").hidden = cy.nodes(":selected").length !== 2 || !$("pathBox").hidden;
  const sel = cy.nodes(":selected");
  if (sel.empty()) {
    const edges = cy.edges(":selected");
    if (edges.nonempty()) return showLinkDetails(edges.last(), token);
    $("details").hidden = true; $("empty").hidden = false; return;
  }
  $("dNodeOnly").hidden = false;
  const n = sel.last(), type = n.data("type");
  if (n.data("group")) {
    $("empty").hidden = true; $("details").hidden = false;
    $("dType").textContent = "Group";
    $("dValue").textContent = `${n.data("count")} ${n.data("gtype")} nodes` +
      (n.data("flagged") ? ` · ${n.data("flagged")} flagged` : "");
    renderExplain({ what: `${n.data("count")} ${n.data("gtype")} entities folded into one node to keep the graph ` +
      `readable. Nothing is lost: expand it to see them all, or find them in the Entities tab.`,
      tech: "Leaf nodes of one type under the same parent are grouped automatically above the threshold in Settings." });
    $("dShot").hidden = true;
    $("dProps").textContent = n.data("members").map((m) => m.node.data.value).slice(0, 200).join("\n");
    $("dNotes").value = ""; $("dNotes").dataset.node = "";
    const box = $("dTransforms"); box.innerHTML = "";
    const b = document.createElement("button"); b.className = "tbtn"; b.textContent = "Expand group";
    b.onclick = () => expandGroup(n); box.appendChild(b);
    return;
  }
  const sameType = sel.filter((x) => x.data("type") === type).length;
  const mult = sameType > 1 ? ` (×${sameType})` : "";
  $("empty").hidden = true; $("details").hidden = false;
  $("dType").textContent = type + (sel.length > 1 ? `  ·  ${sel.length} selected` : "");
  $("dValue").textContent = n.data("value");
  const fp = n.data("props") || {};
  $("dFound").textContent = fp.found_by ? `Source: ${fp.found_by}` + (fp.found_at ? ` · ${shortTime(fp.found_at)}` : "") : "";
  renderTagChips(sel.filter((x) => !x.data("group")));
  const { notes, screenshot, ...rest } = n.data("props") || {};
  $("dProps").textContent = JSON.stringify(rest, null, 2);
  // built with DOM properties, never HTML: node values come from outside (URLs, imports, shared files)
  $("dShot").replaceChildren();
  if (typeof screenshot === "string" && screenshot.startsWith("data:image/")) {
    const img = document.createElement("img");
    img.src = screenshot;
    img.alt = `screenshot of ${n.data("value")}`;
    $("dShot").appendChild(img);
  }
  $("dShot").hidden = !screenshot;
  $("dNotes").value = notes || "";
  $("dNotes").dataset.node = n.id();
  renderExplain({});
  const [ts, x] = await Promise.all([transformsFor(type), sel.length === 1 ? askExplain(explainPayload(n)) : null]);
  if (token !== detailsToken) return;
  if (x && !x.error) renderExplain(x);
  else if (sel.length > 1) renderExplain({ what: `${sel.length} entities selected. Transforms below run on all the selected ${type}s.` });
  const box = $("dTransforms");
  box.innerHTML = "";
  const btn = (label, desc, onclick, cls = "") => {
    const b = document.createElement("button");
    b.className = "tbtn " + cls;
    b.innerHTML = "<span></span><small></small>";
    b.firstChild.textContent = label; b.lastChild.textContent = desc;
    b.onclick = onclick; b.title = "Shift+click: skip the cache and fetch fresh"; box.appendChild(b);
  };
  (MACHINES[type] || []).forEach(([label, fn]) => btn(label + mult, "Runs several transforms in sequence", () => runMachine(fn, type), "machine"));
  if (!ts.length) box.insertAdjacentHTML("beforeend", '<div class="muted">No transforms for this type.</div>');
  ts.forEach((t) => btn((t.needsKey ? "🔑 " : "") + t.name + mult,
    t.hasKey ? t.description : `Needs ${t.needsKey} API key — click ⚙`,
    (e) => runOnSelection(t.name, type, e.shiftKey), t.hasKey ? "" : "nokey"));
}
cy.on("select unselect", "node", () => showDetails());
cy.on("select unselect", "edge", () => showDetails());  // click a link to have it explained
$("dNotes").addEventListener("change", (e) => {
  const n = cy.getElementById(e.target.dataset.node);
  if (n.empty()) return;
  snapshot();
  setProps(n, Object.assign({}, n.data("props"), { notes: e.target.value }));
});

/* ---------- tabs + entity list ---------- */
function setTab(which) {
  const tab = which === true ? "list" : which === false ? "details" : which;  // back-compat: bool
  for (const [name, btn, view] of [["details", "tabDetails", "detailView"], ["list", "tabList", "listView"],
                                   ["time", "tabTime", "timeView"], ["notes", "tabNotes", "notesView"],
                                   ["mon", "tabMon", "monView"]]) {
    $(btn).classList.toggle("on", tab === name);
    $(view).hidden = tab !== name;
  }
  if (tab === "list") renderList();
  if (tab === "mon") renderMonitors();
  if (tab === "time") renderTimeline();
}
$("tabDetails").onclick = () => setTab("details");
$("tabList").onclick = () => setTab("list");
$("tabMon").onclick = () => setTab("mon");
$("tabTime").onclick = () => setTab("time");
$("tabNotes").onclick = () => { setTab("notes"); $("caseNotes").focus(); };

// Parses + validates a saved graph. Returns null (and logs why) if it isn't one, without touching the graph.
function parseGraphFile(s, what = "file") {
  let g;
  try { g = JSON.parse(s); } catch (e) { log(`Can't open ${what}: it isn't valid JSON (${e.message})`, "err"); return null; }
  const els = g && g.elements;
  const ok = els && typeof els === "object" && Array.isArray(els.nodes || []) && Array.isArray(els.edges || []) &&
    (els.nodes || []).every((n) => n && n.data && n.data.id && n.data.type);
  if (!ok) { log(`Can't open ${what}: it isn't a ReconGraph investigation`, "err"); return null; }
  els.nodes = els.nodes || []; els.edges = els.edges || [];
  // drop edges pointing at nodes that don't exist (hand-edited / truncated files) instead of failing to load
  const ids = new Set(els.nodes.map((n) => n.data.id));
  const before = els.edges.length;
  els.edges = els.edges.filter((e) => e && e.data && ids.has(e.data.source) && ids.has(e.data.target));
  if (els.edges.length < before) log(`Ignored ${before - els.edges.length} broken link(s) in ${what}`, "warn");
  return g;
}
function loadGraphText(s) {
  const g = parseGraphFile(s);
  if (!g) return;
  graphReplaced();
  snapshot();
  setCaseNotes(g.notes);
  closeHome();
  cy.elements().remove();
  try {
    cy.add(g.elements);
  } catch (e) {               // should not happen after validation, but never leave the user with nothing
    undo({ internal: true });
    return log(`Can't open file: ${e.message} — your graph was left as it was`, "err");
  }
  cy.elements().removeClass("busy path dim hit new");
  cy.nodes().forEach((n) => {
    setProps(n, n.data("props") || {});
    if (!n.data("group") && !n.data("icon")) n.data("icon", ICONS[n.data("type")] || null);
  });
  const unplaced = (g.elements.nodes || []).some((n) => !n.position);
  if (unplaced) {  // graphs made headless (CLI / monitor) have no positions
    runLayout({ ...organicOpts(true), animate: false });
    cy.fit(undefined, 40);
  } else if (g.zoom) { cy.zoom(g.zoom); cy.pan(g.pan); } else cy.fit(undefined, 40);
  updateCounts();
  log(`Loaded ${cy.nodes().length} entities`, "ok");
}

/* ---------- monitors ---------- */
const INTERVAL_LABEL = { 3600: "hourly", 21600: "every 6h", 86400: "daily", 604800: "weekly" };
function intervalText(s) { return INTERVAL_LABEL[s] || `every ${Math.round(s / 3600)}h`; }
function renderMonitors() {
  bridge.listMonitors((s) => {
    const mons = JSON.parse(s), box = $("monBody");
    box.innerHTML = "";
    if (!mons.length) { box.innerHTML = '<div class="more">No monitors yet.</div>'; return; }
    mons.forEach((m) => {
      const c = m.last_change;
      const changed = c && c.changed;
      const statusBits = [];
      if (c) {
        if (c.baseline) statusBits.push("baseline set");
        else if (changed) statusBits.push(`${c.added || 0} new, ${c.newly_flagged || 0} flagged, ${c.gone || 0} gone`);
        else statusBits.push("no change");
      }
      const d = document.createElement("div");
      d.className = "moncard" + (changed ? " changed" : "");
      d.innerHTML = `<div class="monhead"><b></b><span class="monctl"></span></div>
        <div class="muted mon-sub"></div><div class="mon-status"></div>`;
      d.querySelector("b").textContent = m.name;
      d.querySelector(".mon-sub").textContent =
        `${m.targets.join(", ")} · ${m.machines.join(", ")} · ${intervalText(m.interval)}` +
        (m.running ? " · running…" : m.enabled ? (m.next_run ? ` · next ${m.next_run}` : "") : " · paused");
      d.querySelector(".mon-status").textContent =
        (m.last_run ? `last run ${m.last_run}: ${statusBits.join("")}` : "not run yet") +
        (c && c.error ? ` — ${c.error}` : "");
      const ctl = d.querySelector(".monctl");
      const btn = (label, title, fn) => { const b = document.createElement("button"); b.textContent = label;
        b.title = title; b.className = "iconbtn"; b.onclick = fn; ctl.appendChild(b); };
      btn("▶", "Run now", () => bridge.runMonitorNow(m.id));
      btn(m.enabled ? "⏸" : "▶▶", m.enabled ? "Pause" : "Resume",
          () => bridge.updateMonitor(JSON.stringify({ id: m.id, enabled: !m.enabled })));
      if (c && (changed || c.details)) btn("⋯", "Show last changes", () => showMonDetails(m));
      btn("🗑", "Delete monitor", () => { if (confirm(`Delete monitor "${m.name}"?`)) bridge.deleteMonitor(m.id); });
      if (m.last_run) {
        btn("⇲", "Load this monitor's latest graph", () => {
          bridge.monitorState(m.id, (g) => { if (g) { loadGraphText(g); setTab("details"); } });
        });
      }
      box.appendChild(d);
    });
  });
}
function showMonDetails(m) {
  const c = m.last_change || {};
  const lines = (c.details || []);
  log(`Monitor "${m.name}" — ${m.last_run}: ${c.added || 0} new, ${c.newly_flagged || 0} newly flagged, ${c.gone || 0} gone`,
      c.changed ? "warn" : "ok");
  lines.forEach((l) => log("  " + l, l.startsWith("⚑") ? "err" : ""));
}
// monitor dialog
function openMonitorDialog() {
  const roots = cy.nodes().filter((n) => n.indegree(false) === 0);
  const targets = (roots.length ? roots : cy.nodes()).map((n) => n.data("value"));
  $("monName").value = targets[0] ? targets[0] : "";
  $("monTargets").value = targets.join("\n");
  // machine checkboxes (exclude active ⚡ machines from scheduled runs by default)
  const box = $("monMachines"); box.innerHTML = "";
  Object.entries(MACHINE_SPECS).forEach(([key, spec]) => {
    const id = "mon_m_" + key;
    const wrap = document.createElement("label"); wrap.className = "chk";
    wrap.innerHTML = `<input type="checkbox" id="${id}" value="${key}" ${spec.active ? "" : ""}> ${spec.label}`;
    if (["footprint", "security"].includes(key)) wrap.querySelector("input").checked = true;
    if (spec.active) wrap.querySelector("input").dataset.active = "1";
    box.appendChild(wrap);
  });
  $("monModal").hidden = false;
}
$("newMonBtn").onclick = openMonitorDialog;
$("cancelMon").onclick = () => { $("monModal").hidden = true; };
$("saveMon").onclick = async () => {
  const targetLines = $("monTargets").value.split(/\n+/).map((x) => x.trim()).filter(Boolean);
  if (!targetLines.length) return alert("Add at least one target.");
  const machines = [...document.querySelectorAll("#monMachines input:checked")].map((i) => i.value);
  if (!machines.length) return alert("Pick at least one machine.");
  const activeChosen = [...document.querySelectorAll("#monMachines input:checked")].some((i) => i.dataset.active);
  if (activeChosen && !confirm("This monitor includes an ACTIVE machine that sends traffic to the targets on every run. " +
      "Only schedule this for systems you own or are authorised to test. Continue?")) return;
  // resolve each line to {type, value} via Python
  const { entities: ents, skipped } = await new Promise((res) =>
    bridge.prepareEntities(targetLines.join("\n"), "Auto", (s) => res(JSON.parse(s))));
  if (skipped.length && !confirm(`These targets aren't valid and will be left out:\n\n${skipped.join("\n")}\n\nContinue?`)) return;
  if (!ents.length) return alert("No valid targets.");
  const targets = ents.map((e) => ({ type: e.type, value: e.value }));
  bridge.createMonitor(JSON.stringify({ name: $("monName").value.trim(), targets, machines,
    interval: parseInt($("monInterval").value, 10) }));
  $("monModal").hidden = true;
  setTab("mon");
  log(`Monitor created for ${targets.map((t) => t.value).join(", ")}`, "ok");
};
let listTimer = null;
function scheduleList() { if (!$("listView").hidden) { clearTimeout(listTimer); listTimer = setTimeout(renderList, 250); } }
function renderList() {
  const sel = $("listType"), cur = sel.value;
  const all = allEntityData();                      // includes members folded inside "+N" groups
  const types = [...new Set(all.map((e) => e.data.type))].sort();
  sel.replaceChildren(new Option("All types", ""), ...types.map((t) => new Option(t, t)));  // text only
  sel.value = types.includes(cur) ? cur : "";
  const tagSel = $("listTag"), curTag = tagSel.value;
  tagSel.replaceChildren(new Option("Any tag", ""), new Option("Untagged", "__none"),
                         ...allTagsInUse().map((t) => new Option(`${TAG_BY_ID[t] ? TAG_BY_ID[t].glyph : "#"} ${t}`, t)));
  tagSel.value = [...tagSel.options].some((o) => o.value === curTag) ? curTag : "";
  const wantTag = tagSel.value;
  const q = $("listFilter").value.trim().toLowerCase(), onlyFlag = $("listFlagged").checked,
        onlyNew = $("listNew").checked;
  const propsText = (d) => { const { screenshot, ...rest } = d.props || {}; return JSON.stringify(rest).toLowerCase(); };
  const rows = all.filter((e) => (!sel.value || e.data.type === sel.value) &&
    (!wantTag || (wantTag === "__none" ? !tagsOf(e.data.props).length : tagsOf(e.data.props).includes(wantTag))) &&
    (!onlyFlag || e.data.flag) && (!onlyNew || (e.node ? e.node.hasClass("new") : e.group.hasClass("new"))) &&
    (!q || (e.data.value || "").toLowerCase().includes(q) || propsText(e.data).includes(q)))
    .sort((a, b) => (!!b.data.flag - !!a.data.flag) || a.data.type.localeCompare(b.data.type) ||
                    (a.data.value || "").localeCompare(b.data.value || ""));
  const body = $("listBody"); body.innerHTML = "";
  rows.slice(0, 500).forEach((e) => {
    const d = document.createElement("div");
    d.className = "li" + (e.data.flag ? " flag" : "");
    d.innerHTML = '<span class="dot"></span><span class="v"></span><span class="d"></span>';
    d.querySelector(".dot").style.background = (STYLE[e.data.type] || {}).color || "#94a3b8";
    d.querySelector(".v").textContent = e.data.value;
    d.querySelector(".d").textContent = e.node ? `${e.data.type} · ${e.node.degree()}` : `${e.data.type} · in group`;
    d.title = e.node ? "Click: select & centre · Double-click: open details"
                     : "In a collapsed group — click to expand the group and select it";
    d.onclick = (ev) => {
      if (!e.node && e.group && !e.group.removed()) expandGroup(e.group);   // unfold its group first
      const n = cy.getElementById(e.data.id);
      if (n.empty()) return;
      if (!ev.ctrlKey && !ev.metaKey) cy.nodes().unselect();
      n.select();
      cy.animate({ center: { eles: n } }, { duration: 250 });
    };
    d.ondblclick = () => setTab(false);
    body.appendChild(d);
  });
  if (rows.length > 500) body.insertAdjacentHTML("beforeend", `<div class="more">…and ${rows.length - 500} more — narrow the filter</div>`);
  if (!rows.length) body.innerHTML = '<div class="more">No matching entities.</div>';
}
["listType", "listTag", "listFlagged", "listNew"].forEach((id) => $(id).addEventListener("change", renderList));
$("listFilter").addEventListener("input", renderList);
cy.on("add remove data", scheduleList);

/* ---------- compare with saved investigation ---------- */
function onCompare(payload) {
  const { name, graph: raw } = JSON.parse(payload);
  const graph = parseGraphFile(JSON.stringify(raw), name);
  if (!graph) return;
  const old = new Map();
  (graph.elements.nodes || []).forEach((n) => {          // unpack groups in the old save
    if (n.data.group) (n.data.members || []).forEach((m) => old.set(m.node.data.id, m.node.data));
    else old.set(n.data.id, n.data);
  });
  const now = new Map(allEntityData().map((e) => [e.data.id, e]));
  cy.nodes().removeClass("new");
  const addedIds = [...now.keys()].filter((id) => !old.has(id));
  const added = cy.nodes("[!group]").filter((n) => !old.has(n.id()));
  cy.nodes("[?group]").forEach((g) => {                // a group with new members glows too
    if ((g.data("members") || []).some((m) => !old.has(m.node.data.id))) g.addClass("new");
  });
  const removed = [...old.values()].filter((d) => !now.has(d.id));
  const newFlags = cy.nodes("[!group]").filter((n) => n.data("flag") && old.has(n.id()) && !isFlagged(old.get(n.id()).props || {}));
  added.addClass("new");
  log(`Compared with ${name}: ${addedIds.length} new, ${removed.length} gone, ${newFlags.length} newly flagged`,
      added.length || newFlags.length ? "warn" : "ok");
  const byType = {};
  added.forEach((n) => { byType[n.data("type")] = (byType[n.data("type")] || 0) + 1; });
  if (added.length) log("  new: " + Object.entries(byType).map(([t, c]) => `${c} ${t}`).join(", "));
  removed.slice(0, 15).forEach((d) => log(`  gone: ${d.type} ${d.value}`));
  if (removed.length > 15) log(`  …and ${removed.length - 15} more gone`);
  newFlags.forEach((n) => log(`  newly flagged: ${n.data("value")}`, "err"));
  $("listNew").parentElement.hidden = false;
  scheduleList();
}
function clearCompare() { cy.nodes().removeClass("new"); $("listNew").checked = false;
  $("listNew").parentElement.hidden = true; scheduleList(); }

/* ---------- path finder: how do two entities connect? ---------- */
let pathRoutes = [], pathIdx = 0, pathAvoided = false, pathIds = new Set();
const routeKey = (p) => p.edges().map((e) => e.id()).sort().join("|");
function isDismissedNode(n) { return tagsOf(n.data("props")).includes("false positive"); }
// up to `max` different routes, shortest first; skips false positives when there's another way round
function routesBetween(a, b, max = 3) {
  const fp = cy.nodes().filter((n) => n !== a && n !== b && isDismissedNode(n));
  const search = (eles) => eles.aStar({ root: a, goal: b, directed: false });
  let base = cy.elements().not(fp).not(fp.connectedEdges());
  let best = search(base), avoided = false;
  if (fp.nonempty()) {
    const direct = search(cy.elements());  // would the plain shortest route have gone through a false positive?
    if (!best.found) { base = cy.elements(); best = direct; }
    else avoided = direct.found && direct.path.nodes().some((n) => n !== a && n !== b && isDismissedNode(n));
  }
  if (!best.found) return { routes: [], avoided: false };
  const seen = new Set([routeKey(best.path)]), others = [];
  best.path.edges().forEach((e) => {                  // detours: the best route without one of its links
    const r = search(base.not(e));
    if (r.found && !seen.has(routeKey(r.path))) { seen.add(routeKey(r.path)); others.push(r.path); }
  });
  others.sort((x, y) => x.edges().length - y.edges().length);
  return { routes: [best.path, ...others].slice(0, max), avoided };
}
function showPath() {
  const sel = cy.nodes(":selected");
  if (sel.length !== 2) return log("Select exactly two entities to see how they connect", "warn");
  const [a, b] = [sel[0], sel[1]];
  const { routes, avoided } = routesBetween(a, b);
  setTab("details");
  $("pathBox").hidden = false; $("pathHint").hidden = true;
  $("pathTitle").textContent = `${a.data("value")} ↔ ${b.data("value")}`;
  cy.elements().removeClass("path dim");
  if (!routes.length) {
    $("pathSummary").textContent = "These two aren't connected in this graph yet. Run more transforms on either of them " +
      "(or both) and try again.";
    $("pathSteps").replaceChildren(); $("pathOther").hidden = true; $("pathCount").textContent = "";
    return log(`No connection between ${a.data("value")} and ${b.data("value")}`, "warn");
  }
  pathRoutes = routes; pathIdx = 0; pathAvoided = avoided;
  drawRoute();
}
function drawRoute() {
  const path = pathRoutes[pathIdx];
  pathIds = new Set(path.map((x) => x.id()));
  cy.elements().removeClass("path dim");
  path.addClass("path");
  cy.elements().not(path).addClass("dim");
  const nodes = path.filter((el) => el.isNode()), edges = path.filter((el) => el.isEdge());
  $("pathOther").hidden = pathRoutes.length < 2;
  $("pathCount").textContent = `Route ${pathIdx + 1} of ${pathRoutes.length}` +
    (pathAvoided ? " · avoids false positives" : "");
  $("pathSummary").textContent = `${edges.length} step${edges.length === 1 ? "" : "s"}: ` +
    nodes.map((n) => n.data("value")).join(" → ");
  $("pathSteps").replaceChildren();
  log(`Path (${edges.length} hop${edges.length === 1 ? "" : "s"}): ` +
      nodes.map((n) => n.data("value")).join(" → ") + "   (Esc to clear)", "ok");
  const asData = (n) => (n.data("group") ? { ...plainData(n), value: n.data("label") } : plainData(n));
  const payload = { path: { nodes: nodes.map(asData),
    edges: edges.map((e) => ({ label: e.data("label"), source: e.source().id(), target: e.target().id() })) } };
  const shown = pathIdx;
  bridge.explain(JSON.stringify(payload), (raw) => {
    if (shown !== pathIdx || $("pathBox").hidden) return;  // the user moved on
    const r = JSON.parse(raw);
    if (r.error) return;
    $("pathSummary").textContent = r.summary;
    $("pathSteps").replaceChildren(...r.steps.map((t, i) => {
      const li = document.createElement("li");
      li.textContent = t;  // text only: values come from outside
      li.title = "Click to show this link";
      li.onclick = () => cy.animate({ fit: { eles: edges[i].connectedNodes(), padding: 120 } }, { duration: 250 });
      return li;
    }));
  });
  cy.animate({ fit: { eles: path, padding: 60 } }, { duration: 300 });
}
function hidePath() {
  if (!$("pathBox").hidden) cy.elements().removeClass("path dim");
  $("pathBox").hidden = true; pathRoutes = []; pathIds = new Set();
}
// part of the route was deleted (or undone): the explanation no longer holds
cy.on("remove", (e) => {
  if (!pathIds.has(e.target.id())) return;
  pathIds = new Set();
  setTimeout(() => { hidePath(); log("Path cleared: part of the route was removed", "warn"); }, 0);
});
$("pathFindBtn").onclick = showPath;
$("pathClose").onclick = () => { hidePath(); showDetails(); };
$("pathOther").onclick = () => { if (pathRoutes.length) { pathIdx = (pathIdx + 1) % pathRoutes.length; drawRoute(); } };

function clearHighlights() {
  cy.elements().removeClass("path dim hit");
  $("pathBox").hidden = true; pathRoutes = []; pathIds = new Set();
  $("filter").value = ""; $("findCount").textContent = ""; findMatches = []; findIdx = -1;
}

/* ---------- command palette (Ctrl+K) ---------- */
let palItems = [], palIdx = 0;
async function buildCommands() {
  const cmds = [];
  const sel = cy.nodes(":selected");
  const types = [...new Set(sel.map((n) => n.data("type")))];
  for (const type of types) {
    const cnt = sel.filter((n) => n.data("type") === type).length;
    const suffix = ` — ${cnt} ${type}${cnt > 1 ? "s" : ""}`;
    (MACHINES[type] || []).forEach(([label, fn]) => cmds.push({ label: label + suffix, run: () => runMachine(fn, type) }));
    (await transformsFor(type)).forEach((t) => {
      cmds.push({ label: `${t.needsKey ? "🔑 " : ""}${t.name}${suffix}`, hint: t.description,
                  run: (e) => runOnSelection(t.name, type, e && e.shiftKey) });
    });
  }
  if (sel.length === 2) cmds.push({ label: "Find how the 2 selected connect (path)", run: showPath });
  if (types.includes("URL")) cmds.push({ label: "📷 Take screenshot of selected URL(s)",
    run: () => sel.filter((n) => n.data("type") === "URL").forEach(takeScreenshot) });
  if (sel.length) cmds.push({ label: "Select neighbours of selection", run: () => sel.closedNeighborhood().select() });
  [...new Set(cy.nodes().map((n) => n.data("type")))].forEach((t) =>
    cmds.push({ label: `Select all ${t}`, run: () => { cy.nodes().unselect(); cy.nodes(`[type = '${t}']`).select(); } }));
  cmds.push({ label: "Select flagged", run: () => { cy.nodes().unselect(); cy.nodes("[?flag]").select(); } });
  if (sel.length) TAGS.forEach((t) => cmds.push({ label: `Tag selected: ${t.glyph} ${t.id}`, hint: t.hint, run: () => toggleTag(t.id) }));
  allTagsInUse().forEach((tag) => cmds.push({ label: `Select tagged: ${tag}`, run: () => {
    cy.nodes().unselect(); cy.nodes().filter((n) => tagsOf(n.data("props")).includes(tag)).select(); } }));
  [["Layout: organic", "cose"], ["Layout: rings (from targets)", "rings"], ["Layout: by degree", "concentric"], ["Layout: tree", "breadthfirst"],
   ["Layout: grid", "grid"], ["Layout: circle", "circle"]].forEach(([l, v]) =>
    cmds.push({ label: l, run: () => { $("layoutSel").value = v; layout(); } }));
  [["New project", "new"], ["Open project…", "open"], ["Save project", "save"], ["Save project as…", "saveas"],
   ["Delete project…", "deleteproject"], ["Projects (home screen)", "home"], ["Timeline", "timeline"],
   ["Case notes", "notes"], ["Import list…", "import"],
   ["Compare with saved investigation…", "compare"], ["Clear comparison", "clearcompare"],
   ["Export HTML report…", "report"], ["Export CSV…", "csv"], ["Export PNG…", "png"],
   ["Clear results cache", "clearcache"], ["Settings / API keys", "settings"]].forEach(([l, a]) =>
    cmds.push({ label: l, run: FILE_ACTIONS[a] }));
  cmds.push({ label: "Fit graph", run: () => cy.fit(undefined, 40) }, { label: "Undo (Ctrl+Z)", run: () => undo() },
            { label: "Redo (Ctrl+Shift+Z)", run: redo },
            { label: "Stop all running work (Ctrl+.)", run: stopAll });
  return cmds;
}
async function openPalette() {
  palItems = await buildCommands();
  $("palette").hidden = false;
  $("palInput").value = ""; renderPalette(); $("palInput").focus();
}
function closePalette() { $("palette").hidden = true; }
function palMatches() {
  const q = $("palInput").value.toLowerCase().split(/\s+/).filter(Boolean);
  return palItems.filter((c) => q.every((w) => c.label.toLowerCase().includes(w)));
}
function renderPalette() {
  const m = palMatches(); palIdx = Math.min(palIdx, Math.max(0, m.length - 1));
  const box = $("palList"); box.innerHTML = "";
  m.slice(0, 50).forEach((c, i) => {
    const d = document.createElement("div");
    d.className = "pi" + (i === palIdx ? " on" : "");
    d.innerHTML = "<span></span><small></small>";
    d.firstChild.textContent = c.label; d.lastChild.textContent = c.hint || "";
    d.onclick = (e) => { closePalette(); c.run(e); };
    box.appendChild(d);
  });
  if (!m.length) box.innerHTML = '<div class="more">No matching commands</div>';
}
$("palInput").addEventListener("input", () => { palIdx = 0; renderPalette(); });
$("palInput").addEventListener("keydown", (e) => {
  const m = palMatches();
  if (e.key === "ArrowDown") { palIdx = Math.min(palIdx + 1, m.length - 1); renderPalette(); e.preventDefault(); }
  else if (e.key === "ArrowUp") { palIdx = Math.max(palIdx - 1, 0); renderPalette(); e.preventDefault(); }
  else if (e.key === "Enter" && m[palIdx]) { closePalette(); m[palIdx].run(e); }
  else if (e.key === "Escape") closePalette();
});
$("palette").addEventListener("mousedown", (e) => { if (e.target.id === "palette") closePalette(); });

/* ---------- context menu ---------- */
const ctx = $("ctx");
function hideCtx() { ctx.hidden = true; }
cy.on("cxttap", "node", async (evt) => {
  const n = evt.target, type = n.data("type");
  if (!n.selected()) { cy.nodes().unselect(); n.select(); }
  ctx.innerHTML = "";
  const item = (label, fn) => { const d = document.createElement("div"); d.textContent = label;
    d.onclick = (e) => { hideCtx(); fn(e); }; ctx.appendChild(d); };
  if (n.data("group")) {  // a collapsed group: just expand / delete
    item(`Expand ${n.data("count")} ${n.data("gtype")} nodes`, () => expandGroup(n));
    item("Delete group (and its hidden members)", () => { snapshot(); n.remove(); updateCounts(); });
    positionCtx(evt); return;
  }
  const ts = await transformsFor(type);
  (MACHINES[type] || []).forEach(([label, fn]) => item(label, () => runMachine(fn, type)));
  if (MACHINES[type]) ctx.appendChild(document.createElement("hr"));
  ts.forEach((t) => item((t.needsKey ? "🔑 " : "") + t.name, (e) => runOnSelection(t.name, type, e.shiftKey)));
  if (ts.length) { item("▶ Run all free transforms", () => runAll(n)); ctx.appendChild(document.createElement("hr")); }
  if (type === "URL") item("📷 Take screenshot", () =>
    cy.nodes(":selected").filter((x) => x.data("type") === "URL").forEach(takeScreenshot));
  // collapse: if this node has many same-type leaf children, offer to group each such type
  const childTypes = {};
  n.outgoers("node").forEach((c) => { if (!c.data("group") && c.outgoers("node").length === 0)
    childTypes[c.data("type")] = (childTypes[c.data("type")] || 0) + 1; });
  Object.entries(childTypes).filter(([, c]) => c >= 2).forEach(([t, c]) =>
    item(`⊟ Group ${c} ${t} children`, () => collapseGroup(n.id(), t)));
  if (!n.data("group")) {  // groups can't be tagged (their members can, once expanded)
    TAGS.forEach((t) => item(`${t.glyph} ${tagsOf(n.data("props")).includes(t.id) ? "Untag" : "Tag"} "${t.id}"  (${t.key})`,
      () => toggleTag(t.id)));
    ctx.appendChild(document.createElement("hr"));
  }
  item("Copy value", () => navigator.clipboard.writeText(n.data("value")));
  item("Select neighbours", () => n.closedNeighborhood().select());
  if (cy.nodes(":selected").length === 2) item("Find how these 2 connect", showPath);
  item("Select all of this type", () => cy.nodes(`[type = '${type}']`).select());
  item("Delete", removeSelected);
  positionCtx(evt);
});
function positionCtx(evt) {
  const e = evt.originalEvent;
  ctx.style.left = Math.min(e.clientX, innerWidth - 360) + "px";
  ctx.hidden = false;
  ctx.style.top = Math.max(4, Math.min(e.clientY, innerHeight - ctx.offsetHeight - 8)) + "px";
}
cy.on("dbltap", "node[?group]", (evt) => expandGroup(evt.target));
cy.on("tap", hideCtx);
document.addEventListener("click", (e) => { if (!ctx.contains(e.target)) hideCtx(); });

/* ---------- toolbar ---------- */
const ORGANIC_MAX = 500;  // force-directed above this gets slow (O(n²)); switch to rings
function ringsOpts() {
  // Radial layout, O(n): starting points (nodes nothing points to) in the middle, then each
  // BFS level outward. A level that doesn't fit on one ring spills onto the next, and nodes
  // are ordered by their parent's angle so each branch stays in its own sector.
  let roots = cy.nodes().filter((n) => n.indegree(false) === 0);
  if (!roots.length) roots = cy.collection(cy.nodes().max((n) => n.degree()).ele);
  const depth = {}, parent = {};
  cy.elements().bfs({ roots, directed: false, visit: (v, e, u, i, d) => {
    depth[v.id()] = d; if (u) parent[v.id()] = u.id(); } });
  const levels = [];
  cy.nodes().forEach((n) => {
    const d = depth[n.id()] ?? (levels.length + 1);  // disconnected leftovers go outermost
    (levels[d] = levels[d] || []).push(n);
  });
  const SPACING = 52, RING_GAP = 62, pos = {}, angle = {};
  let r = 0;
  levels.forEach((nodes, d) => {
    if (!nodes) return;
    nodes.sort((a, b) => (angle[parent[a.id()]] ?? 0) - (angle[parent[b.id()]] ?? 0) ||
                         a.data("value").localeCompare(b.data("value")));
    if (d === 0 && nodes.length === 1) { pos[nodes[0].id()] = { x: 0, y: 0 }; angle[nodes[0].id()] = 0; r = 0; return; }
    r += d === 0 ? 0 : 130;
    let i = 0;
    while (i < nodes.length) {
      r = Math.max(r, 90);
      const cap = Math.max(6, Math.floor((2 * Math.PI * r) / SPACING));
      const ring = nodes.slice(i, i + cap);
      ring.forEach((n, k) => {
        const a = (2 * Math.PI * (k + 0.5)) / ring.length;
        pos[n.id()] = { x: r * Math.cos(a), y: r * Math.sin(a) };
        angle[n.id()] = a;
      });
      i += cap;
      if (i < nodes.length) r += RING_GAP;
    }
  });
  return { name: "preset", positions: (n) => pos[n.id()], animate: cy.nodes().length < 400,
           animationDuration: 600, fit: true, padding: 40 };
}
function organicOpts(randomize) {
  const n = cy.nodes().length;
  if (n > ORGANIC_MAX) return ringsOpts();
  if (typeof cytoscapeFcose === "undefined")  // fallback: built-in (slow on big graphs)
    return { name: "cose", animate: false, randomize, padding: 60, numIter: n > 500 ? 400 : 2000,
             nodeRepulsion: () => 220000, idealEdgeLength: () => 110 };
  // never "draft": spectral-only stacks structurally identical nodes (e.g. all subdomains) on one spot
  return { name: "fcose", quality: "default", randomize, animate: n < 400,
           animationDuration: 600, padding: 60, nodeRepulsion: () => 9000, idealEdgeLength: () => 95,
           nodeSeparation: 90, packComponents: true, numIter: n > 1000 ? 500 : n > 400 ? 1200 : 2500 };
}
function updateRenderMode() {
  const big = cy.elements().length > BIG, r = cy.renderer && cy.renderer();
  if (!r) return;
  r.hideEdgesOnViewport = big;       // drop edges while panning/zooming
  r.textureOnViewport = big;         // pan a cached bitmap instead of redrawing
}
let currentLayout = null;
function runLayout(opts) {
  if (currentLayout) { try { currentLayout.stop(); } catch (e) { /* already finished */ } }
  currentLayout = cy.layout(opts);
  currentLayout.one("layoutstop", () => { currentLayout = null; });
  currentLayout.run();
}
function layout() {
  const name = $("layoutSel").value;
  const opts = { name, animate: cy.nodes().length < 400, animationDuration: 600, padding: 60 };
  if (name === "cose") {
    if (cy.nodes().length > ORGANIC_MAX) log(`Large graph (${cy.nodes().length} entities): using the fast rings layout`, "warn");
    Object.assign(opts, organicOpts(false));
  }
  if (name === "rings") Object.assign(opts, ringsOpts());
  if (name === "concentric") Object.assign(opts, { concentric: (n) => n.degree(), levelWidth: () => 2, minNodeSpacing: 70 });
  if (name === "breadthfirst") Object.assign(opts, { directed: true, spacingFactor: 1.2,
    roots: cy.nodes().filter((n) => n.indegree() === 0) });
  runLayout(opts);
}
async function addMany(text, typeOverride, origin = "added by you") {
  // Python decides types and canonical values, so the app and CLI always agree
  const { entities: ents, skipped } = await new Promise((res) =>
    bridge.prepareEntities(text, typeOverride || "Auto", (s) => res(JSON.parse(s))));
  if (skipped.length) log(`Skipped ${skipped.length} invalid value(s): ${skipped.slice(0, 8).join(", ")}` +
                          (skipped.length > 8 ? ", …" : ""), "warn");
  if (!ents.length) return;
  snapshot();
  const added = [];
  cy.batch(() => ents.forEach((ent) => {
    const { node, isNew } = addEntity(ent, undefined, origin);
    if (isNew) added.push(node);
  }));
  cy.nodes().unselect();
  if (added.length > 1 && cy.nodes().length === added.length) {  // empty graph: neat grid
    const cols = Math.ceil(Math.sqrt(added.length));
    added.forEach((n, i) => n.position({ x: ((i % cols) - cols / 2) * 170, y: (Math.floor(i / cols) - cols / 2) * 90 }));
  }
  cy.collection(added).select();
  if (added.length) cy.animate({ fit: { eles: cy.collection(added), padding: 120 } }, { duration: 300 });
  log(`Added ${added.length} entit${added.length === 1 ? "y" : "ies"}` +
      (ents.length > added.length ? ` (${ents.length - added.length} already on graph)` : ""), "ok");
  updateCounts();
}
function addFromInput() {
  const text = $("newValue").value;
  $("newValue").value = "";
  return addMany(text, $("newType").value);
}
function newInvestigation() {
  if (cy.nodes().length && !confirm("Start a new project? This clears the graph (Undo can bring it back).")) return;
  graphReplaced(); snapshot(); cy.elements().remove(); setCaseNotes(""); updateCounts(); showDetails();
  bridge.newFile();  // the next Ctrl+S asks for a new file name
}
function linkSelected() {
  const sel = cy.nodes(":selected");
  if (sel.length !== 2) return log("Select exactly two nodes to link them", "warn");
  const label = prompt("Link label:", "related to");
  if (label === null) return;
  snapshot();
  addEdge(sel[0].id(), sel[1].id(), label || "related to", true);
  updateCounts();
}
function graphJson() {
  const els = cy.json().elements;
  els.nodes = els.nodes || []; els.edges = els.edges || [];  // an empty graph still saves a well-formed file
  [...els.nodes, ...els.edges].forEach((el) => { delete el.classes; });  // highlights (path, find, compare) aren't data
  // icons are re-derived from type on load, so don't bloat saves with their data-URLs
  (els.nodes || []).forEach((n) => {
    if (!n.data) return;
    delete n.data.icon;
    (n.data.members || []).forEach((m) => { if (m.node && m.node.data) delete m.node.data.icon; });  // inside groups too
  });
  return JSON.stringify({ app: "ReconGraph", version: 2, elements: els, zoom: cy.zoom(), pan: cy.pan(), notes: caseNotes });
}

$("addBtn").onclick = addFromInput;
$("newValue").addEventListener("keydown", (e) => { if (e.key === "Enter") addFromInput(); });
// <input> drops newlines on paste, so multi-line lists are handled here directly
$("newValue").addEventListener("paste", (e) => {
  const text = (e.clipboardData || window.clipboardData).getData("text");
  if (/[\r\n]/.test(text.trim())) { e.preventDefault(); addMany(text, $("newType").value); }
});
$("layoutSel").onchange = layout;
$("fitBtn").onclick = () => cy.fit(undefined, 40);
$("deleteBtn").onclick = removeSelected;
$("linkBtn").onclick = linkSelected;
$("undoBtn").onclick = () => undo();
$("redoBtn").onclick = redo;
function refreshExternalHistory() {
  bridge.externalHistory((raw) => {
    const result = JSON.parse(raw);
    $("externalHistory").textContent = result.error || (result.rows.length
      ? result.rows.map(r => r.imported_at + " · " + r.source + " · " + r.accepted
        + " accepted / " + r.skipped + " skipped / " + r.duplicates + " duplicates").join("\n")
      : "No recorded imports.");
  });
}
let externalBusy = false, externalCancelled = false, pendingDropSource = null;
function onReportDropped(raw) {
  const { source, name } = JSON.parse(raw);
  pendingDropSource = source;
  if (!$("externalDialog").open) $("externalBtn").click();
  else $("externalSource").value = source;
  $("externalStatus").textContent = `Dropped ${name} (${source}). Enter the site it was run against, then Import.`;
  $("externalTarget").focus();
}
$("externalBtn").onclick = () => {
  if (!bridge) return;
  $("externalStatus").textContent = "";
  $("externalDialog").showModal();
  refreshExternalHistory();
  bridge.externalInventory((raw) => {
    const select = $("externalSource");
    const previous = select.value;
    const inventory = $("externalInventory");
    select.replaceChildren();
    const tools = JSON.parse(raw);
    const wanted = pendingDropSource;
    fillTable(inventory, tools.map(tool => [tool.name, tool.installed ? "Installed" : "Missing", tool.report_format || "—"]));
    for (const tool of tools) {
      if (tool.report_format) select.add(new Option(tool.report_format, tool.name));
    }
    if ([...select.options].some(option => option.value === previous)) select.value = previous;
    if (wanted && [...select.options].some(option => option.value === wanted)) select.value = wanted;
    $("externalImportBtn").disabled = !select.value;
  });
};

function setExternalBusy(busy) {
  externalBusy = busy;
  $("externalImportBtn").disabled = busy;
  $("externalTarget").disabled = busy;
  $("externalSource").disabled = busy;
  $("externalCloseBtn").disabled = busy;
  $("externalCancelBtn").hidden = !busy;
  $("externalCancelBtn").disabled = false;
  $("externalProgress").hidden = !busy;
}

$("externalCloseBtn").onclick = () => $("externalDialog").close();
// a dropped report only applies to this dialog session
$("externalDialog").addEventListener("close", () => {
  if (pendingDropSource) { pendingDropSource = null; bridge.clearDroppedReport(); }
});
$("externalDialog").addEventListener("cancel", (event) => {
  if (externalBusy) event.preventDefault();
});
$("externalCancelBtn").onclick = () => {
  externalCancelled = true;
  $("externalCancelBtn").disabled = true;
  $("externalStatus").textContent = "Cancelling import…";
  bridge.cancelExternalImport();
};
$("externalImportBtn").onclick = () => {
  if (!bridge || externalBusy) return;
  const target = $("externalTarget").value.trim();
  if (!target) {
    $("externalStatus").textContent = "Enter an authorised origin.";
    return;
  }
  const source = $("externalSource").value;
  externalCancelled = false;
  $("externalProgress").removeAttribute("value");
  $("externalStatus").textContent = "Choose a report file…";
  setExternalBusy(true);
  bridge.externalImport(target, source);
};

function onExternalProgress(stage, done, total) {
  if (!externalBusy || externalCancelled) return;
  const progress = $("externalProgress");
  if (total > 0) {
    progress.max = total;
    progress.value = done;
  } else {
    progress.removeAttribute("value");
  }
  $("externalStatus").textContent = total ? `${stage} · ${done} / ${total}` : stage;
}

function onExternalDone(raw) {
  if (!externalBusy) return;
  setExternalBusy(false);
  const result = JSON.parse(raw);
  if (result.cancelled || externalCancelled) {
    $("externalStatus").textContent = "Import cancelled.";
    return;
  }
  if (result.error) {
    $("externalStatus").textContent = result.error;
    return;
  }
  snapshot();
  try {
    const importedIds = new Set([result.root.id, ...result.children.map(child => child.entity.id)]);
    const groups = new Set(allEntityData()
      .filter(entry => entry.group && importedIds.has(entry.data.id))
      .map(entry => entry.group));
    groups.forEach(group => expandGroup(group, { quiet: true }));
    let root = null;
    const fresh = [];
    cy.batch(() => {
      const added = addEntity(result.root, undefined, "target of a report import");
      root = added.node;
      if (added.isNew && cy.nodes().length > 1) root.position(freeSpotNear(root.position(), new Set([root.id()])));
      for (const child of result.children) {
        const { node, isNew } = addEntity(child.entity, root.position(),
                                          `imported from ${String(result.summary.source || "a").toUpperCase()} report`);
        if (isNew) fresh.push(node);
        if (node.id() !== root.id()) addEdge(root.id(), node.id(), child.label);
      }
    });
    // place only the new nodes around their root (like transform results) instead of re-laying out the
    // whole graph, which threw away the user's own arrangement; then group big result sets
    fanOut(root, fresh);
    maybeAutoGroup(root.id(), fresh);
    if (cy.nodes().length === fresh.length + 1) cy.fit(undefined, 40);
    else cy.animate({ center: { eles: root } }, { duration: 300 });
    updateCounts();
    const { accepted, skipped, duplicates } = result.summary;
    const msg = `${accepted} observations imported. ${skipped} skipped, ${duplicates} duplicates.`;
    $("externalStatus").textContent = msg;
    log(msg, "ok");
    bridge.recordExternalImport(JSON.stringify(result.summary), (raw) => {
      const saved = JSON.parse(raw);
      if (saved.error) log(saved.error, "warn");
      refreshExternalHistory();
    });
  } catch (e) {
    undo({ internal: true });
    $("externalStatus").textContent = "Import failed: " + e.message;
  }
}

function fillTable(body, values) {
  body.replaceChildren();
  for (const cells of values) {
    const row = body.insertRow();
    for (const value of cells) row.insertCell().textContent = value;
  }
}

let dashboardCategoryTitles = {};
function renderDashboard(data) {
  $("dashboardStatus").textContent = data.error || "";
  $("dashboardContent").hidden = Boolean(data.error);
  if (data.error) return;
  const a = data.assessment;
  $("dashboardEntities").textContent = a.entities;
  $("dashboardCategories").textContent = a.categories.length;
  $("dashboardObservations").textContent = a.unverified_observations;
  $("dashboardNoFindings").hidden = a.categories.length > 0;
  $("dashboardFindings").hidden = !a.categories.length;
  fillTable($("dashboardFindingRows"), a.categories.map(row => [row.title, row.affected_entities, row.remediation]));
  $("dashboardBrief").value = data.brief;
  dashboardCategoryTitles = data.category_titles;
  renderDashboardHistory(data);
  $("dashboardSaveBtn").disabled = false;
}

function formatUtc(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toISOString().slice(0, 19).replace("T", " ");
}

function renderDashboardHistory({ history, history_error }) {
  const hasImports = Boolean(history?.recent.length);
  const hasAssessments = Boolean(history?.assessments.length);
  $("dashboardHistoryStatus").textContent = history_error || (hasImports || hasAssessments ? "" : "No saved activity.");
  $("dashboardHistoryTables").hidden = !hasImports;
  $("dashboardSnapshots").hidden = !hasAssessments;
  if (!history) return;
  fillTable($("dashboardImportTotals"), history.by_tool.map(row => [
    row.source, row.imports, row.accepted, row.skipped, row.duplicates
  ]));
  fillTable($("dashboardImportRows"), history.recent.map(row => [
    formatUtc(row.imported_at), row.source, row.accepted, row.skipped, row.duplicates
  ]));
  fillTable($("dashboardSnapshotRows"), history.assessments.map(row => {
    const findings = Object.entries(row.findings);
    const counts = findings.map(([id, count]) => `${dashboardCategoryTitles[id] || id} (${count})`).join(", ");
    return [formatUtc(row.saved_at), row.entities, row.unverified_observations, counts || "—"];
  }));
}

let dashboardRequest = 0;
$("dashboardBtn").onclick = () => {
  if (!bridge) return;
  const request = ++dashboardRequest;
  $("dashboardStatus").textContent = "Reading current graph…";
  $("dashboardContent").hidden = true;
  $("dashboardSaveBtn").disabled = true;
  $("dashboardDialog").showModal();
  bridge.securityDashboard(graphJson(), (raw) => {
    if (request === dashboardRequest) renderDashboard(JSON.parse(raw));
  });
};
$("dashboardSaveBtn").onclick = () => {
  const request = dashboardRequest;
  $("dashboardSaveBtn").disabled = true;
  bridge.saveAssessmentSnapshot((raw) => {
    if (request !== dashboardRequest) return;
    const data = JSON.parse(raw);
    $("dashboardStatus").textContent = data.error || "Assessment snapshot saved.";
    if (data.error) {
      $("dashboardSaveBtn").disabled = false;
      return;
    }
    renderDashboardHistory(data);
    $("dashboardHistoryDetails").open = true;
  });
};
$("dashboardCloseBtn").onclick = () => $("dashboardDialog").close();
$("dashboardSelectBrief").onclick = () => {
  $("dashboardBrief").focus();
  $("dashboardBrief").select();
};

const FILE_ACTIONS = {
  open: () => bridge.openGraph(),
  save: () => { bridge.saveGraph(graphJson()); },
  saveas: () => { bridge.saveGraphAs(graphJson()); },
  import: () => bridge.importList(),
  new: newInvestigation,
  home: () => openHome(),
  timeline: () => setTab("time"),
  notes: () => { setTab("notes"); $("caseNotes").focus(); },
  deleteproject: () => { if (!currentFile) return log("This project hasn't been saved yet — nothing to delete.", "warn"); bridge.deleteProject(); },
  png: () => bridge.exportPng(cy.png({ full: true, scale: 2, bg: "#0f1218" })),
  report: () => bridge.exportReport(graphJson(), cy.png({ full: true, scale: 1.5, bg: "#0f1218", maxWidth: 2400 })),
  csv: () => bridge.exportCsv(graphJson()),
  compare: () => bridge.openForCompare(),
  clearcompare: clearCompare,
  clearcache: () => bridge.clearCache((n) => log(`Cleared ${n} cached result(s)`, "ok")),
  palette: () => openPalette(),
  settings: () => $("settingsBtn").click(),
};
$("projNew").onclick = () => FILE_ACTIONS.new();
$("projOpen").onclick = () => FILE_ACTIONS.open();
$("projSave").onclick = () => FILE_ACTIONS.save();
$("projSaveAs").onclick = () => FILE_ACTIONS.saveas();
$("projDelete").onclick = () => FILE_ACTIONS.deleteproject();
function onProjectDeleted(raw) {
  const { name, trashed, gone } = JSON.parse(raw);
  graphReplaced(); snapshot(); cy.elements().remove(); setCaseNotes(""); updateCounts(); showDetails();  // Undo brings the graph back (then Save as)
  log(`${gone ? `Closed project ${name} (its file was already gone)` : `Deleted project ${name}`}${trashed ? " (moved to the bin)" : ""}. Undo restores the graph if you want to save it again.`, "ok");
}
$("fileSel").onchange = (e) => {
  const a = e.target.value; e.target.value = "";
  if (a.startsWith("recent:")) { const f = recentFiles[+a.slice(7)]; if (f) bridge.openPath(f.path); return; }
  if (FILE_ACTIONS[a]) FILE_ACTIONS[a]();
};
/* ---------- case notes (whole project) ---------- */
function setCaseNotes(t) {
  caseNotes = typeof t === "string" ? t : "";
  $("caseNotes").value = caseNotes;
  $("tabNotes").classList.toggle("has", !!caseNotes.trim());
}
$("caseNotes").addEventListener("input", () => {
  caseNotes = $("caseNotes").value;
  $("tabNotes").classList.toggle("has", !!caseNotes.trim());
  markDirty();
});

/* ---------- timeline ---------- */
const hiddenKinds = new Set();
let timeTimer = null;
function scheduleTimeline() {
  if (!$("timeView").hidden) { clearTimeout(timeTimer); timeTimer = setTimeout(renderTimeline, 400); }
}
function dayLabel(d) {
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const day = new Date(d); day.setHours(0, 0, 0, 0);
  const diff = Math.round((day - today) / 86400000);
  if (diff === 0) return "Today";
  if (diff === -1) return "Yesterday";
  if (diff === 1) return "Tomorrow";
  return d.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short", year: "numeric" });
}
function renderTimeline() {
  if (!bridge) return;
  bridge.timeline(graphJson(), (raw) => {
    const { events, kinds } = JSON.parse(raw);
    const counts = {};
    events.forEach((e) => { counts[e.kind] = (counts[e.kind] || 0) + 1; });
    $("timeKinds").replaceChildren(...Object.entries(kinds).filter(([k]) => counts[k]).map(([k, label]) => {
      const l = document.createElement("label"), c = document.createElement("input");
      c.type = "checkbox"; c.checked = !hiddenKinds.has(k);
      c.onchange = () => { if (c.checked) hiddenKinds.delete(k); else hiddenKinds.add(k); renderTimeline(); };
      l.append(c, `${label} (${counts[k]})`);
      return l;
    }));
    const body = $("timeBody");
    body.replaceChildren();
    const note = (text) => body.appendChild(Object.assign(document.createElement("div"), { className: "tl-empty", textContent: text }));
    if (!events.length) return note("Nothing dated yet. Everything you find is added here with when it was found; " +
      "transforms such as To WHOIS / RDAP and To TLS certificate add registration and certificate dates.");
    const shown = events.filter((e) => !hiddenKinds.has(e.kind));
    if (!shown.length) return note("All event types are switched off above.");
    const section = (title, list) => {
      if (!list.length) return;
      body.appendChild(Object.assign(document.createElement("div"), { className: "tl-sec", textContent: title }));
      let day = "";
      list.slice(0, 500).forEach((e) => {
        const when = new Date(e.when), dl = dayLabel(when);
        if (dl !== day) { day = dl; body.appendChild(Object.assign(document.createElement("div"), { className: "tl-day", textContent: dl })); }
        const row = document.createElement("div");
        row.className = `tl-row k-${e.kind}`;
        const t = document.createElement("span"); t.className = "t";
        t.textContent = e.kind === "found" ? when.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }) : "";
        const x = document.createElement("span"); x.textContent = e.text;  // text only: values come from outside
        if (e.expired) x.appendChild(Object.assign(document.createElement("span"), { className: "tl-badge expired", textContent: "expired" }));
        else if (e.soon) {
          const days = Math.max(0, Math.ceil((when - Date.now()) / 86400000));
          x.appendChild(Object.assign(document.createElement("span"), { className: "tl-badge soon", textContent: `in ${days} day${days === 1 ? "" : "s"}` }));
        }
        row.append(t, x);
        row.title = (e.ids ? `${e.ids.length} entities` : `${e.type}: ${e.value}`) + " — click to show on the graph";
        row.onclick = () => revealEntities(e.ids || [e.id]);
        body.appendChild(row);
      });
      if (list.length > 500) note(`…and ${list.length - 500} more`);
    };
    section("Coming up", shown.filter((e) => e.upcoming));
    section("Past (newest first)", shown.filter((e) => !e.upcoming).reverse());
  });
}
cy.on("add remove data", scheduleTimeline);
// select entities by id, unfolding any "+N" group they're in
function revealEntities(ids) {
  const want = new Set(ids), holders = [];
  cy.nodes("[?group]").forEach((g) => {
    if (!(g.data("members") || []).some((m) => want.has(m.node.data.id))) return;
    if (ids.length === 1) expandGroup(g, { quiet: true });  // one entity: unfold its group, like the Entities tab
    else holders.push(g);                                   // many: select the group, don't undo the grouping
  });
  const nodes = cy.nodes().filter((n) => want.has(n.id())).union(cy.collection(holders));
  if (nodes.empty()) return log("That entity is no longer in the graph", "warn");
  cy.nodes().unselect(); nodes.select();
  if (nodes.length === 1) cy.animate({ center: { eles: nodes } }, { duration: 250 });
  else cy.animate({ fit: { eles: nodes, padding: 80 } }, { duration: 300 });
}

/* ---------- projects home screen ---------- */
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const entitiesWord = (n) => `${n} ${n === 1 ? "entity" : "entities"}`;
function relTime(iso) {
  const d = new Date(iso), mins = Math.round((Date.now() - d) / 60000);
  if (Number.isNaN(mins)) return "";
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  if (mins < 24 * 60) return `${Math.round(mins / 60)} h ago`;
  const days = Math.round(mins / 1440);
  if (days === 1) return "yesterday";
  if (days < 14) return `${days} days ago`;
  return d.toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" });
}
function mk(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;  // text only: names and values come from files
  return e;
}
function openHome() {
  $("home").hidden = false;
  $("homeMsg").textContent = "";
  $("homeClose").hidden = cy.nodes().empty() && !currentFile;
  renderHome();
}
function closeHome() {
  $("home").hidden = true;
}
function renderHome() {
  bridge.projectSummaries((raw) => {
    const list = JSON.parse(raw), cards = [];
    if (offerRestore) {
      const c = mk("div", "pcard session");
      c.append(mk("div", "pc-name", "Continue your last session"),
               mk("div", "pc-where", `Unsaved work, autosaved ${offerRestore.when}`));
      const st = mk("div", "pc-stats"); st.append(mk("span", "", entitiesWord(offerRestore.count))); c.append(st);
      c.onclick = () => { bridge.restoreAutosave(); closeHome(); };
      cards.push(c);
    }
    list.forEach((p) => {
      const c = mk("div", "pcard");
      c.tabIndex = 0; c.setAttribute("role", "button"); c.title = p.path;
      c.append(mk("div", "pc-name", p.name), mk("div", "pc-where", `${p.folder} · ${relTime(p.modified)}`));
      if (p.error) c.append(mk("div", "pc-err", p.error));
      else {
        const st = mk("div", "pc-stats");
        st.append(mk("span", "", entitiesWord(p.entities)), mk("span", "", plural(p.links, "link")));
        if (p.flagged) st.append(mk("span", "bad", `⚑ ${p.flagged} flagged`));
        c.append(st);
        if (p.targets.length) c.append(mk("div", "pc-targets", "Targets: " + p.targets.join(", ") + (p.more_targets ? ` +${p.more_targets} more` : "")));
        if (p.notes) c.append(mk("div", "pc-notes", `“${p.notes}”`));
      }
      const x = mk("button", "pc-x", "✕");
      x.title = "Remove from this list (the file isn't deleted)";
      x.setAttribute("aria-label", `Remove ${p.name} from the list`);
      x.onclick = (ev) => {
        ev.stopPropagation();
        bridge.forgetRecent(p.path, (r) => { renderRecent(JSON.parse(r)); renderHome(); });
      };
      c.append(x);
      const open = () => { $("homeMsg").textContent = ""; bridge.openPath(p.path); };
      c.onclick = open;
      c.onkeydown = (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } };
      cards.push(c);
    });
    if (!cards.length) cards.push(mk("div", "home-empty", "No projects yet. Start a new one, or open a saved file."));
    $("homeCards").replaceChildren(...cards);
  });
}
$("projHome").onclick = openHome;
$("homeClose").onclick = closeHome;
$("homeOpen").onclick = () => FILE_ACTIONS.open();
$("homeNew").onclick = () => { closeHome(); newInvestigation(); };

/* ---------- find (Ctrl+F): highlight matches, Enter / Shift+Enter jumps between them ---------- */
let findMatches = [], findIdx = -1;
function shortTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const today = new Date().toDateString() === d.toDateString();
  return today ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
               : d.toLocaleDateString([], { day: "numeric", month: "short" }) + " " +
                 d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}
function runFind() {
  const q = $("filter").value.trim().toLowerCase();
  cy.elements().removeClass("dim hit");
  findMatches = []; findIdx = -1;
  if (!q) { $("findCount").textContent = ""; return; }
  const matchText = (d) => (d.value || "").toLowerCase().includes(q) ||
    JSON.stringify((({ screenshot, ...rest }) => rest)(d.props || {})).toLowerCase().includes(q);
  // value matches first (what people usually mean), then property matches
  const entries = allEntityData().filter((e) => matchText(e.data));
  entries.sort((a, b) => ((b.data.value || "").toLowerCase().includes(q) - (a.data.value || "").toLowerCase().includes(q)));
  findMatches = entries.map((e) => ({ id: e.data.id, group: e.group || null }));
  const visible = cy.collection(entries.map((e) => e.node || e.group).filter(Boolean));
  cy.elements().not(visible.closedNeighborhood()).addClass("dim");
  visible.addClass("hit");
  $("findCount").textContent = findMatches.length ? `${findMatches.length} found` : "no matches";
}
function findStep(dir) {
  if (!findMatches.length) return;
  findIdx = (findIdx + dir + findMatches.length) % findMatches.length;
  const m = findMatches[findIdx];
  let node = cy.getElementById(m.id);
  if (node.empty() && m.group && !m.group.removed()) {  // it's folded inside a group: unfold it
    expandGroup(m.group, { quiet: true });
    node = cy.getElementById(m.id);
    node.addClass("hit");
  }
  if (node.empty()) return;
  cy.nodes().unselect();
  node.select();
  cy.animate({ center: { eles: node }, zoom: Math.max(cy.zoom(), 0.9) }, { duration: 250 });
  $("findCount").textContent = `${findIdx + 1} / ${findMatches.length}`;
}
$("filter").addEventListener("input", runFind);
$("filter").addEventListener("keydown", (e) => {
  if (e.key === "Enter") { e.preventDefault(); findStep(e.shiftKey ? -1 : 1); }
  else if (e.key === "Escape") { $("filter").value = ""; runFind(); $("filter").blur(); }
});
document.addEventListener("keydown", (e) => {
  if ($("externalDialog").open || $("dashboardDialog").open) return;
  if (!$("home").hidden) {  // the graph is behind it: its keys don't apply
    if (e.key === "Escape") closeHome();
    else if (e.key === "o" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); FILE_ACTIONS.open(); }
    return;
  }
  if (!$("modal").hidden) { if (e.key === "Escape") $("modal").hidden = true; return; }
  if (!$("palette").hidden) return;
  if (e.key === "k" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); openPalette(); return; }
  if (e.key === "f" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); $("filter").focus(); $("filter").select(); return; }
  if (["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName)) return;
  if (e.key === "Escape") { clearHighlights(); hideCtx(); }
  else if (e.key === "Delete" || e.key === "Backspace") removeSelected();
  else if ((e.key === "z" || e.key === "Z") && (e.ctrlKey || e.metaKey) && e.shiftKey) { e.preventDefault(); redo(); }
  else if (e.key === "y" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); redo(); }
  else if (e.key === "z" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); undo(); }
  else if ((e.key === "s" || e.key === "S") && (e.ctrlKey || e.metaKey) && e.shiftKey) { e.preventDefault(); FILE_ACTIONS.saveas(); }
  else if (e.key === "s" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); FILE_ACTIONS.save(); }
  else if (e.key === "." && (e.ctrlKey || e.metaKey)) { e.preventDefault(); stopAll(); }
  else if (e.key === "o" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); FILE_ACTIONS.open(); }
  else if (e.key === "?") $("legendBtn").click();
  else if (!e.ctrlKey && !e.metaKey && !e.altKey && TAGS.some((t) => t.key === e.key) && cy.nodes(":selected").nonempty())
    toggleTag(TAGS.find((t) => t.key === e.key).id);
  else if (e.key === "l") layout();
  else if (e.key === "f") cy.fit(undefined, 40);
  else if (e.key === "a" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); cy.nodes().select(); }
});

/* ---------- copy / paste (Ctrl+C / Ctrl+V on the graph) ---------- */
function typingInField() {
  return ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName) ||
         document.activeElement.isContentEditable || dialogOpen();
}
function dialogOpen() {  // anything modal on top of the graph: copy/paste/keys belong to it, not the graph
  return !$("modal").hidden || !$("palette").hidden || !$("home").hidden || !!document.querySelector("dialog[open]");
}
document.addEventListener("copy", (e) => {
  if (typingInField()) return;  // normal copy inside text boxes
  const values = [];
  cy.nodes(":selected").forEach((n) => {
    if (n.data("group")) (n.data("members") || []).forEach((m) => values.push(m.node.data.value));
    else values.push(n.data("value"));
  });
  if (!values.length) return;
  e.clipboardData.setData("text/plain", values.join("\n"));
  e.preventDefault();
  log(`Copied ${values.length} value${values.length > 1 ? "s" : ""}`, "ok");
});
document.addEventListener("paste", (e) => {
  if (typingInField()) return;  // the Add box has its own paste handling
  const text = (e.clipboardData || window.clipboardData).getData("text");
  if (!text || !text.trim()) return;
  e.preventDefault();
  addMany(text, "Auto", "pasted");
});

// safety net: a file dropped on the page must never navigate the app away (Qt handles real drops)
document.addEventListener("dragover", (e) => e.preventDefault());
document.addEventListener("drop", (e) => e.preventDefault());

/* ---------- hover tooltips ---------- */
const tipCache = new Map();
let tipTimer = null, tipFor = null;
function hideTip() { clearTimeout(tipTimer); tipFor = null; $("tip").hidden = true; }
function showTip(n, text) {
  const tip = $("tip"), rect = $("cy").getBoundingClientRect(), p = n.renderedPosition();
  tip.replaceChildren();
  const head = document.createElement("b");
  head.textContent = `${n.data("group") ? "Group" : n.data("type")}: ${n.data("value") || n.data("label")}`;
  tip.appendChild(head);
  text.forEach((t, i) => {
    const line = document.createElement("div");
    line.textContent = t;
    if (i === 0 && t.startsWith("⚑")) line.className = "tipflag";
    tip.appendChild(line);
  });
  tip.hidden = false;
  const x = Math.min(rect.left + p.x + 18, innerWidth - tip.offsetWidth - 8);
  const y = Math.min(rect.top + p.y + 18, innerHeight - tip.offsetHeight - 8);
  tip.style.left = `${Math.max(4, x)}px`;
  tip.style.top = `${Math.max(4, y)}px`;
}
cy.on("mouseover", "node", (evt) => {
  const n = evt.target;
  clearTimeout(tipTimer);
  tipFor = n.id();
  tipTimer = setTimeout(async () => {
    if (tipFor !== n.id() || n.removed()) return;
    if (n.data("group")) return showTip(n, [`${n.data("count")} ${n.data("gtype")}s folded together — double-click to expand`]);
    const key = n.id() + ":" + Object.keys(n.data("props") || {}).length + ":" + n.degree();
    if (!tipCache.has(key)) {
      const x = await askExplain(explainPayload(n));
      const lines = [...(x.flags || []).slice(0, 1).map((f) => "⚑ " + f), ...(x.facts || []).slice(0, 2)];
      if (!lines.length && x.what) lines.push(x.what);
      tipCache.set(key, lines);
    }
    if (tipFor === n.id() && !n.removed()) showTip(n, tipCache.get(key));
  }, 450);
});
cy.on("mouseout", "node", hideTip);
// moving nodes by hand or re-running the layout changes the saved file too
cy.on("dragfree", "node", () => markDirty());
cy.on("layoutstop", () => { if (cy.nodes().length) markDirty(); });
cy.on("pan zoom grab tap", hideTip);

/* ---------- settings ---------- */
$("settingsBtn").onclick = () => bridge.getSettings((s) => {
  const cfg = JSON.parse(s);
  $("cfgPath").textContent = cfg.path;
  const box = $("keyFields"); box.innerHTML = "";
  box.insertAdjacentHTML("beforeend", '<label>Scope — domains (incl. subdomains), IPs, CIDRs; one per line. ' +
    'Active ⚡ transforms only run on these. Empty = not restricted.</label>' +
    '<textarea id="scopeField" rows="4" spellcheck="false" placeholder="example.com\n203.0.113.0/24"></textarea>');
  $("scopeField").value = cfg.scope || "";
  box.insertAdjacentHTML("beforeend", '<label>Auto-group result sets bigger than</label>' +
    '<input id="groupField" type="number" min="5" max="500" step="5">');
  $("groupField").value = cfg.group_threshold || GROUP_THRESHOLD;
  Object.entries(cfg.labels).forEach(([k, label]) => {
    box.insertAdjacentHTML("beforeend", `<label></label><input type="password" data-key="${k}" spellcheck="false">`);
    box.querySelectorAll("label")[box.querySelectorAll("label").length - 1].textContent = label;
    box.querySelector(`input[data-key="${k}"]`).value = cfg.values[k] || "";
  });
  $("modal").hidden = false;
});
$("cancelSettings").onclick = () => { $("modal").hidden = true; };
$("saveSettings").onclick = () => {
  const data = {};
  document.querySelectorAll("#keyFields input").forEach((i) => { data[i.dataset.key] = i.value; });
  data.scope = $("scopeField").value;
  const gt = parseInt($("groupField").value, 10);
  if (gt >= 5) { GROUP_THRESHOLD = gt; data.group_threshold = gt; }
  bridge.saveSettings(JSON.stringify(data));
  $("modal").hidden = true;
  log("Settings saved", "ok");
  showDetails();
};

/* ---------- bridge ---------- */
if (typeof QWebChannel === "undefined") {
  log("Qt WebChannel not available — start the app with `python -m recongraph`.", "err");
} else {
  new QWebChannel(qt.webChannelTransport, (channel) => {
    bridge = channel.objects.bridge;
    bridge.transformDone.connect(onDone);
    bridge.transformFailed.connect(onFail);
    bridge.graphLoaded.connect(loadGraphText);
    bridge.listImported.connect((text) => addMany(text, "Auto", "imported list"));
    bridge.compareLoaded.connect(onCompare);
    bridge.fileState.connect(onFileState);
    bridge.projectDeleted.connect(onProjectDeleted);
    bridge.reportDropped.connect(onReportDropped);
    bridge.requestFileState();
    bridge.monitorsChanged.connect(() => { if (!$("monView").hidden) renderMonitors(); });
    bridge.screenshotDone.connect(onScreenshot);
    bridge.externalProgress.connect(onExternalProgress);
    bridge.externalDone.connect(onExternalDone);
    bridge.machineSpecs((sp) => buildMachines(JSON.parse(sp)));
    bridge.getSettings((s) => { const gt = JSON.parse(s).group_threshold; if (gt >= 5) GROUP_THRESHOLD = gt; });
    bridge.pluginStatus((s) => {
      const p = JSON.parse(s);
      p.loaded.forEach(([f, st]) => log(st === "ok" ? `Plugin loaded: ${f}` : `Plugin ${f} failed: ${st}`, st === "ok" ? "ok" : "err"));
    });
    bridge.autosaveInfo((s) => {  // returning user: start on the projects screen (with "continue" if there's a session)
      const info = JSON.parse(s);
      offerRestore = info.exists ? info : null;
      bridge.projectSummaries((raw) => { if (offerRestore || JSON.parse(raw).length) openHome(); });
    });
    setInterval(() => { if (dirty) { dirty = false; bridge.autosave(graphJson()); } }, 20000);
    window.addEventListener("beforeunload", () => { if (dirty) bridge.autosave(graphJson()); });
    bridge.entityTypes((s) => {
      ["Auto", ...JSON.parse(s)].forEach((t) => {
        const o = document.createElement("option"); o.textContent = t; $("newType").appendChild(o);
      });
    });
    log("Ready. Add a domain, IP, URL or email — right-click it for transforms. Ctrl+K opens the command palette.");
    updateCounts();
  });
}
$("palBtn").onclick = () => openPalette();
// icon legend
function buildLegend() {
  const box = $("legend");
  box.innerHTML = "<b>Entity types</b>";
  Object.entries(STYLE).forEach(([type, s]) => {
    const row = document.createElement("div");
    row.className = "legrow";
    const dot = ICONS[type]
      ? `<span class="legicon" style="background:${s.color}"><img src="${ICONS[type]}"></span>`
      : `<span class="legicon" style="background:${s.color}"></span>`;
    row.innerHTML = `${dot}<span>${type}</span>`;
    box.appendChild(row);
  });
  // keyboard shortcuts (one help panel: press ? to open it)
  const head = document.createElement("b");
  head.textContent = "Keyboard shortcuts";
  head.className = "kbhead";
  box.appendChild(head);
  SHORTCUTS.forEach(([keys, what]) => {
    const row = document.createElement("div");
    row.className = "kbrow";
    const k = document.createElement("kbd"); k.textContent = keys;
    const w = document.createElement("span"); w.textContent = what;
    row.append(k, w);
    box.appendChild(row);
  });
}
const SHORTCUTS = [
  ["Ctrl+K", "command palette: run anything"], ["Ctrl+F", "find an entity"], ["Enter / Shift+Enter", "next / previous match"],
  ["Ctrl+C", "copy selected values"], ["Ctrl+V", "paste a list to add it"], ["Ctrl+Z", "undo"],
  ["Ctrl+Shift+Z / Ctrl+Y", "redo"], ["Ctrl+S", "save"], ["Ctrl+Shift+S", "save as"], ["Ctrl+O", "open"],
  ["Ctrl+A", "select all"], ["Del", "delete selected"], ["Ctrl+.", "stop running work"], ["L", "re-run layout"],
  ["F", "fit graph to window"], ["Esc", "clear highlights / close"], ["?", "this help"],
  ["Drag a file onto the window", "open or import it"],
];
$("legendBtn").onclick = () => {
  const lg = $("legend");
  if (lg.hidden) buildLegend();
  lg.hidden = !lg.hidden;
};
$("stopBtn").onclick = stopAll;
