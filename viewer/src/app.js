import ELK from "elkjs/lib/elk-api.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const ROLE_COLORS = {
  entry: "#38bdf8", core: "#818cf8", shared: "#34d399", ui: "#c084fc",
  standalone: "#2dd4bf", infra: "#94a3b8", docs: "#fbbf24", unlinked: "#fb7185", channel: "#eab308",
};
const DOCK_GROUPS = [
  ["standalone", "Standalone"], ["infra", "Infra & Config"], ["docs", "Docs & Skills"], ["unlinked", "Unlinked Code"],
];

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const clip = (s, n) => { const str = String(s ?? ""); return str.length > n ? str.slice(0, n - 1) + "…" : str; };
function svgEl(tag, attrs = {}, parent = null, text = null) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, String(v));
  if (text != null) el.textContent = text;
  if (parent) parent.appendChild(el);
  return el;
}

async function createOfflineElk() {
  const b64 = $("skellycode-elk-worker-gz")?.textContent.trim();
  if (!b64) throw new Error("Missing embedded ELK worker");
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  const workerText = await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
  try {
    const worker = new Worker(URL.createObjectURL(new Blob([workerText], { type: "application/javascript" })));
    return new ELK({ algorithms: ["layered"], workerFactory: () => worker });
  } catch {
    const mod = { exports: {} };
    new Function("module", "exports", workerText)(mod, mod.exports);
    return new ELK({ algorithms: ["layered"], workerFactory: () => new mod.exports.Worker() });
  }
}

function roundedOrthogonalPath(rawPts, rMax = 8) {
  const pts = [];
  for (const p of rawPts || []) {
    if (!pts.length || Math.hypot(p.x - pts[pts.length - 1].x, p.y - pts[pts.length - 1].y) > 0.5) pts.push(p);
  }
  if (pts.length < 2) return "";
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 1; i < pts.length - 1; i++) {
    const [p0, p1, p2] = [pts[i - 1], pts[i], pts[i + 1]];
    const [v1x, v1y, v2x, v2y] = [p0.x - p1.x, p0.y - p1.y, p2.x - p1.x, p2.y - p1.y];
    const [l1, l2] = [Math.hypot(v1x, v1y), Math.hypot(v2x, v2y)];
    const r = Math.min(rMax, l1 * 0.45, l2 * 0.45);
    if (r < 1) { d += ` L ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`; continue; }
    d += ` L ${(p1.x + (v1x / l1) * r).toFixed(1)} ${(p1.y + (v1y / l1) * r).toFixed(1)} Q ${p1.x.toFixed(1)} ${p1.y.toFixed(1)} ${(p1.x + (v2x / l2) * r).toFixed(1)} ${(p1.y + (v2y / l2) * r).toFixed(1)}`;
  }
  const last = pts[pts.length - 1];
  return `${d} L ${last.x.toFixed(1)} ${last.y.toFixed(1)}`;
}

class PanZoom {
  constructor(svg, vp) {
    Object.assign(this, { svg, vp, tx: 0, ty: 0, scale: 1, bounds: { width: 800, height: 600 }, ptrs: new Map(), pan: null, pinch: null, didDrag: false });
    svg.addEventListener("wheel", (e) => { e.preventDefault(); this.zoomAt(e.clientX, e.clientY, e.deltaY < 0 ? 1.12 : 1 / 1.12); }, { passive: false });
    svg.addEventListener("pointerdown", (e) => {
      if (e.button !== 0 && e.pointerType === "mouse") return;
      this.ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY });
      this.didDrag = false;
      if (this.ptrs.size === 1) {
        this.pan = { x: e.clientX, y: e.clientY, tx: this.tx, ty: this.ty };
        svg.classList.add("panning");
      } else if (this.ptrs.size === 2) {
        const [a, b] = [...this.ptrs.values()];
        this.pinch = { dist: Math.max(Math.hypot(a.x - b.x, a.y - b.y), 1), scale: this.scale, mid: { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 }, tx: this.tx, ty: this.ty };
        this.pan = null;
      }
    });
    svg.addEventListener("pointermove", (e) => {
      if (!this.ptrs.has(e.pointerId)) return;
      this.ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (this.ptrs.size === 1 && this.pan) {
        const [dx, dy] = [e.clientX - this.pan.x, e.clientY - this.pan.y];
        if (Math.hypot(dx, dy) > 4) this.didDrag = true;
        this.tx = this.pan.tx + dx; this.ty = this.pan.ty + dy; this.apply();
      } else if (this.ptrs.size === 2 && this.pinch) {
        const [a, b] = [...this.ptrs.values()];
        const rect = svg.getBoundingClientRect();
        const next = Math.max(0.15, Math.min(3.0, this.pinch.scale * (Math.hypot(a.x - b.x, a.y - b.y) / this.pinch.dist)));
        const ratio = next / this.pinch.scale;
        this.tx = (a.x + b.x) / 2 - rect.left - (this.pinch.mid.x - rect.left - this.pinch.tx) * ratio;
        this.ty = (a.y + b.y) / 2 - rect.top - (this.pinch.mid.y - rect.top - this.pinch.ty) * ratio;
        this.scale = next; this.didDrag = true; this.apply();
      }
    });
    const rel = (e) => {
      this.ptrs.delete(e.pointerId);
      if (this.ptrs.size < 2) this.pinch = null;
      if (this.ptrs.size === 0) { this.pan = null; svg.classList.remove("panning"); }
    };
    ["pointerup", "pointercancel", "pointerleave"].forEach((ev) => svg.addEventListener(ev, rel));
  }
  apply() { this.vp.setAttribute("transform", `translate(${this.tx.toFixed(2)}, ${this.ty.toFixed(2)}) scale(${this.scale.toFixed(4)})`); }
  fit(w, h, pad = 56) {
    this.bounds = { width: Math.max(w, 1), height: Math.max(h, 1) };
    const r = this.svg.getBoundingClientRect();
    const [vw, vh] = [Math.max(r.width, 200), Math.max(r.height, 200)];
    this.scale = Math.max(0.18, Math.min(1.25, Math.min((vw - pad * 2) / this.bounds.width, (vh - pad * 2) / this.bounds.height)));
    this.tx = (vw - this.bounds.width * this.scale) / 2;
    this.ty = (vh - this.bounds.height * this.scale) / 2;
    this.apply();
  }
  centerOn(cx, cy, s = null) {
    const r = this.svg.getBoundingClientRect();
    this.scale = Math.max(0.18, Math.min(2.8, s ?? Math.max(this.scale, 0.95)));
    this.tx = r.width / 2 - cx * this.scale; this.ty = r.height / 2 - cy * this.scale; this.apply();
  }
  zoomAt(x, y, f) {
    const r = this.svg.getBoundingClientRect();
    const next = Math.max(0.15, Math.min(3.0, this.scale * f));
    const ratio = next / this.scale;
    this.tx = (x - r.left) - ((x - r.left) - this.tx) * ratio;
    this.ty = (y - r.top) - ((y - r.top) - this.ty) * ratio;
    this.scale = next; this.apply();
  }
}

async function init() {
  const payload = JSON.parse($("skellycode-data")?.textContent || "{}");
  const nodeById = new Map();
  const childrenBySub = new Map();
  const [dockSubs, mainSubs, chanNodes] = [[], [], []];

  for (const n of payload.nodes || []) {
    nodeById.set(n.id, n);
    if (n.kind === "subsystem") (n.in_dock ? dockSubs : mainSubs).push(n);
    else if (n.kind === "file" && n.parent) (childrenBySub.get(n.parent) || childrenBySub.set(n.parent, []).get(n.parent)).push(n);
    else if (n.kind === "data_channel") chanNodes.push(n);
  }
  if (!mainSubs.length) mainSubs.push(...dockSubs.splice(0));

  const overviewEdges = payload.overview_edges || [];
  const transitiveCount = overviewEdges.filter((e) => e.layer === "backbone" && e.transitive).length;
  const detailEdgeCount = overviewEdges.filter((e) => e.layer === "detail").length;
  const fileCallsCount = (payload.edges || []).filter((e) => e.layer === "detail").length;

  const state = {
    direction: "DOWN", showTransitive: false, showCalls: false, showChannels: false,
    expandedSubs: new Set(payload.auto_promote_files && mainSubs.length === 1 ? [mainSubs[0].id] : []),
    isolatedSubId: null, trailNodeId: null, trailDepth: 1, selectedId: null, hoveredId: null, theme: "dark",
  };

  $("proj-meta").textContent = `${payload.file_count}f · ${payload.scale_tier} · ${payload.persistence_mode}`;
  const [svg, stageWrap, vp, edgesLayer, compoundsLayer, nodesLayer] = [$("canvas-svg"), document.querySelector(".stage-wrap"), $("svg-viewport"), $("svg-edges"), $("svg-compounds"), $("svg-nodes")];
  const [loading, banner, inspector, tooltip, dockEl, legendBtn, legendPop] = [$("loading-overlay"), $("canvas-banner"), $("inspector"), $("edge-tooltip"), $("dock"), $("legend-btn"), $("legend-popover")];

  const [btnTr, btnCalls, btnCh, btnDir, btnCol, btnExp, btnFit, btnTheme] = ["btn-transitive", "btn-calls", "btn-channels", "btn-dir", "btn-collapse", "btn-expand", "btn-fit", "btn-theme"].map($);
  btnTr.textContent = `Transitive (${transitiveCount})`; btnTr.disabled = !transitiveCount;
  btnCalls.textContent = fileCallsCount ? `Calls (${detailEdgeCount || fileCallsCount})` : "Calls"; btnCalls.disabled = !fileCallsCount;
  btnCh.textContent = `Channels (${chanNodes.length})`; btnCh.disabled = !chanNodes.length;

  const panZoom = new PanZoom(svg, vp);
  const layoutCache = new Map();
  let elk = null;
  let last = { nodeBoxes: new Map(), edgeEls: new Map(), nodeEls: new Map(), compoundEls: new Map() };

  const mkLeaf = (id, width, height, inSide, outSide) => ({
    id, width, height, layoutOptions: { "elk.portConstraints": "FIXED_SIDE" },
    ports: [{ id: `${id}:in`, layoutOptions: { "elk.port.side": inSide } }, { id: `${id}:out`, layoutOptions: { "elk.port.side": outSide } }],
  });

  function aggregateEdges(rawEdges, mapEnd) {
    const map = new Map();
    for (const e of rawEdges) {
      if ((e.layer === "channel" && !state.showChannels) || (e.layer === "detail" && !state.showCalls)) continue;
      const [src, dst] = [mapEnd(e.source), mapEnd(e.target)];
      if (!src || !dst || src === dst) continue;
      const k = `${src}->${dst}`;
      const prev = map.get(k);
      if (!prev) {
        map.set(k, { id: `le_${map.size}`, source: src, target: dst, layer: e.layer, primary_kind: e.kind, weight: e.weight, reverse_weight: 0, bidirectional: false, in_cycle: false, transitive: false, kinds_breakdown: [[e.kind, e.weight]] });
      } else {
        prev.weight += e.weight;
        const ex = prev.kinds_breakdown.find(([kd]) => kd === e.kind);
        if (ex) ex[1] += e.weight; else prev.kinds_breakdown.push([e.kind, e.weight]);
      }
    }
    return [...map.values()];
  }

  function makeElkRoot(direction, children, edges) {
    const total = children.reduce((a, c) => a + 1 + (c.children?.length || 0), 0);
    return {
      id: "root", children, edges,
      layoutOptions: {
        "elk.algorithm": "layered", "elk.direction": direction, "elk.edgeRouting": "ORTHOGONAL",
        "elk.hierarchyHandling": "INCLUDE_CHILDREN", "elk.layered.mergeHierarchyEdges": "true",
        "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX", "elk.layered.crossingMinimization.strategy": "LAYER_SWEEP",
        "elk.layered.thoroughness": total > 120 ? "4" : "7",
        "elk.spacing.nodeNode": "36", "elk.spacing.edgeNode": "26", "elk.spacing.edgeEdge": "14",
        "elk.layered.spacing.nodeNodeBetweenLayers": "66", "elk.layered.spacing.edgeNodeBetweenLayers": "28", "elk.layered.spacing.edgeEdgeBetweenLayers": "16",
      },
    };
  }

  function computeTrail(seed, depth) {
    const vis = new Set([seed]);
    let front = new Set([seed]);
    for (let d = 0; d < depth; d++) {
      const next = new Set();
      for (const e of overviewEdges) {
        if ((e.layer === "channel" && !state.showChannels) || (e.layer === "detail" && !state.showCalls)) continue;
        if (front.has(e.source) && !vis.has(e.target)) { vis.add(e.target); next.add(e.target); }
        if (front.has(e.target) && !vis.has(e.source)) { vis.add(e.source); next.add(e.source); }
      }
      front = next;
    }
    return vis;
  }

  function buildModel() {
    const [inSide, outSide] = state.direction === "DOWN" ? ["NORTH", "SOUTH"] : ["WEST", "EAST"];
    if (state.isolatedSubId) {
      const kids = childrenBySub.get(state.isolatedSubId) || [];
      const kidIds = new Set(kids.map((k) => k.id));
      const visibleEdges = aggregateEdges(payload.edges || [], (id) => (kidIds.has(id) ? id : null));
      return {
        elkGraph: makeElkRoot(state.direction, kids.map((f) => mkLeaf(f.id, 212, 60, inSide, outSide)), visibleEdges.map((e) => ({ id: e.id, sources: [`${e.source}:out`], targets: [`${e.target}:in`] }))),
        visibleEdges, hiddenTransitive: 0,
        bannerLabel: `Internal view: ${nodeById.get(state.isolatedSubId)?.label || state.isolatedSubId} (${kids.length} files)`,
      };
    }

    let subs = mainSubs;
    let chans = state.showChannels ? chanNodes : [];
    if (state.trailNodeId) {
      const allowed = computeTrail(state.trailNodeId, state.trailDepth);
      subs = [...mainSubs, ...dockSubs].filter((s) => allowed.has(s.id));
      chans = chans.filter((c) => allowed.has(c.id));
    }
    const [subIds, chanIds, compoundIds] = [new Set(subs.map((s) => s.id)), new Set(chans.map((c) => c.id)), new Set()];
    const elkChildren = subs.map((sub) => {
      const kids = childrenBySub.get(sub.id) || [];
      if (state.expandedSubs.has(sub.id) && kids.length) {
        compoundIds.add(sub.id);
        return {
          id: sub.id,
          layoutOptions: { "elk.padding": "[top=56,left=22,bottom=22,right=22]", "elk.nodeLabels.placement": "H_LEFT V_TOP INSIDE" },
          children: kids.map((f) => mkLeaf(f.id, 204, 58, inSide, outSide)),
        };
      }
      return mkLeaf(sub.id, 234, 80, inSide, outSide);
    }).concat(chans.map((c) => mkLeaf(c.id, 196, 54, inSide, outSide)));

    let visibleEdges = [], hiddenTransitive = 0;
    if (!compoundIds.size) {
      for (const e of overviewEdges) {
        if ((!subIds.has(e.source) && !chanIds.has(e.source)) || (!subIds.has(e.target) && !chanIds.has(e.target))) continue;
        if ((e.layer === "channel" && !state.showChannels) || (e.layer === "detail" && !state.showCalls)) continue;
        if (e.layer === "backbone" && e.transitive && !state.showTransitive && !state.trailNodeId) { hiddenTransitive++; continue; }
        visibleEdges.push(e);
      }
    } else {
      visibleEdges = aggregateEdges(payload.edges || [], (id) => {
        const n = nodeById.get(id);
        if (!n) return null;
        if (n.kind === "data_channel") return chanIds.has(id) ? id : null;
        if (n.kind === "file" && n.parent) return subIds.has(n.parent) ? (compoundIds.has(n.parent) ? id : n.parent) : null;
        return subIds.has(id) ? id : null;
      });
    }
    const elkEdges = visibleEdges.map((e) => ({
      id: e.id,
      sources: [compoundIds.has(e.source) ? e.source : `${e.source}:out`],
      targets: [compoundIds.has(e.target) ? e.target : `${e.target}:in`],
    }));
    return { elkGraph: makeElkRoot(state.direction, elkChildren, elkEdges), visibleEdges, hiddenTransitive, bannerLabel: null };
  }

  function renderBanner(model) {
    banner.innerHTML = "";
    if (state.isolatedSubId) {
      banner.innerHTML = `<div class="banner-chip trail"><span>${esc(model.bannerLabel)}</span><button id="btn-exit-iso">Back to overview</button></div>`;
      $("btn-exit-iso").onclick = () => { state.isolatedSubId = null; closeInspector(); relayout(); };
    } else if (state.trailNodeId) {
      const lbl = nodeById.get(state.trailNodeId)?.label || state.trailNodeId;
      banner.innerHTML = `<div class="banner-chip trail"><span>Trail (${state.trailDepth}-hop): <strong>${esc(lbl)}</strong></span><button id="b-h1">${state.trailDepth === 1 ? "● 1-hop" : "1-hop"}</button><button id="b-h2">${state.trailDepth === 2 ? "● 2-hop" : "2-hop"}</button><button id="b-ex">Exit Trail</button></div>`;
      $("b-h1").onclick = () => { state.trailDepth = 1; relayout(); };
      $("b-h2").onclick = () => { state.trailDepth = 2; relayout(); };
      $("b-ex").onclick = () => { state.trailNodeId = null; relayout(); };
    } else if (model.hiddenTransitive > 0) {
      banner.innerHTML = `<div class="banner-chip"><span>Clean backbone · ${model.hiddenTransitive} transitive shortcut${model.hiddenTransitive === 1 ? "" : "s"} folded</span></div>`;
    }
  }

  function renderSvg(layouted, model) {
    edgesLayer.innerHTML = compoundsLayer.innerHTML = nodesLayer.innerHTML = "";
    const edgeById = new Map(model.visibleEdges.map((e) => [e.id, e]));
    const origins = new Map([["root", { x: 0, y: 0 }]]);
    const [nodeBoxes, edgeEls, nodeEls, compoundEls] = [new Map(), new Map(), new Map(), new Map()];

    const walkPos = (c, ox, oy) => {
      for (const ch of c.children || []) {
        const [x, y, w, h] = [ox + (ch.x || 0), oy + (ch.y || 0), ch.width || 180, ch.height || 64];
        origins.set(ch.id, { x, y });
        nodeBoxes.set(ch.id, { x, y, w, h, cx: x + w / 2, cy: y + h / 2 });
        if (ch.children?.length) walkPos(ch, x, y);
      }
    };
    walkPos(layouted, 0, 0);

    const drawNodes = (c) => {
      for (const ch of c.children || []) {
        const [box, meta] = [nodeBoxes.get(ch.id), nodeById.get(ch.id)];
        if (!box || !meta) continue;
        const roleColor = ROLE_COLORS[meta.role] || ROLE_COLORS.core;

        if (ch.children?.length) {
          const g = svgEl("g", { class: "elk-compound", "data-id": ch.id }, compoundsLayer);
          svgEl("rect", { class: "compound-bg", x: box.x, y: box.y, width: box.w, height: box.h, rx: 12 }, g);
          const hdr = svgEl("g", { class: "elk-compound-hdr", "data-id": ch.id }, nodesLayer);
          const hdrW = Math.min(box.w - 16, Math.max(210, meta.label.length * 7.8 + 64));
          svgEl("rect", { class: "compound-header-bar", x: box.x + 8, y: box.y + 8, width: hdrW, height: 36, rx: 8 }, hdr);
          svgEl("rect", { x: box.x + 14, y: box.y + 15, width: 4, height: 22, rx: 2, fill: roleColor }, hdr);
          const title = svgEl("text", { class: "compound-title", x: box.x + 25, y: box.y + 26 }, hdr, clip(meta.label, 38));
          title.onclick = (ev) => { ev.stopPropagation(); selectNode(ch.id); };
          svgEl("text", { class: "compound-meta", x: box.x + 25, y: box.y + 39 }, hdr, `${ch.children.length} files · double-click to collapse`);
          const [bx, by] = [box.x + box.w - 30, box.y + 12];
          svgEl("rect", { class: "node-expand-btn", x: bx, y: by, width: 20, height: 20, rx: 5 }, hdr).onclick = (ev) => { ev.stopPropagation(); state.expandedSubs.delete(ch.id); relayout(); };
          svgEl("text", { class: "node-expand-txt", x: bx + 6.5, y: by + 14.5 }, hdr, "−");
          compoundEls.set(ch.id, g);
          drawNodes(ch);
          continue;
        }

        const g = svgEl("g", { class: "elk-node", "data-id": meta.id }, nodesLayer);
        const [isSub, isChan] = [meta.kind === "subsystem", meta.kind === "data_channel"];
        svgEl("rect", { class: "node-card-bg", x: box.x, y: box.y, width: box.w, height: box.h, rx: isChan ? 18 : 10 }, g);
        svgEl("rect", { x: box.x + 1, y: box.y + 8, width: 4, height: box.h - 16, rx: 2, fill: roleColor }, g);
        svgEl("text", { class: "node-role-pill", x: box.x + 14, y: box.y + (isSub ? 18 : 16), fill: roleColor }, g, isSub ? meta.role.toUpperCase() : isChan ? "CHANNEL" : (meta.language || "FILE").toUpperCase());

        if (isSub) {
          const kids = childrenBySub.get(meta.id) || [];
          const countStr = `${meta.file_count}f`, pillW = Math.max(28, countStr.length * 7 + 12);
          const cx = box.x + box.w - pillW - (kids.length ? 30 : 10);
          svgEl("rect", { class: "node-count-pill", x: cx, y: box.y + 8, width: pillW, height: 17, rx: 8.5 }, g);
          svgEl("text", { class: "node-count-text", x: cx + pillW / 2, y: box.y + 20, "text-anchor": "middle" }, g, countStr);
          if (kids.length) {
            const [ex, ey] = [box.x + box.w - 25, box.y + 7];
            svgEl("rect", { class: "node-expand-btn", x: ex, y: ey, width: 18, height: 18, rx: 5 }, g).onclick = (ev) => { ev.stopPropagation(); state.expandedSubs.add(meta.id); relayout(); };
            svgEl("text", { class: "node-expand-txt", x: ex + 5.5, y: ey + 13.5 }, g, "+");
            g.ondblclick = (ev) => { ev.stopPropagation(); state.expandedSubs.has(meta.id) ? state.expandedSubs.delete(meta.id) : state.expandedSubs.add(meta.id); relayout(); };
          }
          svgEl("text", { class: "node-title", x: box.x + 14, y: box.y + 39 }, g, clip(meta.label, 27));
          svgEl("text", { class: "node-subtitle", x: box.x + 14, y: box.y + 55 }, g, clip(meta.subtitle, 34));
          svgEl("text", { class: "node-footer", x: box.x + 14, y: box.y + 70 }, g, `↓${meta.in_degree}  ↑${meta.out_degree}${meta.internal_edges ? `  ·  int:${meta.internal_edges}` : ""}`);
          if (meta.stale) svgEl("circle", { class: "node-stale-dot", cx: box.x + box.w - 14, cy: box.y + box.h - 12, r: 4 }, g);
        } else {
          svgEl("text", { class: "node-title", x: box.x + 14, y: box.y + 35 }, g, clip(meta.label, 24));
          svgEl("text", { class: "node-subtitle", x: box.x + 14, y: box.y + 49 }, g, clip(meta.subtitle, 30));
        }

        g.onpointerenter = () => { state.hoveredId = meta.id; applyFocus(); };
        g.onpointerleave = () => { if (state.hoveredId === meta.id) { state.hoveredId = null; applyFocus(); } };
        g.onclick = (ev) => { if (!panZoom.didDrag) { ev.stopPropagation(); selectNode(meta.id); } };
        nodeEls.set(meta.id, g);
      }
    };
    drawNodes(layouted);

    const drawEdges = (c) => {
      for (const e of c.edges || []) {
        const meta = edgeById.get(e.id);
        if (!meta) continue;
        const orig = origins.get(e.container || c.id || "root") || { x: 0, y: 0 };
        const g = svgEl("g", { class: "elk-edge-group", "data-id": e.id }, edgesLayer);
        const sw = Math.min(3.6, 1.45 + Math.log2(1 + (meta.weight || 1)) * 0.55).toFixed(2);
        const [cls, mEnd, mStart] = meta.in_cycle || meta.bidirectional ? ["kind-cycle", "url(#arrow-cycle)", meta.bidirectional ? "url(#arrow-cycle-start)" : null]
          : meta.layer === "channel" ? ["kind-channel", "url(#arrow-channel)", null]
          : meta.layer === "detail" ? ["kind-detail", "url(#arrow-default)", null]
          : meta.transitive ? ["kind-transitive", "url(#arrow-transitive)", null]
          : ["", "url(#arrow-default)", null];

        for (const sec of e.sections || []) {
          const pts = [sec.startPoint, ...(sec.bendPoints || []), sec.endPoint].filter(Boolean).map((p) => ({ x: p.x + orig.x, y: p.y + orig.y }));
          const d = roundedOrthogonalPath(pts);
          if (!d) continue;
          svgEl("path", { class: `elk-edge-path ${cls}`.trim(), d, "stroke-width": sw, "marker-end": mEnd, "marker-start": mStart }, g);
          const hit = svgEl("path", { class: "elk-edge-hit", d }, g);
          hit.onpointerenter = (ev) => showTooltip(ev, meta);
          hit.onpointermove = (ev) => moveTooltip(ev);
          hit.onpointerleave = () => { tooltip.style.display = "none"; };
        }
        for (const jp of e.junctionPoints || []) {
          svgEl("circle", { class: "elk-junction", cx: (jp.x + orig.x).toFixed(1), cy: (jp.y + orig.y).toFixed(1), r: 3.2 }, g);
        }
        edgeEls.set(e.id, { el: g, meta, mEnd });
      }
      for (const ch of c.children || []) if (ch.edges?.length) drawEdges(ch);
    };
    drawEdges(layouted);

    last = { nodeBoxes, edgeEls, nodeEls, compoundEls };
    applyFocus();
  }

  function applyFocus() {
    const active = state.hoveredId || state.selectedId;
    for (const g of last.nodeEls.values()) g.classList.remove("dimmed", "selected", "hl-upstream", "hl-downstream", "hl-cycle");
    for (const g of last.compoundEls.values()) g.classList.remove("dimmed");
    for (const { el, mEnd } of last.edgeEls.values()) {
      el.classList.remove("dimmed", "hl-in", "hl-out", "hl-cycle");
      el.querySelectorAll(".elk-edge-path").forEach((p) => p.setAttribute("marker-end", mEnd));
    }
    if (state.selectedId) last.nodeEls.get(state.selectedId)?.classList.add("selected");
    if (!active || !last.nodeEls.has(active)) return;

    const [lit, up, down, cyc] = [new Set([active]), new Set(), new Set(), new Set()];
    for (const { el, meta } of last.edgeEls.values()) {
      const [isSrc, isDst] = [meta.source === active, meta.target === active];
      if (!isSrc && !isDst) { el.classList.add("dimmed"); continue; }
      const other = isSrc ? meta.target : meta.source;
      lit.add(other);
      const [cls, mk, set] = meta.bidirectional || meta.in_cycle ? ["hl-cycle", "url(#arrow-cycle)", cyc]
        : isSrc ? ["hl-out", "url(#arrow-out)", down] : ["hl-in", "url(#arrow-in)", up];
      el.classList.add(cls); set.add(other);
      el.querySelectorAll(".elk-edge-path").forEach((p) => p.setAttribute("marker-end", mk));
    }
    for (const [nid, g] of last.nodeEls) {
      if (!lit.has(nid)) g.classList.add("dimmed");
      else if (nid !== active) g.classList.add(cyc.has(nid) ? "hl-cycle" : up.has(nid) ? "hl-upstream" : "hl-downstream");
    }
    for (const [cid, g] of last.compoundEls) {
      if (cid !== active && !(childrenBySub.get(cid) || []).some((k) => lit.has(k.id))) g.classList.add("dimmed");
    }
  }

  function moveTooltip(ev) {
    tooltip.style.left = `${Math.max(8, Math.min(window.innerWidth - 310, ev.clientX + 14))}px`;
    tooltip.style.top = `${Math.max(8, Math.min(window.innerHeight - 72, ev.clientY + 14))}px`;
  }
  function showTooltip(ev, m) {
    const bd = (m.kinds_breakdown || []).map(([k, w]) => `${k} (${w})`).join(" · ");
    const flags = [m.transitive && "transitive shortcut", m.bidirectional ? `mutual ${m.weight} / ${m.reverse_weight}` : m.in_cycle && "cycle"].filter(Boolean);
    tooltip.innerHTML = `<div class="tt-route">${esc(nodeById.get(m.source)?.label || m.source)} ${m.bidirectional ? "⇄" : "→"} ${esc(nodeById.get(m.target)?.label || m.target)}</div><div class="tt-detail">${esc(bd || `${m.primary_kind} (${m.weight})`)}${flags.length ? " · " + esc(flags.join(" · ")) : ""}</div>`;
    tooltip.style.display = "block";
    moveTooltip(ev);
  }

  function renderDock() {
    dockEl.classList.toggle("has-items", dockSubs.length > 0);
    if (!dockSubs.length) return;
    $("dock-title").textContent = `Standalone, Config & Docs (${dockSubs.length})`;
    const body = $("dock-body");
    body.innerHTML = "";
    for (const [key, label] of DOCK_GROUPS) {
      const items = dockSubs.filter((n) => n.role === key);
      if (!items.length) continue;
      const grp = document.createElement("div");
      grp.className = "dock-group";
      grp.innerHTML = `<span class="dock-group-label">${label}:</span>`;
      for (const it of items) {
        const chip = document.createElement("button");
        chip.className = "dock-chip" + (state.selectedId === it.id ? " selected" : "");
        chip.innerHTML = `<span class="leg-dot" style="background:${ROLE_COLORS[it.role] || ROLE_COLORS.infra}"></span><span>${esc(it.label)}</span><span class="dock-chip-meta">${it.file_count}f${it.internal_edges ? ` · int:${it.internal_edges}` : ""}</span>`;
        chip.onclick = () => selectNode(it.id);
        grp.appendChild(chip);
      }
      body.appendChild(grp);
    }
  }

  function selectNode(id) {
    const n = nodeById.get(id);
    if (!n) return;
    state.selectedId = id;
    applyFocus(); renderDock(); renderInspector(n);
    if (window.innerWidth > 760) {
      const box = last.nodeBoxes.get(id);
      if (box) {
        const rightPx = panZoom.tx + (box.x + box.w) * panZoom.scale;
        const safe = svg.getBoundingClientRect().width - 372;
        if (rightPx > safe) { panZoom.tx -= rightPx - safe; panZoom.apply(); }
      }
    }
  }

  function closeInspector() {
    state.selectedId = null;
    inspector.classList.remove("open");
    stageWrap?.classList.remove("inspector-open");
    applyFocus(); renderDock();
  }

  function renderInspector(n) {
    const color = ROLE_COLORS[n.role] || ROLE_COLORS.core;
    const isSub = n.kind === "subsystem";
    const kids = isSub ? childrenBySub.get(n.id) || [] : [];
    const [inc, out] = [[], []];
    for (const e of (isSub || n.kind === "data_channel" ? overviewEdges : payload.edges || [])) {
      if (e.source === n.id) { out.push([e.target, e]); if (e.bidirectional) inc.push([e.target, e]); }
      else if (e.target === n.id) { inc.push([e.source, e]); if (e.bidirectional) out.push([e.source, e]); }
    }
    const relList = (title, items, cls, arrow) => !items.length ? "" :
      `<div class="ins-section"><h4>${title} (${items.length})</h4>` + items.slice(0, 18).map(([oid, e]) =>
        `<div class="edge-row" data-jump="${esc(oid)}"><span><span class="edge-dir ${e.bidirectional ? "cyc" : cls}">${e.bidirectional ? "⇄" : arrow}</span> ${esc(nodeById.get(oid)?.label || oid)}</span><span class="edge-meta">${esc(e.transitive ? "transitive" : e.bidirectional ? "mutual" : e.primary_kind || e.kind)} (${e.weight || 1})</span></div>`
      ).join("") + `</div>`;

    inspector.innerHTML = `
      <div class="ins-head"><div><div class="ins-title">${esc(n.label)}</div><div class="ins-path">${esc(n.path)}</div></div><button class="ins-close" id="ins-close-btn">×</button></div>
      <div style="margin-top:8px"><span class="tag role-tag" style="border-color:${color};color:${color}">${esc(n.role.toUpperCase())}</span><span class="tag">${esc(n.kind)}</span>${n.language ? `<span class="tag">${esc(n.language)}</span>` : ""}${n.stale ? `<span class="tag stale">STALE</span>` : ""}</div>
      <div class="ins-status-box">${esc(n.connectivity_note || "Architectural component")}</div>
      <div class="ins-actions">
        ${isSub && !n.in_dock && kids.length ? `<button class="btn standalone-btn" id="ins-toggle-expand">${state.expandedSubs.has(n.id) ? "Collapse files" : `Expand ${kids.length} files`}</button>` : ""}
        ${isSub && n.in_dock && kids.length ? `<button class="btn standalone-btn" id="ins-view-internal">Inspect ${kids.length} internal file(s)</button>` : ""}
        ${isSub && !n.in_dock && (inc.length || out.length) ? `<button class="btn standalone-btn" id="ins-trail-btn">${state.trailNodeId === n.id ? "Exit Trail" : "Isolate Trail (1-hop)"}</button>` : ""}
      </div>
      ${n.annotation ? `<div class="ins-section"><h4>Semantic Note</h4><div class="ins-note">${esc(n.annotation)}</div></div>` : ""}
      ${n.tags?.length ? `<div class="ins-section"><h4>Tags</h4><div>${n.tags.map((t) => `<span class="tag">#${esc(t)}</span>`).join("")}</div></div>` : ""}
      ${n.invariants?.length ? `<div class="ins-section"><h4>Invariants</h4><ul class="sym-list">${n.invariants.map((i) => `<li>${esc(i)}</li>`).join("")}</ul></div>` : ""}
      ${relList("Used by (Upstream)", inc, "in", "←")}${relList("Depends on (Downstream)", out, "out", "→")}
      ${isSub && kids.length ? `<div class="ins-section"><h4>Files (${kids.length})</h4>${kids.slice(0, 20).map((f) => `<div class="edge-row" data-jump="${esc(f.id)}"><span>${esc(f.label)}</span><span class="edge-meta">${esc(f.language)}</span></div>`).join("")}</div>` : ""}
      ${n.symbols?.length ? `<div class="ins-section"><h4>Symbols (${n.symbols.length})</h4><ul class="sym-list">${n.symbols.map((s) => `<li>${esc(s)}</li>`).join("")}</ul></div>` : ""}
    `;
    inspector.classList.add("open"); stageWrap?.classList.add("inspector-open");
    $("ins-close-btn").onclick = closeInspector;
    const toggleExp = $("ins-toggle-expand");
    if (toggleExp) toggleExp.onclick = () => { state.expandedSubs.has(n.id) ? state.expandedSubs.delete(n.id) : state.expandedSubs.add(n.id); relayout(); renderInspector(n); };
    const viewInt = $("ins-view-internal");
    if (viewInt) viewInt.onclick = () => { state.isolatedSubId = n.id; state.trailNodeId = null; relayout(); };
    const trailBtn = $("ins-trail-btn");
    if (trailBtn) trailBtn.onclick = () => { state.trailNodeId = state.trailNodeId === n.id ? null : n.id; state.trailDepth = 1; relayout(); renderInspector(n); };
    inspector.querySelectorAll(".edge-row[data-jump]").forEach((row) => { row.onclick = () => jumpTo(row.dataset.jump); });
  }

  function jumpTo(id) {
    const n = nodeById.get(id);
    if (!n) return;
    const focus = () => { selectNode(id); const b = last.nodeBoxes.get(id); if (b) panZoom.centerOn(b.cx, b.cy); };
    if (n.kind === "file" && n.parent && !state.isolatedSubId) {
      if (nodeById.get(n.parent)?.in_dock) { state.isolatedSubId = n.parent; relayout().then(focus); return; }
      if (!state.expandedSubs.has(n.parent)) { state.expandedSubs.add(n.parent); relayout().then(focus); return; }
    }
    focus();
  }

  async function relayout(fit = true) {
    btnTr.classList.toggle("active", state.showTransitive);
    btnCalls.classList.toggle("active", state.showCalls);
    btnCh.classList.toggle("active", state.showChannels);
    btnDir.textContent = state.direction === "DOWN" ? "Flow: TB ↕" : "Flow: LR ↔";
    btnCol.classList.toggle("active", !state.expandedSubs.size && !state.isolatedSubId);
    btnExp.classList.toggle("active", mainSubs.length > 0 && mainSubs.every((s) => state.expandedSubs.has(s.id)) && !state.isolatedSubId);
    btnTheme.textContent = state.theme === "dark" ? "Light" : "Dark";

    const model = buildModel();
    renderBanner(model); renderDock();
    const key = JSON.stringify([state.direction, state.showTransitive, state.showCalls, state.showChannels, [...state.expandedSubs].sort(), state.isolatedSubId, state.trailNodeId, state.trailDepth]);
    let layouted = layoutCache.get(key);
    if (!layouted) {
      loading.classList.remove("hidden");
      try {
        const t0 = performance.now();
        layouted = await elk.layout(model.elkGraph);
        window.__skellycodeLastLayoutMs = Math.round((performance.now() - t0) * 10) / 10;
        layoutCache.set(key, layouted);
      } finally { loading.classList.add("hidden"); }
    }
    renderSvg(layouted, model);
    if (fit) panZoom.fit(layouted.width || 800, layouted.height || 500);
  }

  btnTr.onclick = () => { state.showTransitive = !state.showTransitive; relayout(); };
  btnCalls.onclick = () => { state.showCalls = !state.showCalls; relayout(); };
  btnCh.onclick = () => { state.showChannels = !state.showChannels; relayout(); };
  btnDir.onclick = () => { state.direction = state.direction === "DOWN" ? "RIGHT" : "DOWN"; relayout(); };
  btnCol.onclick = () => { state.isolatedSubId = null; state.expandedSubs.clear(); relayout(); };
  btnExp.onclick = () => { state.isolatedSubId = null; mainSubs.forEach((s) => state.expandedSubs.add(s.id)); relayout(); };
  btnFit.onclick = () => panZoom.fit(panZoom.bounds.width, panZoom.bounds.height);
  btnTheme.onclick = () => { state.theme = state.theme === "dark" ? "light" : "dark"; document.documentElement.setAttribute("data-theme", state.theme); btnTheme.textContent = state.theme === "dark" ? "Light" : "Dark"; };
  svg.onclick = () => { if (!panZoom.didDrag) closeInspector(); };
  $("dock-bar").onclick = () => dockEl.classList.toggle("collapsed");
  legendBtn.onclick = (e) => { e.stopPropagation(); legendPop.classList.toggle("open"); };
  document.addEventListener("click", (e) => { if (legendPop.classList.contains("open") && !legendPop.contains(e.target) && e.target !== legendBtn) legendPop.classList.remove("open"); });

  const [sIn, sRes] = [$("search-input"), $("search-results")];
  sIn.oninput = () => {
    const q = sIn.value.trim().toLowerCase();
    if (!q) { sRes.style.display = "none"; return; }
    const hits = (payload.nodes || []).filter((n) => `${n.label} ${n.path} ${n.annotation || ""} ${(n.tags || []).join(" ")} ${(n.symbols || []).join(" ")}`.toLowerCase().includes(q)).slice(0, 12);
    sRes.innerHTML = hits.length
      ? hits.map((m) => `<div class="sr-item" data-id="${esc(m.id)}"><div class="sr-main"><div class="sr-title">${esc(m.label)}</div><div class="sr-sub">${esc(m.path)}</div></div><span class="sr-badge">${esc((m.role || m.kind).toUpperCase())}</span></div>`).join("")
      : `<div class="sr-item"><span class="sr-sub">No matching nodes</span></div>`;
    sRes.querySelectorAll(".sr-item[data-id]").forEach((el) => { el.onclick = () => { sRes.style.display = "none"; sIn.value = ""; jumpTo(el.dataset.id); }; });
    sRes.style.display = "block";
  };
  window.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); sIn.focus(); }
    else if (e.key === "Escape") { sRes.style.display = "none"; legendPop.classList.remove("open"); state.trailNodeId ? (state.trailNodeId = null, relayout()) : closeInspector(); }
  });
  window.addEventListener("resize", () => panZoom.fit(panZoom.bounds.width, panZoom.bounds.height));
  if (window.innerWidth <= 760) dockEl.classList.add("collapsed");

  loading.classList.remove("hidden");
  try {
    elk = await createOfflineElk();
    await relayout(true);
    window.__skellycodeReady = true;
  } catch (err) {
    loading.innerHTML = `<span style="color:#fb7185">Layout error: ${esc(err.message || err)}</span>`;
    console.error("SkellyCode ELK init failed:", err);
  }
}

document.addEventListener("DOMContentLoaded", init);
