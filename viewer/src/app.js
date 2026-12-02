import ELK from "elkjs/lib/elk-api.js";

const SVG_NS = "http://www.w3.org/2000/svg";

const ROLE_COLORS = {
  entry: "#38bdf8",
  core: "#818cf8",
  shared: "#34d399",
  ui: "#c084fc",
  standalone: "#2dd4bf",
  infra: "#94a3b8",
  docs: "#fbbf24",
  unlinked: "#fb7185",
  channel: "#eab308",
};

const ROLE_LABELS = {
  entry: "ENTRY",
  core: "CORE",
  shared: "SHARED",
  ui: "UI",
  standalone: "STANDALONE",
  infra: "INFRA",
  docs: "DOCS",
  unlinked: "UNLINKED",
  channel: "CHANNEL",
};

const DOCK_GROUP_ORDER = [
  { key: "standalone", label: "Standalone" },
  { key: "infra", label: "Infra & Config" },
  { key: "docs", label: "Docs & Skills" },
  { key: "unlinked", label: "Unlinked Code" },
];

function svgEl(tag, attrs = {}, parent = null) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== undefined && v !== null) el.setAttribute(k, String(v));
  }
  if (parent) parent.appendChild(el);
  return el;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function clipText(str, maxLen) {
  const s = String(str ?? "");
  return s.length > maxLen ? s.slice(0, maxLen - 1) + "…" : s;
}

function loadPayload() {
  const el = document.getElementById("codeatlas-data");
  if (!el) throw new Error("Missing embedded #codeatlas-data payload");
  return JSON.parse(el.textContent || "{}");
}

async function createOfflineElk() {
  const gzEl = document.getElementById("codeatlas-elk-worker-gz");
  if (!gzEl) throw new Error("Missing embedded #codeatlas-elk-worker-gz asset");
  const b64 = gzEl.textContent.trim();
  const binStr = atob(b64);
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);

  let workerText;
  if (typeof DecompressionStream !== "undefined") {
    const ds = new DecompressionStream("gzip");
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    workerText = await new Response(stream).text();
  } else {
    throw new Error("Browser does not support DecompressionStream('gzip')");
  }

  // Primary: true off-main-thread Blob Web Worker (works on http:// and modern file://)
  try {
    const blob = new Blob([workerText], { type: "application/javascript" });
    const url = URL.createObjectURL(blob);
    const worker = new Worker(url);
    return new ELK({
      algorithms: ["layered"],
      workerFactory: () => worker,
    });
  } catch (_workerErr) {
    // Resilient fallback for restricted embedded webviews / strict file:// sandboxes
    const mod = { exports: {} };
    const fn = new Function("module", "exports", workerText);
    fn(mod, mod.exports);
    const FakeWorker = mod.exports.Worker;
    if (typeof FakeWorker !== "function") {
      throw new Error("Unable to initialize ELK worker fallback");
    }
    return new ELK({
      algorithms: ["layered"],
      workerFactory: () => new FakeWorker(),
    });
  }
}

function buildRoundedOrthogonalPath(rawPts, radius = 8) {
  if (!rawPts || rawPts.length < 2) return "";
  // Deduplicate consecutive overlapping points
  const pts = [rawPts[0]];
  for (let i = 1; i < rawPts.length; i++) {
    const prev = pts[pts.length - 1];
    const cur = rawPts[i];
    if (Math.hypot(cur.x - prev.x, cur.y - prev.y) > 0.5) {
      pts.push(cur);
    }
  }
  if (pts.length < 2) return "";
  if (pts.length === 2) {
    return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)} L ${pts[1].x.toFixed(1)} ${pts[1].y.toFixed(1)}`;
  }

  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 1; i < pts.length - 1; i++) {
    const p0 = pts[i - 1];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const v1x = p0.x - p1.x;
    const v1y = p0.y - p1.y;
    const v2x = p2.x - p1.x;
    const v2y = p2.y - p1.y;
    const l1 = Math.hypot(v1x, v1y);
    const l2 = Math.hypot(v2x, v2y);
    const r = Math.min(radius, l1 * 0.45, l2 * 0.45);
    if (r < 1) {
      d += ` L ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
      continue;
    }
    const ax = p1.x + (v1x / l1) * r;
    const ay = p1.y + (v1y / l1) * r;
    const bx = p1.x + (v2x / l2) * r;
    const by = p1.y + (v2y / l2) * r;
    d += ` L ${ax.toFixed(1)} ${ay.toFixed(1)} Q ${p1.x.toFixed(1)} ${p1.y.toFixed(1)} ${bx.toFixed(1)} ${by.toFixed(1)}`;
  }
  const last = pts[pts.length - 1];
  d += ` L ${last.x.toFixed(1)} ${last.y.toFixed(1)}`;
  return d;
}

class PanZoom {
  constructor(svg, viewport) {
    this.svg = svg;
    this.viewport = viewport;
    this.tx = 0;
    this.ty = 0;
    this.scale = 1;
    this.bounds = { width: 800, height: 600 };
    this.pointers = new Map();
    this.panStart = null;
    this.pinchStart = null;
    this.didDrag = false;
    this._bind();
  }

  apply() {
    this.viewport.setAttribute(
      "transform",
      `translate(${this.tx.toFixed(2)}, ${this.ty.toFixed(2)}) scale(${this.scale.toFixed(4)})`
    );
  }

  fit(graphW, graphH, pad = 48) {
    this.bounds = { width: Math.max(graphW, 1), height: Math.max(graphH, 1) };
    const rect = this.svg.getBoundingClientRect();
    const vw = Math.max(rect.width, 200);
    const vh = Math.max(rect.height, 200);
    const scaleX = (vw - pad * 2) / this.bounds.width;
    const scaleY = (vh - pad * 2) / this.bounds.height;
    this.scale = Math.max(0.18, Math.min(1.25, Math.min(scaleX, scaleY)));
    this.tx = (vw - this.bounds.width * this.scale) / 2;
    this.ty = (vh - this.bounds.height * this.scale) / 2;
    this.apply();
  }

  centerOn(cx, cy, targetScale = null) {
    const rect = this.svg.getBoundingClientRect();
    const s = targetScale !== null ? targetScale : Math.max(this.scale, 0.92);
    this.scale = Math.max(0.18, Math.min(2.8, s));
    this.tx = rect.width / 2 - cx * this.scale;
    this.ty = rect.height / 2 - cy * this.scale;
    this.apply();
  }

  zoomAt(clientX, clientY, factor) {
    const rect = this.svg.getBoundingClientRect();
    const px = clientX - rect.left;
    const py = clientY - rect.top;
    const next = Math.max(0.15, Math.min(3.0, this.scale * factor));
    const ratio = next / this.scale;
    this.tx = px - (px - this.tx) * ratio;
    this.ty = py - (py - this.ty) * ratio;
    this.scale = next;
    this.apply();
  }

  _bind() {
    this.svg.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
        this.zoomAt(e.clientX, e.clientY, factor);
      },
      { passive: false }
    );

    this.svg.addEventListener("pointerdown", (e) => {
      if (e.button !== 0 && e.pointerType === "mouse") return;
      this.pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      this.didDrag = false;
      if (this.pointers.size === 1) {
        this.panStart = { x: e.clientX, y: e.clientY, tx: this.tx, ty: this.ty };
        this.svg.classList.add("panning");
      } else if (this.pointers.size === 2) {
        const pts = [...this.pointers.values()];
        const dist = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
        const mid = { x: (pts[0].x + pts[1].x) / 2, y: (pts[0].y + pts[1].y) / 2 };
        this.pinchStart = { dist: Math.max(dist, 1), scale: this.scale, mid, tx: this.tx, ty: this.ty };
        this.panStart = null;
      }
    });

    this.svg.addEventListener("pointermove", (e) => {
      if (!this.pointers.has(e.pointerId)) return;
      this.pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (this.pointers.size === 1 && this.panStart) {
        const dx = e.clientX - this.panStart.x;
        const dy = e.clientY - this.panStart.y;
        if (Math.hypot(dx, dy) > 4) this.didDrag = true;
        this.tx = this.panStart.tx + dx;
        this.ty = this.panStart.ty + dy;
        this.apply();
      } else if (this.pointers.size === 2 && this.pinchStart) {
        const pts = [...this.pointers.values()];
        const dist = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
        const mid = { x: (pts[0].x + pts[1].x) / 2, y: (pts[0].y + pts[1].y) / 2 };
        const rect = this.svg.getBoundingClientRect();
        const nextScale = Math.max(0.15, Math.min(3.0, this.pinchStart.scale * (dist / this.pinchStart.dist)));
        const ratio = nextScale / this.pinchStart.scale;
        const ox = this.pinchStart.mid.x - rect.left;
        const oy = this.pinchStart.mid.y - rect.top;
        this.tx = mid.x - rect.left - (ox - this.pinchStart.tx) * ratio;
        this.ty = mid.y - rect.top - (oy - this.pinchStart.ty) * ratio;
        this.scale = nextScale;
        this.didDrag = true;
        this.apply();
      }
    });

    const release = (e) => {
      this.pointers.delete(e.pointerId);
      if (this.pointers.size < 2) this.pinchStart = null;
      if (this.pointers.size === 0) {
        this.panStart = null;
        this.svg.classList.remove("panning");
      }
    };
    this.svg.addEventListener("pointerup", release);
    this.svg.addEventListener("pointercancel", release);
    this.svg.addEventListener("pointerleave", release);
  }
}

async function init() {
  const payload = loadPayload();

  // Fast lookup indexes
  const nodeById = new Map();
  const childrenBySub = new Map();
  const dockSubsystems = [];
  const mainSubsystems = [];
  const channelNodes = [];

  for (const n of payload.nodes || []) {
    nodeById.set(n.id, n);
    if (n.kind === "subsystem") {
      if (n.in_dock) dockSubsystems.push(n);
      else mainSubsystems.push(n);
    } else if (n.kind === "file" && n.parent) {
      if (!childrenBySub.has(n.parent)) childrenBySub.set(n.parent, []);
      childrenBySub.get(n.parent).push(n);
    } else if (n.kind === "data_channel") {
      channelNodes.push(n);
    }
  }

  // Fallback if every subsystem is in_dock (e.g. brand-new repo with 0 inter-subsystem edges)
  if (mainSubsystems.length === 0 && dockSubsystems.length > 0) {
    while (dockSubsystems.length > 0) {
      mainSubsystems.push(dockSubsystems.shift());
    }
  }

  const overviewEdges = payload.overview_edges || [];
  const transitiveCount = overviewEdges.filter((e) => e.layer === "backbone" && e.transitive).length;
  const detailEdgeCount = overviewEdges.filter((e) => e.layer === "detail").length;
  const channelEdgeCount = overviewEdges.filter((e) => e.layer === "channel").length;

  // Viewer State
  const state = {
    direction: "DOWN", // "DOWN" (TB) | "RIGHT" (LR)
    showTransitive: false,
    showCalls: false,
    showChannels: false,
    expandedSubs: new Set(),
    isolatedSubId: null, // Inspect internal files of a dock/standalone subsystem
    trailNodeId: null,
    trailDepth: 1,
    selectedId: null,
    hoveredId: null,
    theme: "dark",
  };

  // Auto-promote files on single-subsystem repos so user never sees 1 blank box
  if (payload.auto_promote_files && mainSubsystems.length === 1) {
    state.expandedSubs.add(mainSubsystems[0].id);
  }

  // DOM References
  const projMeta = document.getElementById("proj-meta");
  if (projMeta) {
    projMeta.textContent = `${payload.file_count}f · ${payload.scale_tier} · ${payload.persistence_mode}`;
  }
  const svg = document.getElementById("canvas-svg");
  const stageWrap = document.querySelector(".stage-wrap");
  const viewport = document.getElementById("svg-viewport");
  const edgesLayer = document.getElementById("svg-edges");
  const compoundsLayer = document.getElementById("svg-compounds");
  const nodesLayer = document.getElementById("svg-nodes");
  const loadingOverlay = document.getElementById("loading-overlay");
  const canvasBanner = document.getElementById("canvas-banner");
  const inspector = document.getElementById("inspector");
  const edgeTooltip = document.getElementById("edge-tooltip");
  const dockEl = document.getElementById("dock");
  const dockTitle = document.getElementById("dock-title");
  const dockBody = document.getElementById("dock-body");
  const dockBar = document.getElementById("dock-bar");
  const legendBtn = document.getElementById("legend-btn");
  const legendPop = document.getElementById("legend-popover");

  const btnTransitive = document.getElementById("btn-transitive");
  const btnCalls = document.getElementById("btn-calls");
  const btnChannels = document.getElementById("btn-channels");
  const btnDir = document.getElementById("btn-dir");
  const btnSubsystems = document.getElementById("btn-collapse");
  const btnFiles = document.getElementById("btn-expand");
  const btnFit = document.getElementById("btn-fit");
  const btnTheme = document.getElementById("btn-theme");

  if (btnTransitive) {
    btnTransitive.textContent = `Transitive (${transitiveCount})`;
    btnTransitive.disabled = transitiveCount === 0;
  }
  if (btnCalls) {
    const fileCallsCount = (payload.edges || []).filter((e) => e.layer === "detail").length;
    btnCalls.textContent = fileCallsCount > 0 ? `Calls (${detailEdgeCount || fileCallsCount})` : "Calls";
    btnCalls.disabled = fileCallsCount === 0;
  }
  if (btnChannels) {
    btnChannels.textContent = `Channels (${channelNodes.length})`;
    btnChannels.disabled = channelNodes.length === 0;
  }

  const panZoom = new PanZoom(svg, viewport);
  const layoutCache = new Map();
  let elk = null;
  let lastRendered = { nodeBoxes: new Map(), edges: [], edgeEls: new Map(), nodeEls: new Map(), compoundEls: new Map() };

  // Build adjacency for trail BFS (across all overview backbone edges including transitive)
  function getOverviewNeighbors(nodeId) {
    const out = new Set();
    for (const e of overviewEdges) {
      if (e.layer === "channel" && !state.showChannels) continue;
      if (e.layer === "detail" && !state.showCalls) continue;
      if (e.source === nodeId) out.add(e.target);
      if (e.target === nodeId) out.add(e.source);
    }
    return out;
  }

  function computeTrailNodeSet(seedId, depth) {
    const visited = new Set([seedId]);
    let frontier = new Set([seedId]);
    for (let d = 0; d < depth; d++) {
      const next = new Set();
      for (const cur of frontier) {
        for (const nbr of getOverviewNeighbors(cur)) {
          if (!visited.has(nbr)) {
            visited.add(nbr);
            next.add(nbr);
          }
        }
      }
      frontier = next;
    }
    return visited;
  }

  function buildVisibleModel() {
    const dir = state.direction;
    const inSide = dir === "DOWN" ? "NORTH" : "WEST";
    const outSide = dir === "DOWN" ? "SOUTH" : "EAST";

    // Mode 1: Inspecting internal files of a standalone/dock subsystem
    if (state.isolatedSubId) {
      const subNode = nodeById.get(state.isolatedSubId);
      const kids = childrenBySub.get(state.isolatedSubId) || [];
      const kidIds = new Set(kids.map((k) => k.id));
      const edges = [];
      const seen = new Map();

      for (const e of payload.edges || []) {
        if (!kidIds.has(e.source) || !kidIds.has(e.target)) continue;
        if (e.layer === "detail" && !state.showCalls) continue;
        const key = `${e.source}->${e.target}`;
        if (!seen.has(key)) {
          seen.set(key, {
            id: e.id,
            source: e.source,
            target: e.target,
            layer: e.layer,
            primary_kind: e.kind,
            weight: e.weight,
            reverse_weight: 0,
            bidirectional: false,
            in_cycle: false,
            transitive: false,
            kinds_breakdown: [[e.kind, e.weight]],
          });
        } else {
          const prev = seen.get(key);
          prev.weight += e.weight;
          prev.kinds_breakdown.push([e.kind, e.weight]);
        }
      }
      for (const v of seen.values()) edges.push(v);

      const elkChildren = kids.map((f) => ({
        id: f.id,
        width: 212,
        height: 60,
        layoutOptions: { "elk.portConstraints": "FIXED_SIDE" },
        ports: [
          { id: `${f.id}:in`, layoutOptions: { "elk.port.side": inSide } },
          { id: `${f.id}:out`, layoutOptions: { "elk.port.side": outSide } },
        ],
      }));

      const elkEdges = edges.map((e) => ({
        id: e.id,
        sources: [`${e.source}:out`],
        targets: [`${e.target}:in`],
      }));

      return {
        elkGraph: makeRootElkGraph(dir, elkChildren, elkEdges),
        visibleEdges: edges,
        hiddenTransitive: 0,
        compoundIds: new Set(),
        bannerLabel: `Internal view: ${subNode ? subNode.label : state.isolatedSubId} (${kids.length} files)`,
      };
    }

    // Mode 2: Main architectural canvas (overview + optional expanded subsystems + optional Trail filter)
    let activeSubs = [...mainSubsystems];
    let activeChannels = state.showChannels ? [...channelNodes] : [];

    if (state.trailNodeId) {
      const allowed = computeTrailNodeSet(state.trailNodeId, state.trailDepth);
      activeSubs = [...mainSubsystems, ...dockSubsystems].filter((s) => allowed.has(s.id));
      activeChannels = activeChannels.filter((c) => allowed.has(c.id));
    }

    const activeSubIds = new Set(activeSubs.map((s) => s.id));
    const activeChanIds = new Set(activeChannels.map((c) => c.id));
    const compoundIds = new Set();
    const elkChildren = [];

    for (const sub of activeSubs) {
      const kids = childrenBySub.get(sub.id) || [];
      if (state.expandedSubs.has(sub.id) && kids.length > 0) {
        compoundIds.add(sub.id);
        elkChildren.push({
          id: sub.id,
          layoutOptions: {
            "elk.padding": "[top=56,left=22,bottom=22,right=22]",
            "elk.nodeLabels.placement": "H_LEFT V_TOP INSIDE",
          },
          children: kids.map((f) => ({
            id: f.id,
            width: 204,
            height: 58,
            layoutOptions: { "elk.portConstraints": "FIXED_SIDE" },
            ports: [
              { id: `${f.id}:in`, layoutOptions: { "elk.port.side": inSide } },
              { id: `${f.id}:out`, layoutOptions: { "elk.port.side": outSide } },
            ],
          })),
        });
      } else {
        elkChildren.push({
          id: sub.id,
          width: 234,
          height: 80,
          layoutOptions: { "elk.portConstraints": "FIXED_SIDE" },
          ports: [
            { id: `${sub.id}:in`, layoutOptions: { "elk.port.side": inSide } },
            { id: `${sub.id}:out`, layoutOptions: { "elk.port.side": outSide } },
          ],
        });
      }
    }

    for (const ch of activeChannels) {
      elkChildren.push({
        id: ch.id,
        width: 196,
        height: 54,
        layoutOptions: { "elk.portConstraints": "FIXED_SIDE" },
        ports: [
          { id: `${ch.id}:in`, layoutOptions: { "elk.port.side": inSide } },
          { id: `${ch.id}:out`, layoutOptions: { "elk.port.side": outSide } },
        ],
      });
    }

    let visibleEdges = [];
    let hiddenTransitive = 0;

    if (compoundIds.size === 0) {
      // Pure Subsystem Overview: use Rust's exact 4-stage projection (`overview_edges`)!
      for (const e of overviewEdges) {
        const srcOk = activeSubIds.has(e.source) || activeChanIds.has(e.source);
        const dstOk = activeSubIds.has(e.target) || activeChanIds.has(e.target);
        if (!srcOk || !dstOk) continue;
        if (e.layer === "channel" && !state.showChannels) continue;
        if (e.layer === "detail" && !state.showCalls) continue;
        if (e.layer === "backbone" && e.transitive && !state.showTransitive && !state.trailNodeId) {
          hiddenTransitive++;
          continue;
        }
        visibleEdges.push(e);
      }
    } else {
      // Mixed / Expanded Files View: lift unexpanded endpoints to subsystem, keep expanded files exact
      const liftedMap = new Map();
      const mapEndpoint = (id) => {
        const n = nodeById.get(id);
        if (!n) return null;
        if (n.kind === "data_channel") return activeChanIds.has(id) ? id : null;
        if (n.kind === "file" && n.parent) {
          if (!activeSubIds.has(n.parent)) return null;
          return compoundIds.has(n.parent) ? n.id : n.parent;
        }
        return activeSubIds.has(id) ? id : null;
      };

      for (const e of payload.edges || []) {
        if (e.layer === "channel" && !state.showChannels) continue;
        if (e.layer === "detail" && !state.showCalls) continue;
        const src = mapEndpoint(e.source);
        const dst = mapEndpoint(e.target);
        if (!src || !dst || src === dst) continue;
        const key = `${src}->${dst}`;
        if (!liftedMap.has(key)) {
          liftedMap.set(key, {
            id: `le_${liftedMap.size}`,
            source: src,
            target: dst,
            layer: e.layer,
            primary_kind: e.kind,
            weight: e.weight,
            reverse_weight: 0,
            bidirectional: false,
            in_cycle: false,
            transitive: false,
            kinds_breakdown: [[e.kind, e.weight]],
          });
        } else {
          const prev = liftedMap.get(key);
          prev.weight += e.weight;
          const existing = prev.kinds_breakdown.find(([k]) => k === e.kind);
          if (existing) existing[1] += e.weight;
          else prev.kinds_breakdown.push([e.kind, e.weight]);
        }
      }
      visibleEdges = [...liftedMap.values()];
    }

    const elkEdges = visibleEdges.map((e) => ({
      id: e.id,
      sources: [compoundIds.has(e.source) ? e.source : `${e.source}:out`],
      targets: [compoundIds.has(e.target) ? e.target : `${e.target}:in`],
    }));

    return {
      elkGraph: makeRootElkGraph(dir, elkChildren, elkEdges),
      visibleEdges,
      hiddenTransitive,
      compoundIds,
      bannerLabel: null,
    };
  }

  function makeRootElkGraph(direction, children, edges) {
    const nodeCount = children.reduce((acc, c) => acc + 1 + (c.children ? c.children.length : 0), 0);
    return {
      id: "root",
      layoutOptions: {
        "elk.algorithm": "layered",
        "elk.direction": direction,
        "elk.edgeRouting": "ORTHOGONAL",
        "elk.hierarchyHandling": "INCLUDE_CHILDREN",
        "elk.layered.mergeHierarchyEdges": "true",
        "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX",
        "elk.layered.crossingMinimization.strategy": "LAYER_SWEEP",
        "elk.layered.thoroughness": nodeCount > 120 ? "4" : "7",
        "elk.spacing.nodeNode": "36",
        "elk.spacing.edgeNode": "26",
        "elk.spacing.edgeEdge": "14",
        "elk.layered.spacing.nodeNodeBetweenLayers": "66",
        "elk.layered.spacing.edgeNodeBetweenLayers": "28",
        "elk.layered.spacing.edgeEdgeBetweenLayers": "16",
      },
      children,
      edges,
    };
  }

  function cacheKeyForState() {
    return JSON.stringify({
      d: state.direction,
      t: state.showTransitive,
      c: state.showCalls,
      ch: state.showChannels,
      ex: [...state.expandedSubs].sort(),
      iso: state.isolatedSubId,
      tr: state.trailNodeId,
      td: state.trailDepth,
    });
  }

  function renderBanner(model) {
    canvasBanner.innerHTML = "";
    if (state.isolatedSubId) {
      const chip = document.createElement("div");
      chip.className = "banner-chip trail";
      chip.innerHTML = `<span>${escapeHtml(model.bannerLabel)}</span><button id="btn-exit-iso">Back to overview</button>`;
      canvasBanner.appendChild(chip);
      chip.querySelector("#btn-exit-iso").addEventListener("click", () => {
        state.isolatedSubId = null;
        state.selectedId = null;
        closeInspector();
        relayout();
      });
      return;
    }

    if (state.trailNodeId) {
      const target = nodeById.get(state.trailNodeId);
      const chip = document.createElement("div");
      chip.className = "banner-chip trail";
      chip.innerHTML = `
        <span>Trail (${state.trailDepth}-hop): <strong>${escapeHtml(target ? target.label : state.trailNodeId)}</strong></span>
        <button id="btn-hop-1">${state.trailDepth === 1 ? "● 1-hop" : "1-hop"}</button>
        <button id="btn-hop-2">${state.trailDepth === 2 ? "● 2-hop" : "2-hop"}</button>
        <button id="btn-exit-trail">Exit Trail</button>
      `;
      canvasBanner.appendChild(chip);
      chip.querySelector("#btn-hop-1").addEventListener("click", () => {
        state.trailDepth = 1;
        relayout();
      });
      chip.querySelector("#btn-hop-2").addEventListener("click", () => {
        state.trailDepth = 2;
        relayout();
      });
      chip.querySelector("#btn-exit-trail").addEventListener("click", () => {
        state.trailNodeId = null;
        relayout();
      });
      return;
    }

    if (model.hiddenTransitive > 0) {
      const chip = document.createElement("div");
      chip.className = "banner-chip";
      chip.innerHTML = `<span>Clean backbone · ${model.hiddenTransitive} transitive shortcut${model.hiddenTransitive === 1 ? "" : "s"} folded</span>`;
      canvasBanner.appendChild(chip);
    }
  }

  function renderSvgGraph(layouted, model) {
    edgesLayer.innerHTML = "";
    compoundsLayer.innerHTML = "";
    nodesLayer.innerHTML = "";

    const edgeById = new Map(model.visibleEdges.map((e) => [e.id, e]));
    const origins = new Map([["root", { x: 0, y: 0 }]]);
    const nodeBoxes = new Map();
    const edgeEls = new Map();
    const nodeEls = new Map();
    const compoundEls = new Map();

    // 1. Walk layout tree to record absolute coordinates for every container & leaf node
    function collectPositions(container, ox, oy) {
      for (const child of container.children || []) {
        const ax = ox + (child.x || 0);
        const ay = oy + (child.y || 0);
        const w = child.width || 180;
        const h = child.height || 64;
        origins.set(child.id, { x: ax, y: ay });
        nodeBoxes.set(child.id, { x: ax, y: ay, w, h, cx: ax + w / 2, cy: ay + h / 2 });
        if (child.children && child.children.length > 0) {
          collectPositions(child, ax, ay);
        }
      }
    }
    collectPositions(layouted, 0, 0);

    // 2. Render compound containers (background behind edges, crisp header bar above edges in nodesLayer)
    function renderCompounds(container) {
      for (const child of container.children || []) {
        if (child.children && child.children.length > 0) {
          const box = nodeBoxes.get(child.id);
          const meta = nodeById.get(child.id);
          const g = svgEl("g", { class: "elk-compound", "data-id": child.id }, compoundsLayer);
          svgEl(
            "rect",
            { class: "compound-bg", x: box.x, y: box.y, width: box.w, height: box.h, rx: 12 },
            g
          );

          const hdr = svgEl("g", { class: "elk-compound-hdr", "data-id": child.id }, nodesLayer);
          const hdrW = Math.min(box.w - 16, Math.max(210, ((meta ? meta.label.length : 12) * 7.8) + 64));
          svgEl(
            "rect",
            { class: "compound-header-bar", x: box.x + 8, y: box.y + 8, width: hdrW, height: 36, rx: 8 },
            hdr
          );
          const roleColor = ROLE_COLORS[(meta && meta.role) || "core"] || ROLE_COLORS.core;
          svgEl(
            "rect",
            { x: box.x + 14, y: box.y + 15, width: 4, height: 22, rx: 2, fill: roleColor },
            hdr
          );
          const titleEl = svgEl("text", { class: "compound-title", x: box.x + 25, y: box.y + 26 }, hdr);
          titleEl.textContent = clipText(meta ? meta.label : child.id, 38);
          titleEl.addEventListener("click", (ev) => {
            ev.stopPropagation();
            selectNode(child.id);
          });

          const metaTxt = svgEl("text", { class: "compound-meta", x: box.x + 25, y: box.y + 39 }, hdr);
          metaTxt.textContent = `${child.children.length} files · double-click to collapse`;

          // Collapse button in top-right of compound container
          const btnX = box.x + box.w - 30;
          const btnY = box.y + 12;
          const cBtn = svgEl("rect", { class: "node-expand-btn", x: btnX, y: btnY, width: 20, height: 20, rx: 5 }, hdr);
          const cTxt = svgEl("text", { class: "node-expand-txt", x: btnX + 6.5, y: btnY + 14.5 }, hdr);
          cTxt.textContent = "−";
          cBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            state.expandedSubs.delete(child.id);
            relayout();
          });

          compoundEls.set(child.id, g);
          renderCompounds(child);
        }
      }
    }
    renderCompounds(layouted);

    // 3. Collect & render all routed ELK edges (translating by origins[edge.container || 'root'])
    function renderEdgesFromContainer(container) {
      for (const e of container.edges || []) {
        const meta = edgeById.get(e.id);
        if (!meta) continue;
        const containerId = e.container || container.id || "root";
        const orig = origins.get(containerId) || { x: 0, y: 0 };

        const g = svgEl("g", { class: "elk-edge-group", "data-id": e.id }, edgesLayer);
        const strokeWidth = Math.min(3.6, 1.45 + Math.log2(1 + (meta.weight || 1)) * 0.55);

        let extraClass = "";
        let markerEnd = "url(#arrow-default)";
        let markerStart = null;
        if (meta.in_cycle || meta.bidirectional) {
          extraClass = "kind-cycle";
          markerEnd = "url(#arrow-cycle)";
          if (meta.bidirectional) markerStart = "url(#arrow-cycle-start)";
        } else if (meta.layer === "channel") {
          extraClass = "kind-channel";
          markerEnd = "url(#arrow-channel)";
        } else if (meta.layer === "detail") {
          extraClass = "kind-detail";
          markerEnd = "url(#arrow-default)";
        } else if (meta.transitive) {
          extraClass = "kind-transitive";
          markerEnd = "url(#arrow-transitive)";
        }

        for (const sec of e.sections || []) {
          const pts = [];
          if (sec.startPoint) pts.push({ x: sec.startPoint.x + orig.x, y: sec.startPoint.y + orig.y });
          for (const bp of sec.bendPoints || []) {
            pts.push({ x: bp.x + orig.x, y: bp.y + orig.y });
          }
          if (sec.endPoint) pts.push({ x: sec.endPoint.x + orig.x, y: sec.endPoint.y + orig.y });
          const d = buildRoundedOrthogonalPath(pts, 8);
          if (!d) continue;

          svgEl(
            "path",
            {
              class: `elk-edge-path ${extraClass}`.trim(),
              d,
              "stroke-width": strokeWidth.toFixed(2),
              "marker-end": markerEnd,
              "marker-start": markerStart,
            },
            g
          );
          const hit = svgEl("path", { class: "elk-edge-hit", d }, g);
          hit.addEventListener("pointerenter", (ev) => showEdgeTooltip(ev, meta));
          hit.addEventListener("pointermove", (ev) => moveEdgeTooltip(ev));
          hit.addEventListener("pointerleave", hideEdgeTooltip);
        }

        // Render ELK orthogonal trunk junction dots
        for (const jp of e.junctionPoints || []) {
          svgEl(
            "circle",
            {
              class: "elk-junction",
              cx: (jp.x + orig.x).toFixed(1),
              cy: (jp.y + orig.y).toFixed(1),
              r: "3.2",
            },
            g
          );
        }

        edgeEls.set(e.id, { el: g, meta });
      }
      for (const child of container.children || []) {
        if (child.edges && child.edges.length > 0) {
          renderEdgesFromContainer(child);
        }
      }
    }
    renderEdgesFromContainer(layouted);

    // 4. Render crisp Card Nodes (leaf subsystems, files, cross-subsystem channels)
    function renderLeafCards(container) {
      for (const child of container.children || []) {
        if (child.children && child.children.length > 0) {
          renderLeafCards(child);
          continue;
        }
        const box = nodeBoxes.get(child.id);
        const meta = nodeById.get(child.id);
        if (!box || !meta) continue;

        const g = svgEl("g", { class: "elk-node", "data-id": meta.id }, nodesLayer);
        const roleColor = ROLE_COLORS[meta.role] || ROLE_COLORS.core;
        const isSub = meta.kind === "subsystem";
        const isChan = meta.kind === "data_channel";

        // Card container
        svgEl(
          "rect",
          {
            class: "node-card-bg",
            x: box.x,
            y: box.y,
            width: box.w,
            height: box.h,
            rx: isChan ? 18 : 10,
          },
          g
        );

        // Left role accent bar
        svgEl(
          "rect",
          {
            x: box.x + 1,
            y: box.y + 8,
            width: 4,
            height: box.h - 16,
            rx: 2,
            fill: roleColor,
          },
          g
        );

        if (isSub) {
          // Row 1: Role badge + file count + expand button
          const roleTxt = svgEl(
            "text",
            { class: "node-role-pill", x: box.x + 14, y: box.y + 18, fill: roleColor },
            g
          );
          roleTxt.textContent = ROLE_LABELS[meta.role] || meta.role.toUpperCase();

          const countStr = `${meta.file_count}f`;
          const pillW = Math.max(28, countStr.length * 7 + 12);
          const hasKids = (childrenBySub.get(meta.id) || []).length > 0;
          const countX = box.x + box.w - pillW - (hasKids ? 30 : 10);
          svgEl(
            "rect",
            { class: "node-count-pill", x: countX, y: box.y + 8, width: pillW, height: 17, rx: 8.5 },
            g
          );
          const cTxt = svgEl(
            "text",
            {
              class: "node-count-text",
              x: countX + pillW / 2,
              y: box.y + 20,
              "text-anchor": "middle",
            },
            g
          );
          cTxt.textContent = countStr;

          if (hasKids) {
            const exX = box.x + box.w - 25;
            const exY = box.y + 7;
            const exBtn = svgEl(
              "rect",
              { class: "node-expand-btn", x: exX, y: exY, width: 18, height: 18, rx: 5 },
              g
            );
            const exTxt = svgEl(
              "text",
              { class: "node-expand-txt", x: exX + 5.5, y: exY + 13.5 },
              g
            );
            exTxt.textContent = "+";
            exBtn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              state.expandedSubs.add(meta.id);
              relayout();
            });
          }

          // Row 2: Title
          const title = svgEl("text", { class: "node-title", x: box.x + 14, y: box.y + 39 }, g);
          title.textContent = clipText(meta.label, 27);

          // Row 3: Deterministic subtitle
          const sub = svgEl("text", { class: "node-subtitle", x: box.x + 14, y: box.y + 55 }, g);
          sub.textContent = clipText(meta.subtitle || "", 34);

          // Row 4: Connectivity footer micro-bar
          const footer = svgEl("text", { class: "node-footer", x: box.x + 14, y: box.y + 70 }, g);
          const footerParts = [`↓${meta.in_degree}  ↑${meta.out_degree}`];
          if (meta.internal_edges > 0) footerParts.push(`int:${meta.internal_edges}`);
          footer.textContent = footerParts.join("  ·  ");

          if (meta.stale) {
            svgEl("circle", { class: "node-stale-dot", cx: box.x + box.w - 14, cy: box.y + box.h - 12, r: 4 }, g);
          }
        } else {
          // File or DataChannel card
          const roleTxt = svgEl(
            "text",
            { class: "node-role-pill", x: box.x + 14, y: box.y + 16, fill: roleColor },
            g
          );
          roleTxt.textContent = isChan ? "CHANNEL" : (meta.language || "FILE").toUpperCase();

          const title = svgEl("text", { class: "node-title", x: box.x + 14, y: box.y + 35 }, g);
          title.textContent = clipText(meta.label, 24);

          const sub = svgEl("text", { class: "node-subtitle", x: box.x + 14, y: box.y + 49 }, g);
          sub.textContent = clipText(meta.subtitle || "", 30);
        }

        // Interaction handlers (Focus+Context + Inspector + Double-click expand)
        g.addEventListener("pointerenter", () => {
          state.hoveredId = meta.id;
          applyFocusHighlight();
        });
        g.addEventListener("pointerleave", () => {
          if (state.hoveredId === meta.id) {
            state.hoveredId = null;
            applyFocusHighlight();
          }
        });
        g.addEventListener("click", (ev) => {
          if (panZoom.didDrag) return;
          ev.stopPropagation();
          selectNode(meta.id);
        });
        if (isSub && (childrenBySub.get(meta.id) || []).length > 0) {
          g.addEventListener("dblclick", (ev) => {
            ev.stopPropagation();
            if (state.expandedSubs.has(meta.id)) state.expandedSubs.delete(meta.id);
            else state.expandedSubs.add(meta.id);
            relayout();
          });
        }

        nodeEls.set(meta.id, g);
      }
    }
    renderLeafCards(layouted);

    lastRendered = {
      nodeBoxes,
      edges: model.visibleEdges,
      edgeEls,
      nodeEls,
      compoundEls,
    };

    applyFocusHighlight();
  }

  function applyFocusHighlight() {
    const activeId = state.hoveredId || state.selectedId;
    const { edgeEls, nodeEls, compoundEls } = lastRendered;

    // Reset all classes first
    for (const g of nodeEls.values()) {
      g.classList.remove("dimmed", "selected", "hl-upstream", "hl-downstream", "hl-cycle");
    }
    for (const g of compoundEls.values()) {
      g.classList.remove("dimmed");
    }
    for (const { el, meta } of edgeEls.values()) {
      el.classList.remove("dimmed", "hl-in", "hl-out", "hl-cycle");
      const paths = el.querySelectorAll(".elk-edge-path");
      for (const p of paths) {
        if (meta.in_cycle || meta.bidirectional) p.setAttribute("marker-end", "url(#arrow-cycle)");
        else if (meta.layer === "channel") p.setAttribute("marker-end", "url(#arrow-channel)");
        else if (meta.transitive) p.setAttribute("marker-end", "url(#arrow-transitive)");
        else p.setAttribute("marker-end", "url(#arrow-default)");
      }
    }

    if (state.selectedId && nodeEls.has(state.selectedId)) {
      nodeEls.get(state.selectedId).classList.add("selected");
    }

    if (!activeId || !nodeEls.has(activeId)) return;

    const litNodes = new Set([activeId]);
    const upstreamNodes = new Set();
    const downstreamNodes = new Set();
    const cycleNodes = new Set();

    for (const { el, meta } of edgeEls.values()) {
      const touchesSrc = meta.source === activeId;
      const touchesDst = meta.target === activeId;
      if (!touchesSrc && !touchesDst) {
        el.classList.add("dimmed");
        continue;
      }
      const other = touchesSrc ? meta.target : meta.source;
      litNodes.add(other);
      const paths = el.querySelectorAll(".elk-edge-path");
      if (meta.bidirectional || meta.in_cycle) {
        el.classList.add("hl-cycle");
        cycleNodes.add(other);
        for (const p of paths) p.setAttribute("marker-end", "url(#arrow-cycle)");
      } else if (touchesSrc) {
        el.classList.add("hl-out");
        downstreamNodes.add(other);
        for (const p of paths) p.setAttribute("marker-end", "url(#arrow-out)");
      } else {
        el.classList.add("hl-in");
        upstreamNodes.add(other);
        for (const p of paths) p.setAttribute("marker-end", "url(#arrow-in)");
      }
    }

    for (const [nid, g] of nodeEls.entries()) {
      if (!litNodes.has(nid)) {
        g.classList.add("dimmed");
      } else if (nid !== activeId) {
        if (cycleNodes.has(nid)) g.classList.add("hl-cycle");
        else if (upstreamNodes.has(nid)) g.classList.add("hl-upstream");
        else if (downstreamNodes.has(nid)) g.classList.add("hl-downstream");
      }
    }

    for (const [cid, g] of compoundEls.entries()) {
      const kids = childrenBySub.get(cid) || [];
      const anyLit = cid === activeId || kids.some((k) => litNodes.has(k.id));
      if (!anyLit) g.classList.add("dimmed");
    }
  }

  function showEdgeTooltip(ev, meta) {
    const src = nodeById.get(meta.source);
    const dst = nodeById.get(meta.target);
    const arrow = meta.bidirectional ? "⇄" : "→";
    const breakdown = (meta.kinds_breakdown || [])
      .map(([k, w]) => `${k} (${w})`)
      .join(" · ");
    const flags = [];
    if (meta.transitive) flags.push("transitive shortcut");
    if (meta.bidirectional) flags.push(`mutual ${meta.weight} / ${meta.reverse_weight}`);
    else if (meta.in_cycle) flags.push("cycle");
    edgeTooltip.innerHTML = `
      <div class="tt-route">${escapeHtml(src ? src.label : meta.source)} ${arrow} ${escapeHtml(dst ? dst.label : meta.target)}</div>
      <div class="tt-detail">${escapeHtml(breakdown || `${meta.primary_kind} (${meta.weight})`)}${flags.length ? " · " + escapeHtml(flags.join(" · ")) : ""}</div>
    `;
    edgeTooltip.style.display = "block";
    moveEdgeTooltip(ev);
  }

  function moveEdgeTooltip(ev) {
    const x = Math.min(window.innerWidth - 310, ev.clientX + 14);
    const y = Math.min(window.innerHeight - 72, ev.clientY + 14);
    edgeTooltip.style.left = `${Math.max(8, x)}px`;
    edgeTooltip.style.top = `${Math.max(8, y)}px`;
  }

  function hideEdgeTooltip() {
    edgeTooltip.style.display = "none";
  }

  function renderDock() {
    if (dockSubsystems.length === 0) {
      dockEl.classList.remove("has-items");
      return;
    }
    dockEl.classList.add("has-items");
    dockTitle.textContent = `Standalone, Config & Docs (${dockSubsystems.length})`;
    dockBody.innerHTML = "";

    for (const grp of DOCK_GROUP_ORDER) {
      const items = dockSubsystems.filter((n) => n.role === grp.key);
      if (items.length === 0) continue;
      const gWrap = document.createElement("div");
      gWrap.className = "dock-group";
      const lbl = document.createElement("span");
      lbl.className = "dock-group-label";
      lbl.textContent = `${grp.label}:`;
      gWrap.appendChild(lbl);

      for (const item of items) {
        const chip = document.createElement("button");
        chip.className = "dock-chip" + (state.selectedId === item.id ? " selected" : "");
        chip.dataset.id = item.id;
        const dotColor = ROLE_COLORS[item.role] || ROLE_COLORS.infra;
        const metaPart =
          item.internal_edges > 0
            ? `${item.file_count}f · int:${item.internal_edges}`
            : `${item.file_count}f`;
        chip.innerHTML = `<span class="leg-dot" style="background:${dotColor}"></span><span>${escapeHtml(item.label)}</span><span class="dock-chip-meta">${escapeHtml(metaPart)}</span>`;
        chip.addEventListener("click", () => selectNode(item.id));
        gWrap.appendChild(chip);
      }
      dockBody.appendChild(gWrap);
    }
  }

  function selectNode(id) {
    const n = nodeById.get(id);
    if (!n) return;
    state.selectedId = id;
    applyFocusHighlight();
    renderDock();
    renderInspector(n);
    // On desktop, gently pan left if the selected card would sit under the 340px right inspector
    if (window.innerWidth > 760) {
      const box = lastRendered.nodeBoxes.get(id);
      if (box) {
        const rect = svg.getBoundingClientRect();
        const rightEdgePx = panZoom.tx + (box.x + box.w) * panZoom.scale;
        const safeRight = rect.width - 372;
        if (rightEdgePx > safeRight) {
          panZoom.tx -= rightEdgePx - safeRight;
          panZoom.apply();
        }
      }
    }
  }

  function closeInspector() {
    state.selectedId = null;
    inspector.classList.remove("open");
    stageWrap?.classList.remove("inspector-open");
    applyFocusHighlight();
    renderDock();
  }

  function renderInspector(n) {
    const roleColor = ROLE_COLORS[n.role] || ROLE_COLORS.core;
    const isSub = n.kind === "subsystem";
    const kids = isSub ? childrenBySub.get(n.id) || [] : [];

    // Gather ALL direct neighbors (including hidden transitive shortcuts!)
    const incoming = [];
    const outgoing = [];
    if (isSub || n.kind === "data_channel") {
      for (const e of overviewEdges) {
        if (e.source === n.id) {
          outgoing.push({ otherId: e.target, edge: e });
          if (e.bidirectional) incoming.push({ otherId: e.target, edge: e });
        } else if (e.target === n.id) {
          incoming.push({ otherId: e.source, edge: e });
          if (e.bidirectional) outgoing.push({ otherId: e.source, edge: e });
        }
      }
    } else {
      for (const e of payload.edges || []) {
        if (e.source === n.id) outgoing.push({ otherId: e.target, edge: e });
        else if (e.target === n.id) incoming.push({ otherId: e.source, edge: e });
      }
    }

    let html = `
      <div class="ins-head">
        <div>
          <div class="ins-title">${escapeHtml(n.label)}</div>
          <div class="ins-path">${escapeHtml(n.path)}</div>
        </div>
        <button class="ins-close" id="ins-close-btn" title="Close">×</button>
      </div>
      <div style="margin-top:8px;">
        <span class="tag role-tag" style="border-color:${roleColor};color:${roleColor};">${escapeHtml(ROLE_LABELS[n.role] || n.role)}</span>
        <span class="tag">${escapeHtml(n.kind)}</span>
        ${n.language ? `<span class="tag">${escapeHtml(n.language)}</span>` : ""}
        ${n.stale ? `<span class="tag stale">STALE</span>` : ""}
      </div>
      <div class="ins-status-box">${escapeHtml(n.connectivity_note || "Architectural component")}</div>
      <div class="ins-actions">
    `;

    if (isSub && !n.in_dock && kids.length > 0) {
      const exp = state.expandedSubs.has(n.id);
      html += `<button class="btn standalone-btn" id="ins-toggle-expand">${exp ? "Collapse files" : `Expand ${kids.length} files`}</button>`;
    }
    if (isSub && n.in_dock && kids.length > 0) {
      html += `<button class="btn standalone-btn" id="ins-view-internal">Inspect ${kids.length} internal file(s)</button>`;
    }
    if (isSub && !n.in_dock && (incoming.length > 0 || outgoing.length > 0)) {
      const inTrail = state.trailNodeId === n.id;
      html += `<button class="btn standalone-btn" id="ins-trail-btn">${inTrail ? "Exit Trail" : "Isolate Trail (1-hop)"}</button>`;
    }
    html += `</div>`;

    if (n.annotation) {
      html += `<div class="ins-section"><h4>Semantic Note</h4><div class="ins-note">${escapeHtml(n.annotation)}</div></div>`;
    }
    if (n.tags && n.tags.length) {
      html += `<div class="ins-section"><h4>Tags</h4><div>${n.tags.map((t) => `<span class="tag">#${escapeHtml(t)}</span>`).join("")}</div></div>`;
    }
    if (n.invariants && n.invariants.length) {
      html += `<div class="ins-section"><h4>Invariants</h4><ul class="sym-list">${n.invariants.map((i) => `<li>${escapeHtml(i)}</li>`).join("")}</ul></div>`;
    }

    const renderRelList = (title, items, dirClass, arrowChar) => {
      if (!items.length) return "";
      let s = `<div class="ins-section"><h4>${title} (${items.length})</h4>`;
      for (const { otherId, edge } of items.slice(0, 18)) {
        const other = nodeById.get(otherId);
        const label = other ? other.label : otherId;
        const kindTag = edge.transitive
          ? "transitive"
          : edge.bidirectional
          ? "mutual"
          : edge.primary_kind || edge.kind;
        s += `<div class="edge-row" data-jump="${escapeHtml(otherId)}">
          <span><span class="edge-dir ${edge.bidirectional ? "cyc" : dirClass}">${edge.bidirectional ? "⇄" : arrowChar}</span> ${escapeHtml(label)}</span>
          <span class="edge-meta">${escapeHtml(kindTag)} (${edge.weight || 1})</span>
        </div>`;
      }
      s += `</div>`;
      return s;
    };

    html += renderRelList("Used by (Upstream)", incoming, "in", "←");
    html += renderRelList("Depends on (Downstream)", outgoing, "out", "→");

    if (isSub && kids.length > 0) {
      html += `<div class="ins-section"><h4>Files (${kids.length})</h4>`;
      for (const f of kids.slice(0, 20)) {
        html += `<div class="edge-row" data-jump="${escapeHtml(f.id)}">
          <span>${escapeHtml(f.label)}</span>
          <span class="edge-meta">${escapeHtml(f.language)}</span>
        </div>`;
      }
      html += `</div>`;
    }

    if (n.symbols && n.symbols.length) {
      html += `<div class="ins-section"><h4>Symbols (${n.symbols.length})</h4><ul class="sym-list">${n.symbols.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ul></div>`;
    }

    inspector.innerHTML = html;
    inspector.classList.add("open");
    stageWrap?.classList.add("inspector-open");

    inspector.querySelector("#ins-close-btn")?.addEventListener("click", closeInspector);
    inspector.querySelector("#ins-toggle-expand")?.addEventListener("click", () => {
      if (state.expandedSubs.has(n.id)) state.expandedSubs.delete(n.id);
      else state.expandedSubs.add(n.id);
      relayout();
      renderInspector(n);
    });
    inspector.querySelector("#ins-view-internal")?.addEventListener("click", () => {
      state.isolatedSubId = n.id;
      state.trailNodeId = null;
      relayout();
    });
    inspector.querySelector("#ins-trail-btn")?.addEventListener("click", () => {
      state.trailNodeId = state.trailNodeId === n.id ? null : n.id;
      state.trailDepth = 1;
      relayout();
      renderInspector(n);
    });
    for (const row of inspector.querySelectorAll(".edge-row[data-jump]")) {
      row.addEventListener("click", () => {
        const targetId = row.dataset.jump;
        jumpToNode(targetId);
      });
    }
  }

  function jumpToNode(id) {
    const n = nodeById.get(id);
    if (!n) return;
    if (n.kind === "file" && n.parent && !state.isolatedSubId) {
      const parent = nodeById.get(n.parent);
      if (parent && parent.in_dock) {
        state.isolatedSubId = parent.id;
        relayout().then(() => {
          selectNode(id);
          const box = lastRendered.nodeBoxes.get(id);
          if (box) panZoom.centerOn(box.cx, box.cy, 1.0);
        });
        return;
      }
      if (!state.expandedSubs.has(n.parent)) {
        state.expandedSubs.add(n.parent);
        relayout().then(() => {
          selectNode(id);
          const box = lastRendered.nodeBoxes.get(id);
          if (box) panZoom.centerOn(box.cx, box.cy, 1.0);
        });
        return;
      }
    }
    selectNode(id);
    const box = lastRendered.nodeBoxes.get(id);
    if (box) panZoom.centerOn(box.cx, box.cy, Math.max(panZoom.scale, 0.95));
  }

  function syncToolbarState() {
    btnTransitive?.classList.toggle("active", state.showTransitive);
    btnCalls?.classList.toggle("active", state.showCalls);
    btnChannels?.classList.toggle("active", state.showChannels);
    if (btnDir) btnDir.textContent = state.direction === "DOWN" ? "Flow: TB ↕" : "Flow: LR ↔";
    const allExpanded = mainSubsystems.length > 0 && mainSubsystems.every((s) => state.expandedSubs.has(s.id));
    btnSubsystems?.classList.toggle("active", state.expandedSubs.size === 0 && !state.isolatedSubId);
    btnFiles?.classList.toggle("active", allExpanded && !state.isolatedSubId);
    if (btnTheme) btnTheme.textContent = state.theme === "dark" ? "Light" : "Dark";
  }

  async function relayout(fitAfter = true) {
    syncToolbarState();
    const model = buildVisibleModel();
    renderBanner(model);
    renderDock();

    const key = cacheKeyForState();
    let layouted = layoutCache.get(key);
    if (!layouted) {
      loadingOverlay.classList.remove("hidden");
      try {
        const t0 = performance.now();
        layouted = await elk.layout(model.elkGraph);
        window.__codeatlasLastLayoutMs = Math.round((performance.now() - t0) * 10) / 10;
        layoutCache.set(key, layouted);
      } finally {
        loadingOverlay.classList.add("hidden");
      }
    }

    renderSvgGraph(layouted, model);
    if (fitAfter) {
      panZoom.fit(layouted.width || 800, layouted.height || 500, 56);
    }
  }

  // Toolbar bindings
  btnTransitive?.addEventListener("click", () => {
    state.showTransitive = !state.showTransitive;
    relayout();
  });
  btnCalls?.addEventListener("click", () => {
    state.showCalls = !state.showCalls;
    relayout();
  });
  btnChannels?.addEventListener("click", () => {
    state.showChannels = !state.showChannels;
    relayout();
  });
  btnDir?.addEventListener("click", () => {
    state.direction = state.direction === "DOWN" ? "RIGHT" : "DOWN";
    relayout();
  });
  btnSubsystems?.addEventListener("click", () => {
    state.isolatedSubId = null;
    state.expandedSubs.clear();
    relayout();
  });
  btnFiles?.addEventListener("click", () => {
    state.isolatedSubId = null;
    for (const s of mainSubsystems) state.expandedSubs.add(s.id);
    relayout();
  });
  btnFit?.addEventListener("click", () => {
    panZoom.fit(panZoom.bounds.width, panZoom.bounds.height, 56);
  });
  btnTheme?.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    syncToolbarState();
  });

  svg.addEventListener("click", () => {
    if (panZoom.didDrag) return;
    closeInspector();
  });

  dockBar?.addEventListener("click", () => {
    dockEl.classList.toggle("collapsed");
  });

  legendBtn?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    legendPop.classList.toggle("open");
  });
  document.addEventListener("click", (ev) => {
    if (legendPop.classList.contains("open") && !legendPop.contains(ev.target) && ev.target !== legendBtn) {
      legendPop.classList.remove("open");
    }
  });

  // Search box (`Ctrl+K` / `/`)
  const searchInput = document.getElementById("search-input");
  const searchResults = document.getElementById("search-results");
  searchInput?.addEventListener("input", () => {
    const q = searchInput.value.trim().toLowerCase();
    if (!q) {
      searchResults.style.display = "none";
      return;
    }
    const matches = (payload.nodes || [])
      .filter((n) => {
        const hay = `${n.label} ${n.path} ${n.annotation || ""} ${(n.tags || []).join(" ")} ${(n.symbols || []).join(" ")}`.toLowerCase();
        return hay.includes(q);
      })
      .slice(0, 12);
    if (!matches.length) {
      searchResults.innerHTML = `<div class="sr-item"><span class="sr-sub">No matching nodes</span></div>`;
    } else {
      searchResults.innerHTML = matches
        .map(
          (m) => `<div class="sr-item" data-id="${escapeHtml(m.id)}">
            <div class="sr-main">
              <div class="sr-title">${escapeHtml(m.label)}</div>
              <div class="sr-sub">${escapeHtml(m.path)}</div>
            </div>
            <span class="sr-badge">${escapeHtml(ROLE_LABELS[m.role] || m.kind)}</span>
          </div>`
        )
        .join("");
      for (const el of searchResults.querySelectorAll(".sr-item[data-id]")) {
        el.addEventListener("click", () => {
          searchResults.style.display = "none";
          searchInput.value = "";
          jumpToNode(el.dataset.id);
        });
      }
    }
    searchResults.style.display = "block";
  });

  window.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      searchInput?.focus();
    } else if (e.key === "Escape") {
      searchResults.style.display = "none";
      legendPop.classList.remove("open");
      if (state.trailNodeId) {
        state.trailNodeId = null;
        relayout();
      } else {
        closeInspector();
      }
    }
  });

  window.addEventListener("resize", () => {
    panZoom.fit(panZoom.bounds.width, panZoom.bounds.height, 56);
  });

  // Auto-collapse dock on narrow mobile screens so diagram canvas gets full height
  if (window.innerWidth <= 760) {
    dockEl.classList.add("collapsed");
  }

  // Boot offline ELK Blob Worker and render initial clean architecture map!
  loadingOverlay.classList.remove("hidden");
  try {
    elk = await createOfflineElk();
    await relayout(true);
    window.__codeatlasReady = true;
  } catch (err) {
    loadingOverlay.innerHTML = `<span style="color:#fb7185">Layout error: ${escapeHtml(err.message || err)}</span>`;
    console.error("CodeAtlas ELK init failed:", err);
  }
}

document.addEventListener("DOMContentLoaded", init);
