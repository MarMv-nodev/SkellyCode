import cytoscape from "cytoscape";
import dagre from "cytoscape-dagre";

cytoscape.use(dagre);

function loadData() {
  const el = document.getElementById("codeatlas-data");
  if (!el) return null;
  return JSON.parse(el.textContent || "{}");
}

function init() {
  const data = loadData();
  if (!data || !Array.isArray(data.nodes)) return;

  const nodeMap = new Map();
  const childrenByParent = new Map();
  for (const n of data.nodes) {
    nodeMap.set(n.id, n);
    if (n.parent) {
      if (!childrenByParent.has(n.parent)) childrenByParent.set(n.parent, []);
      childrenByParent.get(n.parent).push(n);
    }
  }

  document.getElementById("proj-title").textContent = data.root_name || data.project_id;
  document.getElementById("proj-meta").textContent =
    `${data.file_count}f · ${data.scale_tier} · ${data.persistence_mode}`;

  // Collapsed by default: start with subsystems & channels; auto-expand small Micro repos (< 35 files)
  const expanded = new Set();
  if (data.file_count <= 35) {
    for (const n of data.nodes) {
      if (n.kind === "subsystem") expanded.add(n.id);
    }
  }
  let edgeFilter = "all";

  const cy = cytoscape({
    container: document.getElementById("cy"),
    elements: [],
    minZoom: 0.15,
    maxZoom: 3.5,
    style: [
      {
        selector: "node",
        style: {
          label: "data(label)",
          color: "#e6edf3",
          "font-size": 11,
          "text-valign": "center",
          "text-halign": "center",
          "text-wrap": "ellipsis",
          "text-max-width": 150,
          "background-color": "#1f2937",
          "border-color": "#4b5563",
          "border-width": 1.5,
          shape: "round-rectangle",
          width: (ele) => Math.min(180, Math.max(80, String(ele.data("label") || "").length * 7 + 22)),
          height: 30,
          padding: "10px",
        },
      },
      {
        selector: 'node[kind="subsystem"]',
        style: {
          "background-color": "#132030",
          "border-color": "#58a6ff",
          "border-width": 2,
          "font-weight": 700,
          "font-size": 12,
        },
      },
      {
        selector: "node:parent",
        style: {
          "background-opacity": 0.28,
          "text-valign": "top",
          "text-halign": "center",
          "text-margin-y": -6,
          padding: "18px",
        },
      },
      {
        selector: 'node[kind="data_channel"]',
        style: {
          "background-color": "#2d220d",
          "border-color": "#d29922",
          shape: "diamond",
          padding: "12px",
        },
      },
      {
        selector: 'node[has_note="yes"]',
        style: {
          "border-color": "#3fb950",
          "border-width": 2.2,
        },
      },
      {
        selector: 'node[stale="yes"]',
        style: {
          "border-color": "#f85149",
          "border-style": "dashed",
        },
      },
      {
        selector: "node:selected",
        style: {
          "border-color": "#ffffff",
          "border-width": 3,
          "background-color": "#1f6feb",
        },
      },
      {
        selector: "edge",
        style: {
          width: "data(width)",
          "line-color": "#484f58",
          "target-arrow-color": "#484f58",
          "target-arrow-shape": "triangle",
          "curve-style": "bezier",
          "font-size": 9,
          color: "#8b949e",
          label: "data(edgeLabel)",
          "text-background-color": "#0d1117",
          "text-background-opacity": 0.85,
          "text-background-padding": 2,
        },
      },
      {
        selector: 'edge[kind="emits"], edge[kind="subscribes"], edge[kind="reads_writes"], edge[kind="configures"]',
        style: {
          "line-color": "#d29922",
          "target-arrow-color": "#d29922",
          "line-style": "dashed",
        },
      },
      {
        selector: 'edge[kind="calls"]',
        style: {
          "line-color": "#58a6ff",
          "target-arrow-color": "#58a6ff",
        },
      },
    ],
  });

  function buildVisibleElements() {
    const visibleNodeIds = new Set();
    const elements = [];

    for (const n of data.nodes) {
      if (n.kind === "subsystem" || n.kind === "data_channel") {
        visibleNodeIds.add(n.id);
        const childCount = (childrenByParent.get(n.id) || []).length;
        const suffix =
          n.kind === "subsystem" && !expanded.has(n.id) && childCount > 0
            ? ` (+${childCount})`
            : "";
        elements.push({
          group: "nodes",
          data: {
            id: n.id,
            label: `${n.label}${suffix}`,
            kind: n.kind,
            has_note: n.annotation ? "yes" : "no",
            stale: n.stale ? "yes" : "no",
          },
        });
      }
    }

    for (const subId of expanded) {
      const kids = childrenByParent.get(subId) || [];
      for (const k of kids) {
        visibleNodeIds.add(k.id);
        elements.push({
          group: "nodes",
          data: {
            id: k.id,
            parent: subId,
            label: k.label,
            kind: k.kind,
            has_note: k.annotation ? "yes" : "no",
            stale: k.stale ? "yes" : "no",
          },
        });
      }
    }

    // Aggregate edges cleanly onto whichever endpoint is currently visible (file or its collapsed parent subsystem)
    const agg = new Map();
    for (const e of data.edges) {
      if (edgeFilter === "imports" && e.kind !== "imports") continue;
      if (edgeFilter === "calls" && e.kind !== "calls") continue;
      if (
        edgeFilter === "channels" &&
        !["emits", "subscribes", "reads_writes", "configures"].includes(e.kind)
      ) {
        continue;
      }

      const resolveEnd = (id) => {
        if (visibleNodeIds.has(id)) return id;
        const n = nodeMap.get(id);
        if (n && n.parent && visibleNodeIds.has(n.parent)) return n.parent;
        return null;
      };
      const src = resolveEnd(e.source);
      const dst = resolveEnd(e.target);
      if (!src || !dst || src === dst) continue;

      const key = `${src}=>${dst}::${e.kind}`;
      if (!agg.has(key)) {
        agg.set(key, { source: src, target: dst, kind: e.kind, weight: e.weight || 1 });
      } else {
        agg.get(key).weight += e.weight || 1;
      }
    }

    let idx = 0;
    for (const v of agg.values()) {
      elements.push({
        group: "edges",
        data: {
          id: `e_${idx++}`,
          source: v.source,
          target: v.target,
          kind: v.kind,
          width: Math.min(4.5, 1.2 + Math.log2(1 + v.weight)),
          edgeLabel: v.weight > 1 ? `${v.kind} (${v.weight})` : "",
        },
      });
    }

    return elements;
  }

  function renderGraph(focusId = null) {
    const elems = buildVisibleElements();
    cy.batch(() => {
      cy.elements().remove();
      cy.add(elems);
    });
    cy.layout({
      name: "dagre",
      rankDir: "TB",
      nodeSep: 36,
      rankSep: 54,
      animate: false,
      padding: 36,
    }).run();

    if (focusId) {
      const target = cy.getElementById(focusId);
      if (target && target.length > 0) {
        target.select();
        cy.animate({ center: { eles: target }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 220 });
      }
    } else {
      cy.fit(undefined, 36);
    }
  }

  let currentInspectorId = null;

  function openInspector(nodeId) {
    const n = nodeMap.get(nodeId);
    const panel = document.getElementById("inspector");
    if (!n || !panel) return;
    currentInspectorId = nodeId;

    const kids = childrenByParent.get(n.id) || [];
    const isSub = n.kind === "subsystem" && kids.length > 0;
    const isExpanded = expanded.has(n.id);

    const neighbors = [];
    for (const e of data.edges) {
      if (e.source === n.id && nodeMap.has(e.target)) {
        neighbors.push({ dir: "->", kind: e.kind, target: nodeMap.get(e.target) });
      } else if (e.target === n.id && nodeMap.has(e.source)) {
        neighbors.push({ dir: "<-", kind: e.kind, target: nodeMap.get(e.source) });
      }
    }

    panel.innerHTML = "";
    const head = document.createElement("div");
    head.className = "ins-head";
    const titleWrap = document.createElement("div");
    const title = document.createElement("div");
    title.className = "ins-title";
    title.textContent = n.label;
    const pathEl = document.createElement("div");
    pathEl.className = "ins-path";
    pathEl.textContent = `${n.kind} · ${n.path}`;
    titleWrap.append(title, pathEl);

    const closeBtn = document.createElement("button");
    closeBtn.className = "btn";
    closeBtn.textContent = "✕";
    closeBtn.setAttribute("aria-label", "Close inspector");
    closeBtn.onclick = () => {
      currentInspectorId = null;
      panel.classList.remove("open");
    };
    head.append(titleWrap, closeBtn);
    panel.append(head);

    if (isSub) {
      const toggleBtn = document.createElement("button");
      toggleBtn.className = "btn active";
      toggleBtn.textContent = isExpanded
        ? `Collapse subsystem (${kids.length} files)`
        : `Expand subsystem (${kids.length} files)`;
      toggleBtn.onclick = () => {
        if (expanded.has(n.id)) expanded.delete(n.id);
        else expanded.add(n.id);
        renderGraph(n.id);
        openInspector(n.id);
      };
      panel.append(toggleBtn);
    }

    if (n.annotation) {
      const note = document.createElement("div");
      note.className = `ins-note${n.stale ? " stale" : ""}`;
      note.textContent = n.annotation;
      panel.append(note);
    }

    if ((n.tags && n.tags.length) || n.stale) {
      const row = document.createElement("div");
      row.className = "tag-row";
      if (n.stale) {
        const st = document.createElement("span");
        st.className = "tag stale";
        st.textContent = "STALE";
        row.append(st);
      }
      for (const t of n.tags || []) {
        const tag = document.createElement("span");
        tag.className = "tag";
        tag.textContent = `#${t}`;
        row.append(tag);
      }
      panel.append(row);
    }

    if (n.invariants && n.invariants.length) {
      const lbl = document.createElement("div");
      lbl.className = "section-label";
      lbl.textContent = "Invariants";
      const ul = document.createElement("ul");
      ul.className = "sym-list";
      for (const inv of n.invariants) {
        const li = document.createElement("li");
        li.textContent = inv;
        ul.append(li);
      }
      panel.append(lbl, ul);
    }

    if (n.symbols && n.symbols.length) {
      const lbl = document.createElement("div");
      lbl.className = "section-label";
      lbl.textContent = `Symbols (${n.symbols.length})`;
      const ul = document.createElement("ul");
      ul.className = "sym-list";
      for (const s of n.symbols.slice(0, 20)) {
        const li = document.createElement("li");
        li.textContent = s;
        ul.append(li);
      }
      panel.append(lbl, ul);
    }

    if (neighbors.length) {
      const lbl = document.createElement("div");
      lbl.className = "section-label";
      lbl.textContent = `Connections (${neighbors.length})`;
      panel.append(lbl);
      for (const nb of neighbors.slice(0, 14)) {
        const b = document.createElement("button");
        b.className = "edge-link";
        b.textContent = `${nb.dir} [${nb.kind}] ${nb.target.label}`;
        b.onclick = () => focusNode(nb.target.id);
        panel.append(b);
      }
    }

    panel.classList.add("open");
  }

  function focusNode(nodeId) {
    const n = nodeMap.get(nodeId);
    if (!n) return;
    if (n.parent && !expanded.has(n.parent)) {
      expanded.add(n.parent);
      renderGraph(nodeId);
    } else {
      const el = cy.getElementById(nodeId);
      if (el && el.length > 0) {
        cy.elements().unselect();
        el.select();
        cy.animate({ center: { eles: el }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 220 });
      }
    }
    openInspector(nodeId);
  }

  cy.on("tap", "node", (evt) => {
    const id = evt.target.id();
    openInspector(id);
  });

  cy.on("dbltap", 'node[kind="subsystem"]', (evt) => {
    const id = evt.target.id();
    if (expanded.has(id)) expanded.delete(id);
    else expanded.add(id);
    renderGraph(id);
    openInspector(id);
  });

  // Search box (Ctrl+K) across labels, paths, symbols, annotations & tags
  const searchInput = document.getElementById("search-input");
  const resultsBox = document.getElementById("search-results");

  function updateSearch() {
    const q = (searchInput.value || "").trim().toLowerCase();
    if (!q) {
      resultsBox.style.display = "none";
      resultsBox.innerHTML = "";
      return;
    }
    const matches = [];
    for (const n of data.nodes) {
      const hay = [
        n.label,
        n.path,
        n.annotation || "",
        ...(n.tags || []),
        ...(n.symbols || []),
      ]
        .join(" ")
        .toLowerCase();
      if (hay.includes(q)) matches.push(n);
      if (matches.length >= 15) break;
    }
    resultsBox.innerHTML = "";
    for (const m of matches) {
      const btn = document.createElement("button");
      btn.className = "search-item";
      const main = document.createElement("span");
      main.textContent = `${m.label} (${m.kind})`;
      const sub = document.createElement("small");
      sub.textContent = m.annotation ? m.annotation.slice(0, 70) : m.path;
      btn.append(main, sub);
      btn.onclick = () => {
        resultsBox.style.display = "none";
        focusNode(m.id);
      };
      resultsBox.append(btn);
    }
    resultsBox.style.display = matches.length ? "block" : "none";
  }

  searchInput.addEventListener("input", updateSearch);
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      searchInput.focus();
      searchInput.select();
    } else if (e.key === "Escape") {
      resultsBox.style.display = "none";
      document.getElementById("inspector").classList.remove("open");
    }
  });

  // Toolbar controls
  document.getElementById("btn-collapse").onclick = () => {
    expanded.clear();
    renderGraph();
    if (currentInspectorId) openInspector(currentInspectorId);
  };
  document.getElementById("btn-expand").onclick = () => {
    let added = 0;
    for (const n of data.nodes) {
      if (n.kind === "subsystem") {
        expanded.add(n.id);
        added += (childrenByParent.get(n.id) || []).length;
        if (added >= 350) break; // keep Cytoscape fast on massive repos
      }
    }
    renderGraph();
    if (currentInspectorId) openInspector(currentInspectorId);
  };
  document.getElementById("btn-fit").onclick = () => cy.fit(undefined, 36);

  for (const btn of document.querySelectorAll("[data-filter]")) {
    btn.addEventListener("click", () => {
      edgeFilter = btn.getAttribute("data-filter") || "all";
      for (const b of document.querySelectorAll("[data-filter]")) {
        b.classList.toggle("active", b === btn);
      }
      renderGraph();
    });
  }

  window.addEventListener("resize", () => cy.resize());
  window.addEventListener("orientationchange", () => setTimeout(() => cy.resize(), 150));

  renderGraph();
}

document.addEventListener("DOMContentLoaded", init);
