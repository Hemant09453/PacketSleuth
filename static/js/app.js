/* PacketSleuth Frontend SPA Controller (100% offline, zero external CDN dependencies) */

const state = {
  cases: [],
  activeCaseId: null,
  activeCase: null,
  alerts: [],
  activeView: "overview",
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtBytes(bytes) {
  const b = Number(bytes || 0);
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${b} B`;
}

function toast(msg, isError = false) {
  const el = $("#toast");
  el.textContent = msg;
  el.style.borderColor = isError ? "#ef4444" : "#38bdf8";
  el.classList.remove("hidden");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add("hidden"), 3600);
}

async function api(url, opts = {}) {
  const resp = await fetch(url, opts);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.detail || `Request failed (${resp.status})`);
  return data;
}

const VIEW_TITLES = {
  overview: "Overview Dashboard",
  alerts: "Security Alerts & Detection Engine",
  network: "Network Explorer & Topology",
  protocols: "Protocol Analysis",
  timeline: "Forensic Timeline Reconstruction",
  packets: "Packet Evidence & Hex Inspector",
  artifacts: "Carved Artifacts & Stream Reassembly",
  intel: "Threat Intelligence & IOC Watchlist",
  reports: "Reports & Chain of Custody",
};

function switchView(view) {
  state.activeView = view;
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  $("#pageTitle").textContent = VIEW_TITLES[view] || "PacketSleuth";

  const hasCase = Boolean(state.activeCase);
  const needsCase = view !== "intel";
  $("#emptyState").classList.toggle("hidden", hasCase || !needsCase);

  $$(".view-section").forEach((sec) => sec.classList.add("hidden"));
  if (!needsCase || hasCase) {
    const target = $(`#view-${view}`);
    if (target) target.classList.remove("hidden");
  }

  if (view === "intel") loadIocs();
  if (hasCase && view === "timeline") loadTimeline();
  if (hasCase && view === "packets") loadPackets();
  if (hasCase && view === "artifacts") loadArtifactsAndStreams();
  if (hasCase && view === "reports") loadCustody();
  if (hasCase && view === "network") renderNetworkGraph();
}

async function refreshCases(selectId = null) {
  const data = await api("/api/cases");
  state.cases = data.cases || [];
  const sel = $("#caseSelector");
  sel.innerHTML = state.cases.length
    ? state.cases
        .map(
          (c) =>
            `<option value="${esc(c.case_id)}">${esc(c.case_id)} — ${esc(c.filename)} (${c.alert_count} alerts)</option>`
        )
        .join("")
    : `<option value="">No case loaded</option>`;

  const targetId = selectId || state.activeCaseId || (state.cases[0] && state.cases[0].case_id);
  if (targetId && state.cases.some((c) => c.case_id === targetId)) {
    sel.value = targetId;
    await loadCase(targetId);
  } else {
    state.activeCase = null;
    state.activeCaseId = null;
    $("#btnExportPdf").disabled = true;
    $("#btnExportJson").disabled = true;
    $("#deleteCaseBtn").disabled = true;
    switchView(state.activeView);
  }
}

async function loadCase(caseId) {
  const [cData, aData] = await Promise.all([
    api(`/api/cases/${encodeURIComponent(caseId)}`),
    api(`/api/cases/${encodeURIComponent(caseId)}/alerts`),
  ]);
  state.activeCaseId = caseId;
  state.activeCase = cData.case;
  state.alerts = aData.alerts || [];

  $("#btnExportPdf").disabled = false;
  $("#btnExportJson").disabled = false;
  $("#deleteCaseBtn").disabled = false;
  $("#navAlertBadge").textContent = state.alerts.length;
  $("#caseMetaBar").textContent = `${state.activeCase.case_id} • ${state.activeCase.filename} • ${state.activeCase.total_packets.toLocaleString()} packets • SHA-256: ${state.activeCase.sha256.slice(0, 16)}…`;

  renderOverview();
  renderAlerts();
  renderNetworkTables();
  renderProtocols();
  renderReportForm();
  switchView(state.activeView);
}

function renderBars(containerSel, items, labelKey, valueKey, fmtFn = (v) => v) {
  const el = $(containerSel);
  if (!items || !items.length) {
    el.innerHTML = `<div class="muted">No data observed.</div>`;
    return;
  }
  const maxVal = Math.max(...items.map((x) => Number(x[valueKey] || 0)), 1);
  el.innerHTML = items
    .slice(0, 10)
    .map((item) => {
      const val = Number(item[valueKey] || 0);
      const pct = Math.max(3, Math.round((val / maxVal) * 100));
      return `
        <div class="bar-row">
          <div class="mono">${esc(item[labelKey])}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
          <div class="bar-val">${esc(fmtFn(val, item))}</div>
        </div>
      `;
    })
    .join("");
}

function renderOverview() {
  const c = state.activeCase;
  const s = c.summary || {};
  $("#kpiPackets").textContent = c.total_packets.toLocaleString();
  $("#kpiBytes").textContent = `${fmtBytes(c.total_bytes)} total`;
  $("#kpiHosts").textContent = s.unique_ips || 0;
  $("#kpiHostSplit").textContent = `${s.internal_ips || 0} internal • ${s.external_ips || 0} external`;
  $("#kpiAlerts").textContent = c.alert_count;
  $("#kpiAlertSplit").textContent = `${c.critical_count} crit • ${c.high_count} high • ${c.medium_count} med`;
  $("#kpiRisk").textContent = `${c.risk_score}/100`;
  $("#kpiRiskBar").style.width = `${Math.min(100, c.risk_score)}%`;

  $("#metaCaseId").textContent = c.case_id;
  $("#metaFilename").textContent = c.filename;
  $("#metaDuration").textContent = `${Number(c.duration_seconds || 0).toFixed(2)}s`;
  $("#metaWindow").textContent = `${c.start_time || "-"} → ${c.end_time || "-"}`;
  $("#metaSha256").textContent = c.sha256;
  $("#metaMd5").textContent = c.md5;
  $("#metaIocHits").textContent = (s.ioc_matches || []).length;

  const dist = (s.protocols && s.protocols.distribution) || [];
  renderBars("#protocolBars", dist, "protocol", "packets", (v) => `${v} pkts`);
  const ports = (s.protocols && s.protocols.top_ports) || [];
  renderBars("#portBars", ports, "port", "count", (v) => `${v} hits`);

  const matrix = s.mitre_matrix || [];
  $("#mitreMatrix").innerHTML = matrix.length
    ? matrix
        .map(
          (m) => `<div class="mitre-card">
            <div class="mid">${esc(m.technique_id)} <span class="badge-pill sev-${esc(m.max_severity)}">${esc(m.max_severity)}</span></div>
            <div class="tac">${esc(m.tactic)}</div>
            <div class="cnt">${m.count} alert(s) • ${esc((m.alert_ids || []).join(", "))}</div>
          </div>`
        )
        .join("")
    : `<div class="muted">No MITRE ATT&amp;CK techniques mapped for this capture.</div>`;

  $("#overviewAlertsList").innerHTML = state.alerts.length
    ? state.alerts.slice(0, 4).map((a) => alertCardHtml(a, false)).join("")
    : `<div class="muted">No suspicious activity alerts triggered.</div>`;
}

function alertCardHtml(a, withControls = true) {
  const ev = (a.evidence_packets || []).slice(0, 12).join(",");
  return `
    <div class="alert-card ${esc(a.severity)}">
      <div class="alert-top">
        <div class="alert-title">${esc(a.alert_id)} &bull; ${esc(a.rule_name)}</div>
        <div>
          ${a.mitre_id ? `<span class="badge-pill">${esc(a.mitre_id)}</span>` : ""}
          <span class="badge-pill sev-${esc(a.severity)}">${esc(a.severity)}</span>
        </div>
      </div>
      <div class="alert-meta">
        Src: ${esc(a.src_ip || "-")} &rarr; Dst: ${esc(a.dst_ip || "-")} | Proto: ${esc(a.protocol || "-")} |
        Confidence: ${esc(a.confidence || "Medium")} | Status: ${esc((a.status || "open").toUpperCase())}
      </div>
      <div class="alert-body">${esc(a.explanation)}</div>
      <div class="alert-rec"><strong>Recommended Investigation:</strong> ${esc(a.recommendation)}</div>
      ${
        withControls
          ? `<div class="alert-actions">
              <select class="select-input" onchange="triageAlert('${esc(a.alert_id)}', this.value)">
                <option value="open" ${a.status === "open" ? "selected" : ""}>Open</option>
                <option value="investigating" ${a.status === "investigating" ? "selected" : ""}>Investigating</option>
                <option value="confirmed" ${a.status === "confirmed" ? "selected" : ""}>Confirmed</option>
                <option value="false_positive" ${a.status === "false_positive" ? "selected" : ""}>False Positive</option>
              </select>
              <button class="btn btn-secondary btn-sm" onclick="inspectEvidencePackets('${esc(ev)}')">View Evidence Pkts</button>
              <button class="btn btn-ghost btn-sm" onclick="exportAlertEvidence('${esc(a.alert_id)}')">Export JSON</button>
              <button class="btn btn-ghost btn-sm" onclick="exportAlertEvidencePcap('${esc(a.alert_id)}')">Export .PCAP</button>
            </div>`
          : ""
      }
    </div>
  `;
}

function renderAlerts() {
  const sev = $("#alertSeverityFilter").value;
  const st = $("#alertStatusFilter").value;
  const filtered = state.alerts.filter((a) => {
    if (sev !== "ALL" && a.severity !== sev) return false;
    if (st !== "all" && a.status !== st) return false;
    return true;
  });
  $("#alertsList").innerHTML = filtered.length
    ? filtered.map((a) => alertCardHtml(a, true)).join("")
    : `<div class="panel muted">No alerts match the selected filter.</div>`;
}

window.triageAlert = async (alertId, status) => {
  try {
    await api(`/api/cases/${encodeURIComponent(state.activeCaseId)}/alerts/${encodeURIComponent(alertId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    const a = state.alerts.find((x) => x.alert_id === alertId);
    if (a) a.status = status;
    toast(`${alertId} marked as ${status}.`);
  } catch (err) {
    toast(err.message, true);
  }
};

window.inspectEvidencePackets = (pktCsv) => {
  $("#pktNosFilter").value = pktCsv;
  switchView("packets");
  loadPackets();
};

window.exportAlertEvidence = async (alertId) => {
  try {
    const res = await api(
      `/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence/export?alert_id=${encodeURIComponent(alertId)}`,
      { method: "POST" }
    );
    window.open(res.download_url, "_blank");
    toast(`Exported ${res.export.packet_count} packets as JSON (SHA-256 logged).`);
  } catch (err) {
    toast(err.message, true);
  }
};

window.exportAlertEvidencePcap = async (alertId) => {
  try {
    const res = await api(
      `/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence/export-pcap?alert_id=${encodeURIComponent(alertId)}`,
      { method: "POST" }
    );
    window.open(res.download_url, "_blank");
    toast(`Carved ${res.export.packet_count} packets into .pcap (SHA-256 logged).`);
  } catch (err) {
    toast(err.message, true);
  }
};

async function loadArtifactsAndStreams() {
  const [stData, artData] = await Promise.all([
    api(`/api/cases/${encodeURIComponent(state.activeCaseId)}/streams`),
    api(`/api/cases/${encodeURIComponent(state.activeCaseId)}/artifacts`),
  ]);

  $("#streamsTable tbody").innerHTML = (stData.streams || [])
    .map(
      (s) => `<tr onclick="followStream('${esc(s.stream_id)}')">
        <td><span class="badge-pill">${esc(s.app_protocol || s.protocol)}</span></td>
        <td class="mono">${esc(s.client)}</td>
        <td class="mono">${esc(s.server)}</td>
        <td>${s.packets}</td>
        <td>${fmtBytes(s.payload_bytes)}</td>
        <td><button class="btn btn-secondary btn-sm">Follow</button></td>
      </tr>`
    )
    .join("") || `<tr><td colspan="6" class="muted">No TCP/UDP streams found.</td></tr>`;

  const art = artData.artifacts || {};
  $("#carvedFilesTable tbody").innerHTML = (art.carved_files || [])
    .map(
      (f) => `<tr>
        <td>#${f.packet_no}</td>
        <td><span class="badge-pill sev-MEDIUM">${esc(f.file_type)}</span></td>
        <td class="mono">${esc(f.src_ip)} &rarr; ${esc(f.dst_ip)}</td>
        <td>${f.offset}</td>
        <td>${fmtBytes(f.observed_bytes)}</td>
        <td class="mono muted">${esc(f.sha256.slice(0, 20))}…</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="6" class="muted">No embedded file signatures detected.</td></tr>`;

  const ueItems = [
    ...(art.urls || []).map((u) => `<div class="artifact-item"><span class="badge-pill">URL</span> <span class="mono">${esc(u.url)}</span> <span class="muted">(pkt #${u.first_packet})</span></div>`),
    ...(art.emails || []).map((e) => `<div class="artifact-item"><span class="badge-pill sev-LOW">EMAIL</span> <span class="mono">${esc(e.email)}</span> <span class="muted">(pkt #${e.first_packet})</span></div>`),
  ];
  $("#extractedUrlsEmails").innerHTML = ueItems.join("") || `<div class="muted">No URLs or email addresses carved.</div>`;

  const cmdItems = (art.command_strings || []).map(
    (c) => `<div class="artifact-item"><span class="badge-pill sev-HIGH">${esc(c.indicator)}</span> <span class="mono">${esc(c.src_ip)} &rarr; ${esc(c.dst_ip)}</span> <span class="muted">(pkt #${c.packet_no})</span></div>`
  );
  $("#extractedCmds").innerHTML = cmdItems.join("") || `<div class="muted">No suspicious command/tooling strings observed.</div>`;
}

window.followStream = async (streamId) => {
  try {
    const res = await api(
      `/api/cases/${encodeURIComponent(state.activeCaseId)}/streams/follow?stream_id=${encodeURIComponent(streamId)}`
    );
    const st = res.stream;
    $("#streamViewerPanel").classList.remove("hidden");
    $("#streamViewerTitle").textContent = `Follow Stream: ${streamId.replaceAll("|", " • ")}`;
    $("#streamViewerMeta").textContent = `${st.chunk_count} chunk(s) • ${fmtBytes(st.total_bytes)}`;
    $("#streamChunks").innerHTML = (st.chunks || [])
      .map(
        (ch) => `<div class="stream-chunk ${esc(ch.direction)}">
          <div class="stream-chunk-hdr">${esc(ch.direction.toUpperCase())} • ${esc(ch.src)} → ${esc(ch.dst)} • pkt #${ch.packet_no} (${ch.bytes} B)</div>${esc(ch.text)}</div>`
      )
      .join("") || `<div class="muted">No readable payload bytes captured in this stream.</div>`;
    $("#streamViewerPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (err) {
    toast(err.message, true);
  }
};

function renderNetworkTables() {
  const net = (state.activeCase.summary && state.activeCase.summary.network) || {};
  const hosts = net.hosts || [];
  $("#hostsTable tbody").innerHTML = hosts
    .map(
      (h) => `<tr>
        <td class="mono">${esc(h.ip)}</td>
        <td><span class="badge-pill ${h.scope === "external" ? "sev-HIGH" : "sev-LOW"}">${esc(h.scope)}</span></td>
        <td>${h.packets_sent}</td><td>${h.packets_recv}</td>
        <td>${fmtBytes(h.total_bytes)}</td><td>${h.unique_peers}</td>
        <td>${h.unique_dst_ports}</td><td class="mono">${esc((h.top_protocols || []).join(", "))}</td>
      </tr>`
    )
    .join("");

  const flows = net.flows || [];
  $("#flowsTable tbody").innerHTML = flows
    .slice(0, 120)
    .map(
      (f) => `<tr>
        <td class="mono">${esc(f.src_ip)}</td><td class="mono">${esc(f.dst_ip)}</td>
        <td>${esc(f.app_protocol || f.protocol)}</td>
        <td class="mono">${esc(f.src_port ?? "-")} &rarr; ${esc(f.dst_port ?? "-")}</td>
        <td>${f.packets}</td><td>${fmtBytes(f.bytes)}</td><td>${Number(f.duration_seconds || 0).toFixed(2)}s</td>
      </tr>`
    )
    .join("");
}

function renderNetworkGraph() {
  const svg = $("#networkGraph");
  const net = (state.activeCase.summary && state.activeCase.summary.network) || {};
  const graph = net.graph || { nodes: [], edges: [] };
  const nodes = (graph.nodes || []).slice(0, 28);
  if (!nodes.length) {
    svg.innerHTML = `<text x="460" y="200" fill="#94a3b8" text-anchor="middle" font-size="13">No IP graph nodes found.</text>`;
    return;
  }

  const W = 920, H = 390, cx = W / 2, cy = H / 2;
  const internals = nodes.filter((n) => n.scope === "internal" || n.scope === "loopback");
  const externals = nodes.filter((n) => n.scope !== "internal" && n.scope !== "loopback");
  const pos = {};

  internals.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(internals.length, 1);
    const r = internals.length === 1 ? 0 : 105;
    pos[n.id] = { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle) };
  });
  externals.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(externals.length, 1) + 0.35;
    const rx = 355, ry = 155;
    pos[n.id] = { x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) };
  });

  const edgeSvg = (graph.edges || [])
    .filter((e) => pos[e.source] && pos[e.target])
    .map((e) => {
      const a = pos[e.source], b = pos[e.target];
      const sw = Math.min(4.5, 1 + Math.log10(Math.max(e.packets, 1)));
      return `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="rgba(148,163,184,0.38)" stroke-width="${sw.toFixed(1)}" />`;
    })
    .join("");

  const nodeSvg = nodes
    .map((n) => {
      const p = pos[n.id];
      const r = Math.min(20, 8 + Math.log10(Math.max(n.total_bytes, 10)) * 2.1);
      const fill = n.scope === "internal" ? "#38bdf8" : "#f97316";
      return `
        <g>
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r.toFixed(1)}" fill="${fill}" fill-opacity="0.88" stroke="#0b1120" stroke-width="2">
            <title>${esc(n.id)} (${esc(n.scope)}) • ${n.total_packets} pkts • ${fmtBytes(n.total_bytes)}</title>
          </circle>
          <text x="${p.x.toFixed(1)}" y="${(p.y + r + 12).toFixed(1)}" fill="#cbd5e1" font-size="10" text-anchor="middle" font-family="monospace">${esc(n.id)}</text>
        </g>
      `;
    })
    .join("");

  svg.innerHTML = edgeSvg + nodeSvg;
}

function renderProtocols() {
  const protos = (state.activeCase.summary && state.activeCase.summary.protocols) || {};
  const dns = protos.dns || {};
  $("#dnsSummary").textContent = `${dns.total_messages || 0} msgs • ${dns.unique_domains || 0} unique domains`;
  $("#dnsDomainsTable tbody").innerHTML = (dns.top_domains || [])
    .map((d) => `<tr><td class="mono">${esc(d.domain)}</td><td>${d.queries}</td></tr>`)
    .join("") || `<tr><td colspan="2" class="muted">No DNS queries.</td></tr>`;

  const flags = (protos.tcp && protos.tcp.flags) || {};
  const icmp = (protos.icmp && protos.icmp.types) || {};
  const boxes = [
    { k: "TCP SYN", v: flags.S || 0 },
    { k: "TCP ACK", v: flags.A || 0 },
    { k: "TCP FIN/RST", v: (flags.F || 0) + (flags.R || 0) },
    { k: "TCP Retrans", v: (protos.tcp && protos.tcp.retransmissions) || 0 },
    { k: "ICMP Echo Req", v: icmp["Echo Request"] || 0 },
    { k: "ICMP Echo Rep", v: icmp["Echo Reply"] || 0 },
  ];
  $("#tcpIcmpSummary").innerHTML = boxes
    .map((b) => `<div class="stat-box"><div class="k">${esc(b.k)}</div><div class="v">${b.v}</div></div>`)
    .join("");

  $("#httpTable tbody").innerHTML = ((protos.http && protos.http.transactions) || [])
    .slice(0, 60)
    .map(
      (h) => `<tr>
        <td>#${h.packet_no}</td>
        <td class="mono">${esc(h.src_ip)} &rarr; ${esc(h.dst_ip)}</td>
        <td><span class="badge-pill">${esc(h.method || h.status_code || "-")}</span></td>
        <td class="mono">${esc((h.host || "") + (h.uri || ""))}</td>
        <td class="muted">${esc(h.user_agent || h.server || "-")}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="5" class="muted">No HTTP traffic detected.</td></tr>`;

  $("#tlsTable tbody").innerHTML = ((protos.tls && protos.tls.sessions) || [])
    .slice(0, 60)
    .map(
      (t) => `<tr>
        <td>#${t.packet_no}</td>
        <td class="mono">${esc(t.src_ip)} &rarr; ${esc(t.dst_ip)}</td>
        <td>${esc(t.tls_version || "TLS")}</td>
        <td class="mono">${esc(t.sni || "-")}</td>
        <td class="mono muted">${esc(t.fingerprint || "-")}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="5" class="muted">No TLS ClientHello metadata detected.</td></tr>`;
}

async function loadTimeline() {
  const params = new URLSearchParams();
  if ($("#tlSrcIp").value.trim()) params.set("src_ip", $("#tlSrcIp").value.trim());
  if ($("#tlDstIp").value.trim()) params.set("dst_ip", $("#tlDstIp").value.trim());
  params.set("protocol", $("#tlProto").value);
  params.set("severity", $("#tlSeverity").value);
  const data = await api(`/api/cases/${encodeURIComponent(state.activeCaseId)}/timeline?${params}`);
  $("#timelineTable tbody").innerHTML = (data.events || [])
    .map(
      (e) => `<tr>
        <td class="mono">${esc(e.timestamp_iso)}</td>
        <td><span class="badge-pill ${e.kind === "ALERT" ? "sev-HIGH" : ""}">${esc(e.kind)}</span></td>
        <td><span class="badge-pill sev-${esc(e.severity)}">${esc(e.severity)}</span></td>
        <td>${esc(e.protocol)}</td>
        <td class="mono">${esc(e.src_ip)} &rarr; ${esc(e.dst_ip)}</td>
        <td>${esc(e.summary)}</td>
        <td>${e.packet_no ? `<button class="btn btn-ghost btn-sm" onclick="openPacketHex(${e.packet_no})">#${e.packet_no}</button>` : "-"}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="7" class="muted">No matching timeline events.</td></tr>`;
}

async function loadPackets() {
  const params = new URLSearchParams({ limit: "200" });
  if ($("#pktSearch").value.trim()) params.set("search", $("#pktSearch").value.trim());
  if ($("#pktProto").value !== "ALL") params.set("protocol", $("#pktProto").value);
  if ($("#pktNosFilter").value.trim()) params.set("packet_nos", $("#pktNosFilter").value.trim());

  const data = await api(`/api/cases/${encodeURIComponent(state.activeCaseId)}/packets?${params}`);
  $("#pktCountLabel").textContent = `Showing ${data.packets.length} of ${data.total} packets`;
  $("#packetsTable tbody").innerHTML = (data.packets || [])
    .map(
      (p) => `<tr onclick="openPacketHex(${p.packet_no})">
        <td class="mono">${p.packet_no}</td>
        <td class="mono muted">${esc((p.timestamp_iso || "").slice(11, 23))}</td>
        <td class="mono">${esc(p.src_ip || "-")}</td>
        <td class="mono">${esc(p.dst_ip || "-")}</td>
        <td><span class="badge-pill">${esc(p.app_protocol || p.protocol)}</span></td>
        <td>${p.length}</td>
        <td class="mono">${esc(p.info || "")}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="7" class="muted">No matching packets.</td></tr>`;
}

window.openPacketHex = async (packetNo) => {
  if (state.activeView !== "packets") switchView("packets");
  try {
    const data = await api(`/api/cases/${encodeURIComponent(state.activeCaseId)}/packets/${packetNo}`);
    const p = data.packet;
    $("#hexInspectorPanel").classList.remove("hidden");
    $("#hexTitle").textContent = `Packet #${p.packet_no} • ${p.src_ip || "-"} → ${p.dst_ip || "-"} (${p.length} bytes)`;
    $("#hexSha256").textContent = `SHA-256: ${p.raw_sha256}`;
    $("#hexDumpView").textContent = (p.hex_dump || [])
      .map((line) => `${line.offset}  ${line.hex}  |${line.ascii}|`)
      .join("\n") || "(no raw bytes stored)";
    $("#pktDetailsJson").textContent = JSON.stringify(
      { protocol: p.protocol, app_protocol: p.app_protocol, tcp_flags: p.tcp_flags, ttl: p.ttl, details: p.details },
      null,
      2
    );
    $("#hexInspectorPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (err) {
    toast(err.message, true);
  }
};

async function loadIocs() {
  const data = await api("/api/iocs");
  $("#iocTable tbody").innerHTML = (data.iocs || [])
    .map(
      (i) => `<tr>
        <td class="mono">${esc(i.indicator)}</td>
        <td>${esc(i.ioc_type.toUpperCase())}</td>
        <td><span class="badge-pill sev-${esc(i.severity)}">${esc(i.severity)}</span></td>
        <td class="mono">${esc(i.mitre_id || "-")}</td>
        <td class="muted">${esc(i.source)}</td>
        <td>${esc(i.description)}</td>
        <td><button class="btn btn-ghost btn-sm" onclick="removeIoc('${esc(i.indicator)}')">Remove</button></td>
      </tr>`
    )
    .join("");
  $("#iocHistoryTable tbody").innerHTML = (data.history || [])
    .map(
      (h) => `<tr>
        <td class="mono muted">${esc(h.checked_at)}</td>
        <td class="mono">${esc(h.indicator)}</td>
        <td>${esc(h.provider)}</td>
        <td><span class="badge-pill">${esc(h.verdict)}</span></td>
        <td>${esc(h.score)}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="5" class="muted">No lookups performed yet.</td></tr>`;
}

window.removeIoc = async (indicator) => {
  try {
    await api(`/api/iocs/${encodeURIComponent(indicator)}`, { method: "DELETE" });
    toast(`Removed ${indicator} from watchlist.`);
    loadIocs();
  } catch (err) {
    toast(err.message, true);
  }
};

function renderReportForm() {
  $("#caseStatusSelect").value = state.activeCase.status || "open";
  $("#caseNotesInput").value = state.activeCase.analyst_notes || "";
  $("#caseConclusionInput").value = state.activeCase.conclusion || "";
}

async function loadCustody() {
  const data = await api(`/api/cases/${encodeURIComponent(state.activeCaseId)}/custody`);
  $("#custodyTable tbody").innerHTML = (data.entries || [])
    .map(
      (e) => `<tr>
        <td class="mono muted">${esc(e.timestamp)}</td>
        <td><span class="badge-pill">${esc(e.action)}</span></td>
        <td>${esc(e.actor)}</td>
        <td>${esc(e.details)}</td>
        <td class="mono muted">${esc((e.evidence_sha256 || "").slice(0, 20))}…</td>
      </tr>`
    )
    .join("");
}

async function loadDemoIncident() {
  try {
    toast("Loading synthetic SOC incident PCAP…");
    const res = await api("/api/samples/load", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filename: "soc_incident_demo.pcap" }),
    });
    await refreshCases(res.case.case_id);
    toast(`Loaded ${res.case.case_id} with ${res.case.alert_count} alerts!`);
  } catch (err) {
    toast(err.message, true);
  }
}

// Event bindings
document.addEventListener("DOMContentLoaded", () => {
  $$(".nav-item").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
  $$("[data-goto]").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.goto)));

  $("#caseSelector").addEventListener("change", (e) => e.target.value && loadCase(e.target.value));
  $("#alertSeverityFilter").addEventListener("change", renderAlerts);
  $("#alertStatusFilter").addEventListener("change", renderAlerts);
  $("#tlFilterBtn").addEventListener("click", loadTimeline);
  $("#pktFilterBtn").addEventListener("click", loadPackets);
  $("#pktExportBtn").addEventListener("click", async () => {
    try {
      const nos = $("#pktNosFilter").value.trim();
      const res = await api(
        `/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence/export?packet_nos=${encodeURIComponent(nos)}`,
        { method: "POST" }
      );
      window.open(res.download_url, "_blank");
      toast(`Exported ${res.export.packet_count} evidence packet(s).`);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("#btnExportPdf").addEventListener("click", () => window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/report/pdf`, "_blank"));
  $("#reportPdfBtn2").addEventListener("click", () => window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/report/pdf`, "_blank"));
  $("#btnExportJson").addEventListener("click", () => window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/report/json`, "_blank"));
  $("#exportAlertsCsvBtn").addEventListener("click", () => state.activeCaseId && window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/export/alerts.csv`, "_blank"));
  $("#exportTimelineCsvBtn").addEventListener("click", () => state.activeCaseId && window.open(`/api/cases/${encodeURIComponent(state.activeCaseId)}/export/timeline.csv`, "_blank"));

  $("#pktExportPcapBtn").addEventListener("click", async () => {
    try {
      const nos = $("#pktNosFilter").value.trim();
      const res = await api(
        `/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence/export-pcap?packet_nos=${encodeURIComponent(nos)}`,
        { method: "POST" }
      );
      window.open(res.download_url, "_blank");
      toast(`Carved ${res.export.packet_count} packet(s) into .pcap.`);
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("#deleteCaseBtn").addEventListener("click", async () => {
    if (!state.activeCaseId) return;
    if (!confirm(`Delete case ${state.activeCaseId}? This removes its stored alerts and custody log.`)) return;
    try {
      await api(`/api/cases/${encodeURIComponent(state.activeCaseId)}`, { method: "DELETE" });
      toast(`Deleted ${state.activeCaseId}.`);
      await refreshCases();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("#loadDemoBtn").addEventListener("click", loadDemoIncident);
  $("#emptyDemoBtn").addEventListener("click", loadDemoIncident);

  // Upload modal
  const openUpload = () => $("#uploadModal").classList.remove("hidden");
  const closeUpload = () => $("#uploadModal").classList.add("hidden");
  $("#openUploadBtn").addEventListener("click", openUpload);
  $("#emptyUploadBtn").addEventListener("click", openUpload);
  $("#closeUploadModal").addEventListener("click", closeUpload);
  $("#cancelUploadBtn").addEventListener("click", closeUpload);
  $("#uploadForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = $("#pcapFileInput").files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    fd.append("title", $("#pcapTitleInput").value);
    fd.append("analyst", $("#pcapAnalystInput").value || "SOC Analyst");
    fd.append("description", $("#pcapDescInput").value);
    const btn = $("#submitUploadBtn");
    btn.disabled = true;
    btn.textContent = "Analyzing…";
    try {
      const res = await api("/api/cases/upload", { method: "POST", body: fd });
      closeUpload();
      await refreshCases(res.case.case_id);
      toast(`Analyzed ${res.case.filename}: ${res.case.total_packets} packets, ${res.case.alert_count} alerts.`);
    } catch (err) {
      toast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze Capture";
    }
  });

  // Compare modal
  $("#openCompareBtn").addEventListener("click", () => {
    if (state.cases.length < 2) {
      toast("Load or upload at least 2 cases to compare.", true);
      return;
    }
    const opts = state.cases.map((c) => `<option value="${esc(c.case_id)}">${esc(c.case_id)} (${esc(c.filename)})</option>`).join("");
    $("#cmpCaseA").innerHTML = opts;
    $("#cmpCaseB").innerHTML = opts;
    $("#cmpCaseB").selectedIndex = 1;
    $("#compareModal").classList.remove("hidden");
  });
  $("#closeCompareModal").addEventListener("click", () => $("#compareModal").classList.add("hidden"));
  $("#runCompareBtn").addEventListener("click", async () => {
    try {
      const res = await api(`/api/compare?case_a=${encodeURIComponent($("#cmpCaseA").value)}&case_b=${encodeURIComponent($("#cmpCaseB").value)}`);
      const d = res.delta;
      $("#compareOutput").innerHTML = `
        <div class="stats-grid">
          <div class="stat-box"><div class="k">Packet Delta</div><div class="v">${d.packets >= 0 ? "+" : ""}${d.packets}</div></div>
          <div class="stat-box"><div class="k">Byte Delta</div><div class="v">${d.bytes >= 0 ? "+" : ""}${fmtBytes(d.bytes)}</div></div>
          <div class="stat-box"><div class="k">Alert Delta</div><div class="v">${d.alerts >= 0 ? "+" : ""}${d.alerts}</div></div>
        </div>
        <p class="muted" style="margin-top:10px;"><strong>New IPs in B:</strong> ${esc(d.new_ips_in_b.join(", ") || "None")}</p>
        <p class="muted"><strong>New Domains in B:</strong> ${esc(d.new_domains_in_b.join(", ") || "None")}</p>
      `;
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Threat Intel actions
  $("#lookupBtn").addEventListener("click", async () => {
    const indicator = $("#lookupInput").value.trim();
    if (!indicator) return;
    try {
      const res = await api("/api/iocs/lookup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ indicator, case_id: state.activeCaseId }),
      });
      const r = res.result;
      $("#lookupResult").innerHTML = `<strong>${esc(r.indicator)}</strong> (${esc(r.ioc_type.toUpperCase())}) &rarr; <span class="badge-pill sev-${esc(r.severity)}">${esc(r.verdict)}</span><br><span class="muted">Provider: ${esc(r.provider)} | Score: ${esc(r.score)}</span>`;
      loadIocs();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("#addIocBtn").addEventListener("click", async () => {
    const indicator = $("#iocValue").value.trim();
    if (!indicator) return;
    try {
      await api("/api/iocs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          indicator,
          severity: $("#iocSeverity").value,
          mitre_id: $("#iocMitre").value.trim(),
          description: $("#iocDesc").value.trim(),
        }),
      });
      $("#iocValue").value = "";
      $("#iocDesc").value = "";
      toast(`Added IOC: ${indicator}`);
      loadIocs();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Save analyst notes
  $("#saveNotesBtn").addEventListener("click", async () => {
    try {
      const res = await api(`/api/cases/${encodeURIComponent(state.activeCaseId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          status: $("#caseStatusSelect").value,
          analyst_notes: $("#caseNotesInput").value,
          conclusion: $("#caseConclusionInput").value,
        }),
      });
      state.activeCase = res.case;
      loadCustody();
      toast("Case notes and status saved.");
    } catch (err) {
      toast(err.message, true);
    }
  });

  refreshCases().catch((err) => toast(err.message, true));
});
