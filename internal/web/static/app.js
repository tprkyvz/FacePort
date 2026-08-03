const form = document.getElementById("scan-form");
const submitBtn = document.getElementById("scan-submit");
const statusEl = document.getElementById("scan-status");
const resultsBody = document.getElementById("results-body");
const historyList = document.getElementById("history-list");

let activeSocket = null;
let portsScanned = 0;
let portsTotal = 0;

function clearResults() {
  resultsBody.innerHTML = "";
  portsScanned = 0;
}

function addRow(r) {
  const tr = document.createElement("tr");

  const state = (r.state || "").replace("|", "\\|");
  tr.innerHTML = `
    <td>${r.port}</td>
    <td>${r.protocol}</td>
    <td><span class="badge ${cssState(r.state)}">${r.state}</span></td>
    <td>${escapeHtml(r.service || "")}</td>
    <td class="banner" title="${escapeHtml(r.banner || "")}">${escapeHtml(r.banner || "")}</td>
    <td>${r.latency_ms ?? ""}</td>
  `;
  resultsBody.appendChild(tr);
}

function cssState(state) {
  if (state === "open") return "open";
  if (state === "closed") return "closed";
  return "filtered";
}

function escapeHtml(s) {
  const div = document.createElement("div");
  div.textContent = s;
  return div.innerHTML;
}

function setStatus(msg, isError) {
  statusEl.textContent = msg;
  statusEl.classList.toggle("error", !!isError);
}

async function loadCapabilities() {
  try {
    const res = await fetch("/api/healthz");
    const caps = await res.json();
    const synOption = document.querySelector('#scan_type option[value="syn"]');
    if (caps.syn) {
      synOption.disabled = false;
      synOption.textContent = "TCP SYN (stealth)";
      synOption.title = "";
    } else {
      synOption.disabled = true;
      synOption.textContent = "TCP SYN (needs setcap — see README)";
    }

    const udpOption = document.querySelector('#scan_type option[value="udp"]');
    if (caps.udp) {
      udpOption.disabled = false;
      udpOption.textContent = "UDP";
      udpOption.title = "";
    } else {
      udpOption.disabled = true;
      udpOption.textContent = "UDP (needs setcap — see README)";
    }
  } catch {
    // dashboard still usable with connect-only scanning if this fails
  }
}

async function loadHistory() {
  const res = await fetch("/api/scans");
  const scans = await res.json();
  historyList.innerHTML = "";
  for (const s of scans) {
    const li = document.createElement("li");
    li.className = "history-item";
    li.innerHTML = `
      <div class="h-target">${escapeHtml(s.target)}</div>
      <div class="h-meta">${s.scan_type} · ${s.status} · ${new Date(s.started_at).toLocaleString()}</div>
    `;
    li.addEventListener("click", () => loadScan(s.id));
    historyList.appendChild(li);
  }
}

async function loadScan(id) {
  if (activeSocket) {
    activeSocket.close();
    activeSocket = null;
  }
  const res = await fetch(`/api/scans/${id}`);
  if (!res.ok) {
    setStatus("failed to load scan", true);
    return;
  }
  const detail = await res.json();
  clearResults();
  for (const host of detail.hosts || []) {
    for (const p of host.ports || []) {
      addRow({ ...p, host: host.ip });
    }
  }
  setStatus(`scan #${detail.id} — ${detail.target} — ${detail.status}`, detail.status === "error");
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();

  const target = document.getElementById("target").value.trim();
  const portSpec = document.getElementById("port_spec").value.trim();
  const scanType = document.getElementById("scan_type").value;

  clearResults();
  submitBtn.disabled = true;
  setStatus("starting scan...");

  try {
    const res = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, port_spec: portSpec, scan_type: scanType }),
    });
    const body = await res.json();
    if (!res.ok) {
      setStatus(body.error || "failed to start scan", true);
      submitBtn.disabled = false;
      return;
    }
    subscribe(body.scan_id, target);
  } catch (err) {
    setStatus(String(err), true);
    submitBtn.disabled = false;
  }
});

function subscribe(scanId, target) {
  if (activeSocket) activeSocket.close();

  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/scans/${scanId}`);
  activeSocket = ws;

  setStatus(`scan #${scanId} running against ${target}...`);

  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "port_result") {
      portsScanned++;
      addRow(msg);
      setStatus(`scan #${scanId} running — ${portsScanned} ports scanned...`);
    } else if (msg.type === "scan_complete") {
      setStatus(`scan #${scanId} complete — ${portsScanned} ports scanned`);
      submitBtn.disabled = false;
      loadHistory();
    } else if (msg.type === "scan_error") {
      setStatus(`scan #${scanId} error: ${msg.message}`, true);
      submitBtn.disabled = false;
      loadHistory();
    }
  };

  ws.onerror = () => {
    setStatus(`scan #${scanId}: websocket error`, true);
    submitBtn.disabled = false;
  };
}

loadCapabilities();
loadHistory();
