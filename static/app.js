const state = {
  job: null,
  busy: false,
  chatPending: false,
  pendingQuestion: "",
};

const severityColors = {
  Critical: "var(--critical)",
  High: "var(--high)",
  Medium: "var(--medium)",
  Low: "var(--low)",
  Info: "var(--info)",
};

const els = {
  reportFolder: document.getElementById("report-folder"),
  reportFiles: document.getElementById("report-files"),
  runScan: document.getElementById("run-scan"),
  runDashboard: document.getElementById("run-dashboard"),
  runGraph: document.getElementById("run-graph"),
  clearWorkbench: document.getElementById("clear-workbench"),
  clearActivity: document.getElementById("clear-activity"),
  initRag: document.getElementById("init-rag"),
  resetRag: document.getElementById("reset-rag"),
  ragFab: document.getElementById("rag-fab"),
  ragModal: document.getElementById("rag-modal"),
  ragModalClose: document.getElementById("rag-modal-close"),
  ragModalBackdrop: document.getElementById("rag-modal-backdrop"),
  modalContextJob: document.getElementById("modal-context-job"),
  modalContextAssets: document.getElementById("modal-context-assets"),
  modalContextFindings: document.getElementById("modal-context-findings"),
  navJobId: document.getElementById("nav-job-id"),
  overallStatus: document.getElementById("overall-status"),
  overallStatusText: document.getElementById("overall-status-text"),
  chatForm: document.getElementById("chat-form"),
  chatQuestion: document.getElementById("chat-question"),
  chatSubmit: document.getElementById("chat-submit"),
  chatLog: document.getElementById("chat-log"),
  chatHints: document.getElementById("chat-hints"),
  chatStatusLine: document.getElementById("chat-status-line"),
  metricJob: document.getElementById("metric-job"),
  metricAssets: document.getElementById("metric-assets"),
  metricFindings: document.getElementById("metric-findings"),
  metricRag: document.getElementById("metric-rag"),
  severityBoard: document.getElementById("severity-board"),
  scanStatus: document.getElementById("scan-status"),
  dashboardStageStatus: document.getElementById("dashboard-stage-status"),
  artifactStatus: document.getElementById("artifact-status"),
  graphStatus: document.getElementById("graph-status"),
  ragStatus: document.getElementById("rag-status"),
  markdownPath: document.getElementById("markdown-path"),
  markdownOpen: document.getElementById("markdown-open"),
  markdownDownload: document.getElementById("markdown-download"),
  dashboardPath: document.getElementById("dashboard-path"),
  dashboardOpen: document.getElementById("dashboard-open"),
  dashboardDownload: document.getElementById("dashboard-download"),
  markdownPreview: document.getElementById("markdown-preview-html"),
  dashboardFrame: document.getElementById("dashboard-frame"),
  activityFeed: document.getElementById("activity-feed"),
  toast: document.getElementById("toast"),
  llmModel: document.getElementById("llm-model"),
  llmEndpoint: document.getElementById("llm-endpoint"),
  embeddingModel: document.getElementById("embedding-model"),
  crossEncoder: document.getElementById("cross-encoder"),
  topK: document.getElementById("top-k"),
  batchSize: document.getElementById("batch-size"),
  semThreshold: document.getElementById("sem-threshold"),
  mmrLambda: document.getElementById("mmr-lambda"),
  denseWeight: document.getElementById("dense-weight"),
  relThreshold: document.getElementById("rel-threshold"),
  hostIp: document.getElementById("host-ip"),
  neo4jUri: document.getElementById("neo4j-uri"),
  neo4jUsername: document.getElementById("neo4j-username"),
  neo4jPassword: document.getElementById("neo4j-password"),
  graphSummary: document.getElementById("graph-summary"),
};

function toast(message) {
  els.toast.textContent = message;
  els.toast.classList.add("show");
  window.clearTimeout(toast._timer);
  toast._timer = window.setTimeout(() => {
    els.toast.classList.remove("show");
  }, 3200);
}

function currentJobId() {
  return state.job?.job_id || window.localStorage.getItem("security-workbench-job") || "";
}

function persistJobId(jobId) {
  if (jobId) {
    window.localStorage.setItem("security-workbench-job", jobId);
  }
}

function clearPersistedJobId() {
  window.localStorage.removeItem("security-workbench-job");
}

function applyDefaultConfig() {
  const defaults = window.WORKBENCH_DEFAULTS || {};
  els.llmModel.value = defaults.llm_model || "";
  els.llmEndpoint.value = defaults.llm_endpoint || "";
  els.embeddingModel.value = defaults.embedding_model || "";
  els.crossEncoder.value = defaults.cross_encoder || "";
  els.topK.value = defaults.top_k || "";
  els.batchSize.value = defaults.batch_size || "";
  els.semThreshold.value = defaults.sem_threshold || "";
  els.mmrLambda.value = defaults.mmr_lambda || "";
  els.denseWeight.value = defaults.dense_weight || "";
  els.relThreshold.value = defaults.rel_threshold || "";
  els.neo4jUri.value = defaults.neo4j_uri || "";
  els.neo4jUsername.value = defaults.neo4j_username || "";
  els.neo4jPassword.value = defaults.neo4j_password || "";
  els.hostIp.value = "";
}

function clearUploadInputs() {
  els.reportFolder.value = "";
  els.reportFiles.value = "";
}

function updateControlState() {
  const locked = state.busy || state.chatPending;
  const hasJob = Boolean(currentJobId());
  const hasActivity = Boolean(state.job?.activity?.length);

  [
    els.runScan,
    els.runDashboard,
    els.runGraph,
    els.clearWorkbench,
    els.initRag,
    els.resetRag,
    els.chatSubmit,
  ].forEach((button) => {
    if (button) {
      button.disabled = locked;
    }
  });

  if (els.clearActivity) {
    els.clearActivity.disabled = locked || !hasJob || !hasActivity;
  }

  els.reportFolder.disabled = locked;
  els.reportFiles.disabled = locked;
  els.chatQuestion.disabled = locked;
  els.hostIp.disabled = locked;
  els.neo4jUri.disabled = locked;
  els.neo4jUsername.disabled = locked;
  els.neo4jPassword.disabled = locked;

  if (locked) {
    els.chatQuestion.setAttribute("aria-busy", "true");
  } else {
    els.chatQuestion.removeAttribute("aria-busy");
  }
}

function setBusy(isBusy) {
  state.busy = isBusy;
  updateControlState();
}

function setStatus(el, value) {
  if (!el) {
    return;
  }
  const normalized = String(value || "Idle");
  el.textContent = normalized.charAt(0).toUpperCase() + normalized.slice(1);
  el.classList.remove("ready", "running", "error");
  if (normalized.toLowerCase() === "ready") {
    el.classList.add("ready");
  } else if (normalized.toLowerCase() === "error") {
    el.classList.add("error");
  } else if (normalized.toLowerCase() === "running") {
    el.classList.add("running");
  }
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildStageForm() {
  const form = new FormData();
  const jobId = currentJobId();
  if (jobId) {
    form.append("job_id", jobId);
  }

  for (const file of els.reportFolder.files) {
    form.append("report_files", file, file.webkitRelativePath || file.name);
  }

  for (const file of els.reportFiles.files) {
    form.append("report_files", file, file.name);
  }

  return form;
}

function buildRagConfig() {
  return {
    llm_model: els.llmModel.value.trim(),
    llm_endpoint: els.llmEndpoint.value.trim(),
    embedding_model: els.embeddingModel.value.trim(),
    cross_encoder: els.crossEncoder.value.trim(),
    top_k: els.topK.value,
    batch_size: els.batchSize.value,
    sem_threshold: els.semThreshold.value,
    mmr_lambda: els.mmrLambda.value,
    dense_weight: els.denseWeight.value,
    rel_threshold: els.relThreshold.value,
  };
}

function sourceSelectionChanged() {
  return els.reportFolder.files.length > 0 || els.reportFiles.files.length > 0;
}

async function apiRequest(url, options = {}) {
  const response = await fetch(url, options);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.ok) {
    throw new Error(payload.error || "Request failed.");
  }
  return payload;
}

async function loadJob(jobId) {
  if (!jobId) {
    return;
  }
  try {
    const payload = await apiRequest(`/api/jobs/${encodeURIComponent(jobId)}`);
    state.job = payload.job;
    persistJobId(payload.job.job_id);
    render();
  } catch (error) {
    clearPersistedJobId();
  }
}

function renderSeverityBoard(summary) {
  const counts = summary?.severity_counts || {};
  const total = Math.max(
    1,
    (counts.Critical || 0) + (counts.High || 0) + (counts.Medium || 0) + (counts.Low || 0) + (counts.Info || 0),
  );

  els.severityBoard.innerHTML = ["Critical", "High", "Medium", "Low", "Info"]
    .map((label) => {
      const count = counts[label] || 0;
      const pct = Math.round((count / total) * 100);
      return `
        <div class="severity-row" style="color:${severityColors[label]}">
          <div class="severity-bg"></div>
          <strong>${label} - ${pct}%</strong>
          <span>${count}</span>
        </div>
      `;
    })
    .join("");
}

function setArtifactLink(linkEl, url, enabled) {
  linkEl.href = enabled ? url : "#";
  linkEl.classList.toggle("disabled", !enabled);
}

function renderArtifacts(job) {
  const combined = job?.artifacts?.combined_report;
  const dashboard = job?.artifacts?.dashboard_html;
  const hasMarkdown = Boolean(combined?.exists);
  const hasDashboard = Boolean(dashboard?.exists);

  els.markdownPath.textContent = hasMarkdown ? combined.path : "No report generated yet.";
  els.dashboardPath.textContent = hasDashboard ? dashboard.path : "No dashboard generated yet.";

  setArtifactLink(els.markdownOpen, combined?.url || "#", hasMarkdown);
  setArtifactLink(els.markdownDownload, combined?.download_url || "#", hasMarkdown);
  setArtifactLink(els.dashboardOpen, dashboard?.url || "#", hasDashboard);
  setArtifactLink(els.dashboardDownload, dashboard?.download_url || "#", hasDashboard);

  els.markdownPreview.innerHTML = job?.markdown_preview?.html || `<p class="empty">Generate the combined report to preview it here.</p>`;
  els.dashboardFrame.src = hasDashboard ? dashboard.url : "about:blank";
}

function renderActivity(job) {
  const activity = job?.activity || [];
  if (!activity.length) {
    els.activityFeed.innerHTML = `<p class="empty">Workflow activity will appear here as each stage runs.</p>`;
    return;
  }

  els.activityFeed.innerHTML = activity
    .slice()
    .reverse()
    .map((item) => {
      const stamp = new Date(item.timestamp).toLocaleString();
      return `
        <article class="activity-item ${escapeHtml(item.level)}">
          <strong>${escapeHtml(item.stage.toUpperCase())}</strong>
          <div>${escapeHtml(item.message)}</div>
          <span>${escapeHtml(stamp)}</span>
        </article>
      `;
    })
    .join("");
}

function renderGraphSummary(job) {
  const graph = job?.graph || {};
  const pathCount = Array.isArray(graph.paths) ? graph.paths.length : 0;

  if (graph.host_ip) {
    els.hostIp.value = graph.host_ip;
  }
  if (graph.settings?.neo4j_uri) {
    els.neo4jUri.value = graph.settings.neo4j_uri;
  }
  if (graph.settings?.neo4j_username) {
    els.neo4jUsername.value = graph.settings.neo4j_username;
  }

  if (graph.status === "ready") {
    els.graphSummary.textContent = pathCount
      ? `Neo4j graph created successfully. ${pathCount} attack path entries are available in localhost:7474.`
      : "Neo4j graph created successfully. Open localhost:7474 to inspect the graph.";
    return;
  }

  if (graph.status === "error" && graph.error) {
    els.graphSummary.textContent = graph.error;
    return;
  }

  els.graphSummary.textContent = "Build the Neo4j graph after the report is ready, then open localhost to explore it.";
}

function buildAssistantMessage(message) {
  const chips = [];
  if (message.mode) {
    chips.push(escapeHtml(message.mode));
  }
  if (typeof message.context_relevance === "number") {
    chips.push(`rel ${message.context_relevance.toFixed(2)}`);
  }
  if (typeof message.latency_ms === "number") {
    chips.push(`${message.latency_ms.toFixed(0)}ms`);
  }
  if (message.cached) {
    chips.push("cached");
  }

  const chunkTitles = (message.chunks_used || [])
    .slice(0, 4)
    .map((chunk) => escapeHtml(chunk.title))
    .join(" | ");

  return `
    <article class="chat-message assistant">
      <div class="chat-meta">${chips.join(" · ") || "Assistant"}</div>
      <p>${escapeHtml(message.content)}</p>
      ${chunkTitles ? `<div class="chat-context">Context: ${chunkTitles}</div>` : ""}
    </article>
  `;
}

function buildTypingMessage() {
  return `
    <article class="chat-message assistant typing">
      <div class="chat-meta">Assistant</div>
      <div class="typing-shell">
        <span class="typing-dot"></span>
        <span class="typing-dot"></span>
        <span class="typing-dot"></span>
      </div>
    </article>
  `;
}

function buildFollowUpQuestions(job) {
  const messages = job?.rag?.messages || [];
  const lastUserMessage = [...messages].reverse().find((message) => message.role === "user")?.content || "";
  const lastAssistantMessage = [...messages].reverse().find((message) => message.role === "assistant")?.content || "";
  if (!lastUserMessage || !lastAssistantMessage) {
    return [];
  }

  const assets = job?.summary?.assets || [];
  const severities = job?.summary?.severity_counts || {};
  const suggestions = [];

  if ((severities.Critical || 0) + (severities.High || 0) > 0) {
    suggestions.push("Which critical and high findings should I fix first?");
  } else {
    suggestions.push("What should I prioritize first from this report?");
  }

  if (assets.length) {
    suggestions.push(`What are the biggest risks affecting ${assets[0]}?`);
  }

  if (/remedi|fix|patch|mitig/i.test(`${lastUserMessage} ${lastAssistantMessage}`)) {
    suggestions.push("How can I validate that those remediations actually worked?");
  } else {
    suggestions.push("What quick remediation steps would reduce the biggest risk?");
  }

  if (/asset|service|host|exposure|surface/i.test(lastUserMessage)) {
    suggestions.push("Can you summarize the exposed attack surface in plain language?");
  } else {
    suggestions.push("Which assets or services look most exposed across the scan?");
  }

  return [...new Set(suggestions)]
    .filter((question) => question.toLowerCase() !== lastUserMessage.toLowerCase())
    .slice(0, 3);
}

function renderFollowUpQuestions(job) {
  const suggestions = state.chatPending ? [] : buildFollowUpQuestions(job);
  if (!suggestions.length) {
    els.chatHints.innerHTML = "";
    return;
  }

  els.chatHints.innerHTML = `
    <div class="hint-label">Ask next</div>
    ${suggestions
      .map(
        (question) => `
          <button class="suggestion-chip" type="button" data-question="${escapeHtml(question)}">${escapeHtml(question)}</button>
        `,
      )
      .join("")}
  `;
}

function renderChat(job) {
  const messages = job?.rag?.messages || [];
  if (!messages.length && !state.chatPending) {
    els.chatLog.innerHTML = `
      <div class="chat-message assistant">
        <div class="chat-meta">Assistant</div>
        <p>Generate the combined report first, then prepare the RAG assistant to start chatting about findings and remediation.</p>
      </div>
    `;
    renderFollowUpQuestions(job);
    return;
  }

  const content = messages
    .map((message) => {
      if (message.role === "user") {
        return `
          <article class="chat-message user">
            <div class="chat-meta">User</div>
            <p>${escapeHtml(message.content)}</p>
          </article>
        `;
      }
      return buildAssistantMessage(message);
    })
    .join("");

  const pendingMarkup = state.chatPending
    ? `
      <article class="chat-message user">
        <div class="chat-meta">User</div>
        <p>${escapeHtml(state.pendingQuestion)}</p>
      </article>
      ${buildTypingMessage()}
    `
    : "";

  els.chatLog.innerHTML = content + pendingMarkup;
  els.chatLog.scrollTop = els.chatLog.scrollHeight;
  renderFollowUpQuestions(job);
}

function renderChatStatus() {
  if (state.chatPending) {
    els.chatStatusLine.textContent = "Assistant is processing your question. New messages are paused until this reply finishes.";
    return;
  }

  const rag = state.job?.rag || {};
  if (rag.status === "error" && rag.error) {
    els.chatStatusLine.textContent = rag.error;
    return;
  }

  if (rag.status === "ready") {
    els.chatStatusLine.textContent = "Assistant ready. Ask about findings, remediation paths, affected assets, or executive summaries.";
    return;
  }

  els.chatStatusLine.textContent = "Ask about findings, assets, exposure, or remediation.";
}

function render() {
  const job = state.job;
  const summary = job?.summary || {};
  const ragConfig = job?.rag?.config;
  const graph = job?.graph || {};

  if (ragConfig) {
    els.llmModel.value = ragConfig.llm_model || els.llmModel.value;
    els.llmEndpoint.value = ragConfig.llm_endpoint || els.llmEndpoint.value;
    els.embeddingModel.value = ragConfig.embedding_model || els.embeddingModel.value;
    els.crossEncoder.value = ragConfig.cross_encoder || els.crossEncoder.value;
    els.topK.value = ragConfig.top_k || els.topK.value;
    els.batchSize.value = ragConfig.batch_size || els.batchSize.value;
    els.semThreshold.value = ragConfig.sem_threshold || els.semThreshold.value;
    els.mmrLambda.value = ragConfig.mmr_lambda || els.mmrLambda.value;
    els.denseWeight.value = ragConfig.dense_weight || els.denseWeight.value;
    els.relThreshold.value = ragConfig.rel_threshold || els.relThreshold.value;
  }

  els.metricJob.textContent = job?.job_id || "Not started";
  els.metricAssets.textContent = String((summary.assets || []).length || 0);
  els.metricFindings.textContent = String(summary.total_findings || 0);
  
  if (els.modalContextJob) { els.modalContextJob.textContent = job?.job_id || "Not started"; }
  if (els.modalContextAssets) { els.modalContextAssets.textContent = String((summary.assets || []).length || 0); }
  if (els.modalContextFindings) { els.modalContextFindings.textContent = String(summary.total_findings || 0); }

  els.metricRag.textContent = state.chatPending
    ? "PROCESSING"
    : job?.rag?.status
      ? job.rag.status.toUpperCase()
      : "IDLE";
      
  if (els.navJobId) {
    els.navJobId.textContent = job?.job_id || "Not started";
  }
  
  if (els.overallStatus) {
    els.overallStatus.classList.remove("ready", "running", "error", "pending");
    if (state.busy || state.chatPending) {
      els.overallStatus.classList.add("running");
      if (els.overallStatusText) els.overallStatusText.textContent = "Processing";
    } else if (job?.job_id) {
      els.overallStatus.classList.add("ready");
      if (els.overallStatusText) els.overallStatusText.textContent = "Active";
    } else {
      els.overallStatus.classList.add("pending");
      if (els.overallStatusText) els.overallStatusText.textContent = "Awaiting input";
    }
  }

  renderSeverityBoard(summary);
  renderArtifacts(job);
  renderActivity(job);
  renderGraphSummary(job);
  renderChat(job);
  renderChatStatus();

  const scanReady = Boolean(job?.artifacts?.combined_report?.exists);
  const dashboardReady = Boolean(job?.artifacts?.dashboard_html?.exists);

  setStatus(els.scanStatus, scanReady ? "ready" : "idle");
  setStatus(els.dashboardStageStatus, dashboardReady ? "ready" : "idle");
  setStatus(els.artifactStatus, dashboardReady ? "ready" : scanReady ? "running" : "idle");
  setStatus(els.graphStatus, graph.status || "idle");
  setStatus(els.ragStatus, state.chatPending ? "running" : job?.rag?.status || "idle");

  updateControlState();
}

async function runStage(url, options) {
  setBusy(true);
  try {
    const payload = await apiRequest(url, options);
    if (payload.job) {
      state.job = payload.job;
      persistJobId(payload.job.job_id);
      if (payload.job?.source?.type === "upload") {
        clearUploadInputs();
      }
      render();
    }
    return payload.job;
  } catch (error) {
    toast(error.message);
    throw error;
  } finally {
    setBusy(false);
  }
}

async function ensureScanExists(options = {}) {
  const forceSourceRefresh = Boolean(options.forceSourceRefresh);
  if (!forceSourceRefresh && state.job?.artifacts?.combined_report?.exists) {
    return state.job;
  }
  return runStage("/api/jobs/scan", { method: "POST", body: buildStageForm() });
}

async function handleScan() {
  await runStage("/api/jobs/scan", { method: "POST", body: buildStageForm() });
  toast("Combined markdown report is ready.");
}

async function handleDashboard() {
  await ensureScanExists({ forceSourceRefresh: sourceSelectionChanged() });
  await runStage("/api/jobs/dashboard", {
    method: "POST",
    body: new URLSearchParams({ job_id: currentJobId() }),
  });
  toast("HTML dashboard generated.");
}

async function handleGraph() {
  await ensureScanExists({ forceSourceRefresh: sourceSelectionChanged() });
  const form = new URLSearchParams({
    job_id: currentJobId(),
    host_ip: els.hostIp.value.trim(),
    neo4j_uri: els.neo4jUri.value.trim(),
    neo4j_username: els.neo4jUsername.value.trim(),
    neo4j_password: els.neo4jPassword.value,
  });
  await runStage("/api/jobs/graph", { method: "POST", body: form });
  toast("Neo4j graph created successfully.");
}

async function handleInitRag() {
  await ensureScanExists({ forceSourceRefresh: sourceSelectionChanged() });
  const form = new URLSearchParams({
    job_id: currentJobId(),
    ...buildRagConfig(),
  });
  await runStage("/api/jobs/rag/init", { method: "POST", body: form });
  toast("RAG assistant is ready.");
}

async function handleChatSubmit(event) {
  event.preventDefault();
  if (state.busy || state.chatPending) {
    return;
  }

  const question = els.chatQuestion.value.trim();
  if (!question) {
    toast("Enter a question first.");
    return;
  }

  state.chatPending = true;
  state.pendingQuestion = question;
  els.chatQuestion.value = "";
  render();

  try {
    await ensureScanExists({ forceSourceRefresh: sourceSelectionChanged() });
    const payload = await apiRequest("/api/jobs/rag/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        job_id: currentJobId(),
        question,
        ...buildRagConfig(),
      }),
    });
    state.job = payload.job;
    persistJobId(payload.job.job_id);
  } catch (error) {
    els.chatQuestion.value = question;
    toast(error.message);
  } finally {
    state.chatPending = false;
    state.pendingQuestion = "";
    render();
  }
}

async function handleResetRag() {
  if (!currentJobId()) {
    return;
  }
  await runStage("/api/jobs/rag/reset", {
    method: "POST",
    body: new URLSearchParams({ job_id: currentJobId() }),
  });
  toast("Chat cleared.");
}

async function handleClearActivity() {
  if (!currentJobId()) {
    return;
  }
  await runStage("/api/jobs/activity/clear", {
    method: "POST",
    body: new URLSearchParams({ job_id: currentJobId() }),
  });
  toast("Activity log cleared.");
}

async function handleClearWorkbench() {
  const confirmed = window.confirm("Clear saved scans, reports, activity, and chat from this workbench?");
  if (!confirmed) {
    return;
  }

  setBusy(true);
  try {
    await apiRequest("/api/workbench/reset", { method: "POST" });
    state.job = null;
    state.chatPending = false;
    state.pendingQuestion = "";
    clearPersistedJobId();
    clearUploadInputs();
    applyDefaultConfig();
    render();
    toast("Workbench reset. You can start a completely new scan now.");
  } catch (error) {
    toast(error.message);
  } finally {
    setBusy(false);
  }
}

function bindTabs() {
  document.querySelectorAll(".tab").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((tab) => tab.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.remove("active"));
      button.classList.add("active");
      document.getElementById(button.dataset.tab).classList.add("active");
    });
  });
}

function bindSuggestionClicks() {
  document.addEventListener("click", (event) => {
    const button = event.target.closest(".suggestion-chip");
    if (!button || state.busy || state.chatPending) {
      return;
    }

    els.chatQuestion.value = button.dataset.question || "";
    els.chatForm.requestSubmit();
  });
}

function bindEvents() {
  els.runScan.addEventListener("click", handleScan);
  els.runDashboard.addEventListener("click", handleDashboard);
  els.runGraph.addEventListener("click", handleGraph);
  els.clearWorkbench.addEventListener("click", handleClearWorkbench);
  els.clearActivity.addEventListener("click", handleClearActivity);
  els.initRag.addEventListener("click", handleInitRag);
  els.resetRag.addEventListener("click", handleResetRag);
  els.chatForm.addEventListener("submit", handleChatSubmit);
  
  // Modal overlay events
  els.ragFab?.addEventListener("click", () => els.ragModal?.classList.add("open"));
  els.ragModalClose?.addEventListener("click", () => els.ragModal?.classList.remove("open"));
  els.ragModalBackdrop?.addEventListener("click", () => els.ragModal?.classList.remove("open"));
  
  bindTabs();
  bindSuggestionClicks();
}

async function bootstrap() {
  applyDefaultConfig();
  bindEvents();
  renderSeverityBoard({ severity_counts: {} });
  render();
  await loadJob(currentJobId());
}

bootstrap();
