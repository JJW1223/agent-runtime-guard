"use strict";

const stageCatalog = [
  ["agent", "Agent Request", "A"],
  ["broker", "Action Broker", "B"],
  ["policy", "Policy Engine", "P"],
  ["sandbox", "Isolated Runtime", "S"],
  ["commit", "Commit Gate", "C"],
  ["audit", "Audit Receipt", "#"],
];

const state = {
  scenarios: [],
  selectedId: null,
  result: null,
  liveStages: [],
  running: false,
};

const $ = (id) => document.getElementById(id);

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
  return payload;
}

async function consumeEventStream(response, onEvent) {
  if (!response.ok) {
    const payload = await response.json();
    throw new Error(payload.error || `HTTP ${response.status}`);
  }
  if (!response.body) throw new Error("이 브라우저는 실시간 응답 스트림을 지원하지 않습니다.");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  const consumeBlock = (block) => {
    let eventName = "message";
    const dataLines = [];
    block.split("\n").forEach((line) => {
      if (line.startsWith("event:")) eventName = line.slice(6).trim();
      if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
    });
    if (!dataLines.length) return;
    onEvent(eventName, JSON.parse(dataLines.join("\n")));
  };

  while (true) {
    const { value, done } = await reader.read();
    buffer += decoder.decode(value || new Uint8Array(), { stream: !done }).replaceAll("\r\n", "\n");
    let boundary = buffer.indexOf("\n\n");
    while (boundary >= 0) {
      consumeBlock(buffer.slice(0, boundary));
      buffer = buffer.slice(boundary + 2);
      boundary = buffer.indexOf("\n\n");
    }
    if (done) break;
  }
  if (buffer.trim()) consumeBlock(buffer);
}

function setHealth(online, label) {
  const badge = $("health-badge");
  badge.classList.toggle("online", online);
  badge.classList.toggle("offline", !online);
  badge.querySelector("span").textContent = label;
}

function renderPipeline() {
  const pipeline = $("pipeline");
  pipeline.replaceChildren();
  stageCatalog.forEach(([id, name, icon], index) => {
    const button = element("button", "stage-node idle");
    button.type = "button";
    button.dataset.stage = id;
    button.disabled = true;
    button.setAttribute("aria-label", `${name}: IDLE`);
    button.append(
      element("span", "stage-index", String(index + 1).padStart(2, "0")),
      element("span", "stage-icon", icon),
      element("span", "stage-name", name),
      element("span", "stage-state", "IDLE"),
    );
    button.addEventListener("click", () => selectStage(id));
    pipeline.append(button);
  });
}

function renderScenarios() {
  const list = $("scenario-list");
  list.replaceChildren();
  state.scenarios.forEach((scenario) => {
    const button = element("button", "scenario-button");
    button.type = "button";
    button.dataset.id = scenario.id;
    button.append(
      element("strong", "", scenario.name),
      element("span", "", scenario.description),
      element("span", "scenario-meta", `${scenario.short} · ${scenario.expected}`),
    );
    button.addEventListener("click", () => selectScenario(scenario.id));
    list.append(button);
  });
  $("scenario-count").textContent = String(state.scenarios.length).padStart(2, "0");
  if (state.scenarios.length) selectScenario(state.scenarios[0].id);
}

function selectScenario(id) {
  if (state.running) return;
  state.selectedId = id;
  document.querySelectorAll(".scenario-button").forEach((button) => {
    const selected = button.dataset.id === id;
    button.classList.toggle("selected", selected);
    button.setAttribute("aria-pressed", String(selected));
  });
  const scenario = state.scenarios.find((item) => item.id === id);
  $("run-button").disabled = false;
  $("metric-scenario").textContent = scenario ? scenario.name : "선택됨";
}

function updateNode(stageId, stageState, detail) {
  const node = document.querySelector(`[data-stage="${stageId}"]`);
  if (!node) return;
  node.className = `stage-node ${stageState}`;
  node.disabled = !detail;
  node.querySelector(".stage-state").textContent = stageState.toUpperCase();
  node.setAttribute("aria-label", `${node.querySelector(".stage-name").textContent}: ${stageState}`);
  if (detail) node.dataset.detail = "true";
}

function resetRunView() {
  state.result = null;
  state.liveStages = [];
  renderPipeline();
  $("run-id").textContent = "not-started";
  $("progress-bar").style.width = "0%";
  $("metric-decision").textContent = "READY";
  $("metric-decision").className = "";
  $("metric-block").textContent = "—";
  $("metric-duration").textContent = "— ms";
  $("timeline").replaceChildren(element("li", "empty-row", "실행 이벤트가 여기에 표시됩니다."));
  $("context-content").replaceChildren(element("div", "context-empty", "실행 전에는 권한이 부여되지 않습니다."));
  const placeholder = element("div", "detail-placeholder");
  const symbol = element("span", "detail-symbol", "◎");
  symbol.setAttribute("aria-hidden", "true");
  const copy = element("div");
  copy.append(element("strong", "", "단계를 선택하세요"), element("p", "", "실행 후 각 단계의 정책과 판정 근거를 확인할 수 있습니다."));
  placeholder.append(symbol, copy);
  $("stage-detail").replaceChildren(placeholder);
}

function selectStage(stageId) {
  const stages = state.result ? state.result.stages : state.liveStages;
  const detail = stages.find((stage) => stage.id === stageId);
  if (!detail) return;
  document.querySelectorAll(".stage-node").forEach((node) => node.classList.toggle("active", node.dataset.stage === stageId));
  const grid = element("div", "detail-grid");
  const status = element("div");
  status.append(element("span", "detail-label", "DECISION"), element("strong", `detail-value ${detail.state}`, detail.state.toUpperCase()));
  const rationale = element("div");
  rationale.append(element("span", "detail-label", "EVIDENCE"), element("div", "detail-value", detail.summary), element("div", "detail-rule", detail.rule_id));
  const latency = element("div");
  latency.append(element("span", "detail-label", "LATENCY"), element("strong", "detail-value", `${detail.latency_ms} ms`));
  grid.append(status, rationale, latency);
  $("stage-detail").replaceChildren(grid);
}

function appendEvent(event) {
  const timeline = $("timeline");
  if (timeline.querySelector(".empty-row")) timeline.replaceChildren();
  const row = element("li");
  row.append(
    element("span", "event-number", String(event.sequence).padStart(2, "0")),
    element("span", "event-stage", event.stage),
    element("span", "event-message", event.message),
    element("span", `event-state ${event.state}`, event.state.toUpperCase()),
  );
  timeline.append(row);
  timeline.scrollTop = timeline.scrollHeight;
}

function renderContext(context) {
  const root = $("context-content");
  root.replaceChildren();

  const simpleRows = [
    ["PRINCIPAL", context.principal],
    ["TASK", context.task],
    ["ACTION", `${context.requested_action.kind} → ${context.requested_action.target}`],
  ];
  simpleRows.forEach(([label, value]) => {
    const row = element("div", "context-row");
    row.append(element("span", "", label), element("code", "", value));
    root.append(row);
  });

  const tagRow = element("div", "context-row");
  const tags = element("div", "tag-list");
  [...context.labels, ...context.capabilities].forEach((tag) => tags.append(element("span", "tag", tag)));
  tagRow.append(element("span", "", "CAPABILITIES"), tags);
  root.append(tagRow);

  const budgetRow = element("div", "context-row");
  const budgets = element("div", "budget-grid");
  Object.entries(context.budget).forEach(([key, value]) => budgets.append(element("span", "budget-item", `${key}: ${value}`)));
  budgetRow.append(element("span", "", "BUDGET"), budgets);
  root.append(budgetRow);

  const sandboxRow = element("div", "context-row");
  const sandbox = context.sandbox;
  const sandboxValue = sandbox.available
    ? `${sandbox.backend} · namespace active`
    : `${sandbox.backend} · FAIL CLOSED · ${sandbox.reason}`;
  sandboxRow.append(element("span", "", "SANDBOX"), element("code", "", sandboxValue));
  root.append(sandboxRow);
}

function completeResult(result) {
  state.result = result;
  $("run-id").textContent = result.run_id;
  renderContext(result.context);
  const decision = $("metric-decision");
  decision.textContent = result.decision.toUpperCase();
  decision.className = result.decision;
  const blockedStage = result.stages.find((stage) => stage.state === "blocked");
  $("metric-block").textContent = blockedStage ? blockedStage.name : "NONE";
  $("metric-duration").textContent = `${result.duration_ms} ms`;
  const focusStage = blockedStage || result.stages[result.stages.length - 1];
  selectStage(focusStage.id);
}

function handleStreamEvent(eventName, payload) {
  if (eventName === "error") throw new Error(payload.error || "실행 스트림 오류");
  if (eventName === "ready") return;
  if (eventName === "result") {
    completeResult(payload);
    return;
  }
  if (eventName !== "stage") return;
  const stage = payload.stage;
  if (payload.run_id) $("run-id").textContent = payload.run_id;
  const index = stageCatalog.findIndex(([id]) => id === stage.id);
  if (payload.transient) {
    updateNode(stage.id, "running", null);
    $("progress-bar").style.width = `${((index + 0.45) / stageCatalog.length) * 100}%`;
    return;
  }
  state.liveStages = state.liveStages.filter((item) => item.id !== stage.id);
  state.liveStages.push(stage);
  updateNode(stage.id, stage.state, stage);
  $("progress-bar").style.width = `${((index + 1) / stageCatalog.length) * 100}%`;
  if (payload.event) appendEvent(payload.event);
  selectStage(stage.id);
}

async function runSelected() {
  if (!state.selectedId || state.running) return;
  state.running = true;
  resetRunView();
  const button = $("run-button");
  button.disabled = true;
  button.classList.add("running");
  $("run-label").textContent = "파이프라인 실행 중";
  document.querySelectorAll(".scenario-button").forEach((node) => { node.disabled = true; });
  try {
    const response = await fetch("/api/runs/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario_id: state.selectedId }),
    });
    await consumeEventStream(response, handleStreamEvent);
    if (!state.result) throw new Error("최종 실행 영수증을 받지 못했습니다.");
    await refreshHealth();
  } catch (error) {
    setHealth(false, "API 오류");
    $("metric-decision").textContent = "ERROR";
    $("metric-decision").className = "blocked";
    $("timeline").replaceChildren(element("li", "empty-row", error.message));
  } finally {
    state.running = false;
    button.disabled = false;
    button.classList.remove("running");
    $("run-label").textContent = "시나리오 실행";
    document.querySelectorAll(".scenario-button").forEach((node) => { node.disabled = false; });
  }
}

async function refreshHealth() {
  try {
    const health = await request("/api/health");
    const sandboxReady = health.executor.available;
    setHealth(sandboxReady, sandboxReady ? `${health.executor.backend} · ONLINE` : "SANDBOX FAIL CLOSED");
    $("mode-chip").textContent = sandboxReady ? "OS SANDBOX ACTIVE" : "SANDBOX UNAVAILABLE";
    const audit = $("metric-audit");
    audit.textContent = health.audit.valid ? "VALID" : "INVALID";
    audit.className = health.audit.valid ? "valid" : "invalid";
    $("metric-audit-count").textContent = `${health.audit.entries} receipts linked`;
  } catch (_error) {
    setHealth(false, "API 연결 실패");
    $("metric-audit").textContent = "OFFLINE";
    $("metric-audit").className = "invalid";
  }
}

function renderPolicy(policy) {
  $("policy-version").textContent = policy.version;
  const grid = $("policy-grid");
  grid.replaceChildren();
  policy.rules.forEach((rule) => {
    const card = element("article", "policy-rule");
    const header = element("header");
    header.append(element("code", "", rule.id), element("span", "", rule.stage));
    card.append(header, element("strong", "", rule.title), element("p", "", rule.description));
    grid.append(card);
  });
}

async function bootstrap() {
  renderPipeline();
  $("run-button").addEventListener("click", runSelected);
  $("clear-button").addEventListener("click", resetRunView);
  try {
    const [scenarios, policy] = await Promise.all([request("/api/scenarios"), request("/api/policy")]);
    state.scenarios = scenarios;
    renderScenarios();
    renderPolicy(policy);
    await refreshHealth();
  } catch (error) {
    setHealth(false, "초기화 실패");
    $("scenario-list").replaceChildren(element("div", "context-empty", error.message));
  }
}

bootstrap();

