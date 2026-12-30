// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

import * as api from "./api.js";
import { callChart } from "./chart.js";
import { composer } from "./composer.js";
import { byId, el, render } from "./dom.js";
import * as model from "./model.js";
import * as profile from "./profile.js";
import * as timing from "./timing.js";

const statusInterval = 2000;
const processInterval = 6000;
const watchTTL = "15m";
const maxListed = 200;
const maxCalls = 2000;
const callWindow = 5 * 60 * 1000;
const timingSeconds = 20;
// A slow value can be rare.
const maxTimingSeconds = 60;
const timingInterval = 1000;
const maxTimed = 100;
/** Calls a second from which timing a function costs too much and shows too few whole requests. */
const maxTimedRate = 1000;
const maxRanked = 10;
/** The profiler reports every 5 seconds, so the last calls get their CPU time later. */
const profileDelay = 7000;
/** OBI reports calls in batches. */
const callDelay = 3000;
/** Fewer samples say little about a function. */
const minimumSamplesTime = 200e6;

const state = {
  instances: [],
  problems: new Map(),
  processes: [],
  rules: [],
  service: "",
  serviceReady: false,
  adding: false,
  processQuery: "",
  /** Functions of the selected service: { symbol, group, name, own }. */
  functions: null,
  functionsError: "",
  /** Whether the executable has addresses instead of names. */
  stripped: false,
  query: "",
  libraries: false,
  symbol: "",
  signature: null,
  signatureError: "",
  signatures: new Map(),
  observed: null,
  calls: new Map(),
  callView: "recent",
  /** What the selected service ran on the CPU, or null without samples. */
  profile: null,
  profilerActive: false,
  /** The last measurement of where a service's requests spend their time. */
  timing: null,
  /** The condition to fill in once the form of the opened function is there. */
  target: null,
  busy: new Set(),
  confirming: "",
};

const services = () => model.groupServices(state.processes.filter((process) => process.ready || isStarted(process)));
const selectedService = () => services().find((service) => service.key === state.service);
const running = () => model.activities(state.rules);
const instancesOf = (service) => state.instances.filter((instance) => service.processes.some((process) => process.instance === instance));
const processesOn = (service, instance) => service.processes.filter((process) => process.instance === instance);
const plural = (count, noun) => `${count.toLocaleString()} ${noun}${count === 1 ? "" : /(s|ch)$/.test(noun) ? "es" : "s"}`;

function runsIn(item, service) {
  if (item.services.length) return item.services.includes(service.key);
  return item.results.some((result) => service.processes.some((process) => process.pid === result.pid && process.instance === result.instance));
}

// ---- Loading

/** Asks every instance, and keeps the answers of the ones that respond. */
async function fromInstances(instances, request) {
  const answers = await Promise.all(instances.map(async (instance) => {
    try {
      const answer = await request(instance);
      state.problems.delete(instance.base);
      return { instance, answer };
    } catch (error) {
      state.problems.set(instance.base, `${instance.name || "OBI"}: ${error.message}`);
      return null;
    }
  }));
  return answers.filter(Boolean);
}

async function loadInstances() {
  const listed = await api.listInstances();
  const known = new Map(state.instances.map((instance) => [instance.base, instance]));
  // Processes refer to their instance, so an instance that is still there keeps its object.
  state.instances = await Promise.all(listed.instances.map(async (instance) => {
    const current = Object.assign(known.get(instance.base) || {}, instance);
    current.actions ||= (await api.get(current, "/capabilities").catch(() => ({}))).actions;
    return current;
  }));
  const bases = new Set(listed.instances.map(({ base }) => base));
  for (const base of state.problems.keys()) if (!bases.has(base)) state.problems.delete(base);
  for (const { obi, error } of listed.errors || []) state.problems.set(`unavailable ${obi}`, `${obi}: ${error}`);
}

async function loadProcesses() {
  await loadInstances();
  const answers = await fromInstances(state.instances, (instance) => api.get(instance, "/processes"));
  state.processes = answers.flatMap(({ instance, answer }) => answer.processes.map((process) => ({ ...process, instance })));
}

async function loadRules() {
  const answers = await fromInstances(state.instances, (instance) => api.get(instance, "/rules"));
  state.rules = model.mergeRules(answers.map(({ instance, answer }) => ({ instance, rules: answer.rules })));
  for (const { function: symbol, function_name: name } of state.rules.flatMap((rule) => [...rule.probes, ...rule.action_results])) {
    if (name) model.learnNames({ [symbol]: name });
  }
}

async function loadFunctions() {
  const service = selectedService();
  const { key } = service;
  const answers = await fromInstances(instancesOf(service), (instance) => (
    api.get(instance, "/symbols", { service: model.pidSelector(processesOn(service, instance)) })
  ));
  if (state.service !== key) return;
  const processes = answers.flatMap(({ answer }) => answer.processes);
  const module = processes.find((process) => process.module)?.module || "";
  const language = service.language || (module ? "go" : "");
  for (const process of processes) model.replaceNames(process.names);
  const own = processes.some((process) => process.own_symbols) ? new Set(processes.flatMap((process) => process.own_symbols || [])) : null;
  const symbols = [...new Set(processes.flatMap((process) => process.symbols))].sort();
  state.functions = symbols.map((symbol) => ({ symbol, ...model.splitSymbol(symbol, language), own: model.isOwnCode(symbol, language, module, own) }));
  state.stripped = processes.some((process) => process.stripped);
  if (own) state.functions.sort((a, b) => a.group.localeCompare(b.group) || a.name.localeCompare(b.name));
  state.functionsError = symbols.length ? "" : processes.find((process) => process.error)?.error || "OBI found no functions in this service.";
}

async function loadProfile() {
  const service = selectedService();
  if (!service?.ready || !state.functions) return;
  const answers = await fromInstances(instancesOf(service), (instance) => (
    api.get(instance, "/profile", { service: model.pidSelector(processesOn(service, instance)) })
  ));
  if (state.service !== service.key || !state.functions) return;
  state.profilerActive = answers.some(({ answer }) => answer.profiler_active);
  state.profile = profile.readProfile(answers.flatMap(({ answer }) => answer.processes || []), state.functions, service.language);
}

const signatureKey = (service, symbol) => `${service.key} ${symbol}`;

async function fetchSignature(service, symbol) {
  const answers = await fromInstances(instancesOf(service), (instance) => (
    api.get(instance, "/signature", { service: model.pidSelector(processesOn(service, instance)), function: symbol })
  ));
  const processes = answers.flatMap(({ answer }) => answer.processes);
  const signature = processes.find((process) => process.signature)?.signature || null;
  state.signatures.set(signatureKey(service, symbol), signature);
  return processes;
}

/** Changes started elsewhere name their arguments only by position until this loads. */
async function loadRunningSignatures() {
  const missing = running().filter((item) => item.action)
    .map((item) => ({ service: services().find((service) => runsIn(item, service)), symbol: item.function }))
    .filter(({ service, symbol }) => service && !state.signatures.has(signatureKey(service, symbol)));
  await Promise.all(missing.map(({ service, symbol }) => fetchSignature(service, symbol)));
}

function describe(item) {
  const service = services().find((candidate) => runsIn(item, candidate));
  return model.describeAction(item.action, service ? state.signatures.get(signatureKey(service, item.function)) : null);
}

async function loadSignature() {
  const { symbol } = state;
  const processes = await fetchSignature(selectedService(), symbol);
  if (state.symbol !== symbol) return;
  state.signature = processes.find((process) => process.signature)?.signature || null;
  state.signatureError = state.signature ? "" : processes.find((process) => process.error)?.error || "";
}

async function loadCalls() {
  const { symbol } = state;
  const service = selectedService();
  if (!symbol || !service || !watchOf(service, symbol)) {
    state.observed = null;
    return;
  }
  const answers = await fromInstances(instancesOf(service), (instance) => (
    api.get(instance, "/calls", { service: model.pidSelector(processesOn(service, instance)), function: symbol })
  ));
  if (state.symbol !== symbol) return;
  const probes = answers.flatMap(({ instance, answer }) => answer.functions.map((probe) => ({ ...probe, instance })));
  const label = (probe) => (calls) => calls.map((call) => ({
    ...call, id: `${probe.instance.base}|${probe.pid}|${probe.since}|${call.sequence}`,
    time: Date.parse(call.ended_at), node: probe.instance.name, pid: probe.pid,
  }));
  for (const probe of probes) {
    for (const call of label(probe)(probe.recent)) state.calls.set(call.id, call);
  }
  const kept = [...state.calls.values()].filter((call) => call.time > Date.now() - callWindow).sort((a, b) => b.time - a.time).slice(0, maxCalls);
  state.calls = new Map(kept.map((call) => [call.id, call]));
  state.observed = {
    count: probes.reduce((sum, probe) => sum + probe.count, 0),
    since: Math.min(...probes.map((probe) => Date.parse(probe.since)), ...kept.map((call) => call.time)),
    recent: probes.flatMap((probe) => label(probe)(probe.recent)).sort((a, b) => b.time - a.time),
    slowest: [...new Map([...kept, ...probes.flatMap((probe) => label(probe)(probe.slowest))].map((call) => [call.id, call])).values()].sort((a, b) => b.duration_ns - a.duration_ns).slice(0, 20),
  };
}

// ---- Changing what runs

/** Whether a rule makes OBI observe the process, which takes a while to attach. */
const isStarted = (process) => state.rules.some((rule) => (
  rule.selected.some((selected) => selected.pid === process.pid && selected.instance === process.instance)
));

const watchOf = (service, symbol) => running().find((item) => item.kind === "watch" && runsIn(item, service)
  && (item.function === symbol || item.results.some((result) => result.function === symbol)));
const actionOf = (service, symbol) => running().find((item) => item.action && item.function === symbol && runsIn(item, service));

function toast(message, isError = false) {
  const node = byId("toast");
  node.textContent = message;
  node.className = isError ? "error" : "";
  node.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { node.hidden = true; }, isError ? 12000 : 5000);
}

/** Runs one change at a time for each key, then shows the state that OBI reports. */
async function change(key, work, done) {
  if (state.busy.has(key)) return;
  state.busy.add(key);
  draw();
  try {
    await work();
    if (done) toast(done);
  } catch (error) {
    toast(error.message, true);
  } finally {
    state.busy.delete(key);
    await loadRules();
    draw();
  }
}

async function applyRule(service, id, body, ttl, selector = model.durableSelector(service.processes)) {
  const outcomes = await Promise.allSettled(instancesOf(service).map((instance) => (
    api.putRule(instance, id, { service: selector || model.pidSelector(processesOn(service, instance)), ...body }, ttl)
  )));
  const failed = outcomes.filter((outcome) => outcome.status === "rejected");
  if (failed.length === outcomes.length) throw failed[0]?.reason || new Error("The service is no longer running.");
  if (failed.length) toast(`Not applied on ${plural(failed.length, "node")}: ${failed[0].reason.message}`, true);
  const results = outcomes.flatMap(({ value }) => [...(value?.probes || []), ...(value?.actions || [])]);
  const error = results.find((result) => result.status === "error");
  if (error) throw new Error(error.error);
}

const startWatching = (service, symbol) => applyRule(service, model.ruleID("watch", service, symbol), {
  spans: [{ name: model.splitSymbol(symbol, service.language).name, on: { function_span: symbol } }],
}, watchTTL);

function startObserving(candidate) {
  const service = { name: candidate.name, key: candidate.key, processes: candidate.processes };
  const selector = candidate.durable ? model.durableSelector(candidate.processes) : null;
  return change(`start ${candidate.key}`, () => applyRule(service, model.ruleID("start", service, ""), { instrument: true }, undefined, selector),
    `OBI is attaching to ${candidate.name}. It appears under Services.`);
}

function watch(service, symbol) {
  return change(`watch ${symbol}`, async () => {
    await startWatching(service, symbol);
    await loadRules();
    await loadCalls();
  });
}

/**
 * The newest probe on a function runs first. A watch older than the change would
 * read arguments that the change already replaced, so this page renews its own.
 */
async function watchAhead(service, symbol, watching) {
  if (watching.rule.id !== model.ruleID("watch", service, symbol)) return;
  for (let tries = 0; tries < 20 && actionOf(service, symbol)?.status !== "attached"; tries++) {
    await new Promise((resolve) => { setTimeout(resolve, 500); });
    await loadRules();
  }
  await loadCalls();
  await Promise.all(watching.rule.instances.map((instance) => api.deleteRule(instance, watching.rule.id)));
  await startWatching(service, symbol);
}

const pause = (milliseconds) => new Promise((resolve) => { setTimeout(resolve, milliseconds); });

/** Puts a span on many functions for a short time, and keeps their calls. */
async function timeFunctions(service, functions) {
  const id = model.ruleID("time", service, "");
  const run = {
    service: service.key, phase: "attaching", view: "slow", recording: timing.createRecording(), requests: [], endsAt: 0,
    extended: false, failed: 0, busy: new Set(), error: "", cancelled: false,
  };
  state.timing = run;
  draw();
  const instances = instancesOf(service);
  const spans = model.spansFor(functions);
  const put = async () => {
    const outcomes = await Promise.allSettled(instances.map((instance) => api.putRule(instance, id, {
      service: model.pidSelector(processesOn(service, instance)),
      spans: spans.filter((span) => !run.busy.has(span.on.function_span)),
    }, "3m")));
    const answers = outcomes.flatMap(({ value }) => value || []);
    if (!answers.length) throw outcomes[0]?.reason || new Error("The service is no longer running.");
    return answers;
  };
  try {
    const answers = await put();
    const probes = answers.flatMap((answer) => answer.probes || []);
    const timed = new Set(probes.filter((probe) => probe.status !== "error").map((probe) => probe.function));
    run.failed = new Set(probes.map((probe) => probe.function).filter((name) => !timed.has(name))).size;
    if (probes.length && probes.every((probe) => probe.status === "error")) throw new Error(probes[0].error);
    const started = Date.now();
    const latest = started + maxTimingSeconds * 1000;
    Object.assign(run, { phase: "running", endsAt: started + timingSeconds * 1000 });
    while (!run.cancelled) {
      if (run.extended || Date.now() >= run.endsAt) {
        if (Date.now() >= latest || !timing.needsMoreCalls(run.requests)) break;
        Object.assign(run, { extended: true, endsAt: latest });
      }
      await pause(timingInterval);
      // Without the update, the busy functions only stay timed until the end.
      if (await readTimedCalls(run, service)) await put().catch(() => {});
      drawTiming();
    }
    // The requests that already began can still finish.
    const until = timing.lastCallEnd(run.recording);
    await pause(state.profile ? profileDelay : callDelay);
    await readTimedCalls(run, service, until);
  } catch (error) {
    run.error = error.message;
  } finally {
    await fromInstances(instances, (instance) => api.deleteRule(instance, id));
    // The clues name arguments as the source code does.
    const clues = [...Map.groupBy(run.requests.flatMap((request) => request.calls), (call) => call.function)].filter(([, calls]) => timing.slowValue(calls));
    await Promise.all(clues.map(([symbol]) => fetchSignature(service, symbol)));
    run.phase = "done";
    await loadRules();
    draw();
  }
}

/** Returns whether it found functions that are called too often to go on timing them. */
async function readTimedCalls(run, service, until) {
  const answers = await fromInstances(instancesOf(service), (instance) => (
    api.get(instance, "/calls", { service: model.pidSelector(processesOn(service, instance)) })
  ));
  const before = run.busy.size;
  const probes = answers.flatMap(({ instance, answer }) => answer.functions.map((probe) => ({ ...probe, process: `${instance.base}|${probe.pid}` })));
  for (const { function: name, since, count } of probes) {
    const seconds = Math.max(1, (Date.now() - Date.parse(since)) / 1000);
    if (count / seconds > maxTimedRate) run.busy.add(name);
  }
  const kept = probes.filter((probe) => !run.busy.has(probe.function));
  for (const [process, group] of Map.groupBy(kept, (probe) => probe.process)) timing.recordCalls(run.recording, process, group);
  run.requests = timing.toRequests(run.recording, until, run.busy);
  return run.busy.size > before;
}

function openTimed(service, symbol, clue) {
  navigate(service.key, symbol);
  state.target = clue && { symbol, ...clue };
  if (!watchOf(service, symbol)) watch(service, symbol);
}

function applyAction(service, symbol, action, message) {
  const existing = actionOf(service, symbol);
  const id = existing?.rule.id || model.ruleID("change", service, symbol);
  return change(`action ${symbol}`, async () => {
    await applyRule(service, id, { spans: existing?.rule.spans, actions: [action] }, action.ttl, existing?.rule.service);
    // The calls show whether the change helps.
    await loadRules();
    const watching = watchOf(service, symbol);
    if (!watching) await startWatching(service, symbol);
    else if (!action.dry_run) await watchAhead(service, symbol, watching);
  }, message);
}

function stop(item, message) {
  return change(`stop ${item.rule.key}`, async () => {
    await Promise.all(item.rule.instances.map((instance) => api.deleteRule(instance, item.rule.id)));
  }, message);
}

function stopAll() {
  const rules = state.rules.filter((rule) => rule.editable);
  return change("stop all", () => Promise.all(rules.flatMap((rule) => (
    rule.instances.map((instance) => api.deleteRule(instance, rule.id))
  ))), "Everything is stopped. The services behave as they did before.");
}

function stopButton(item, label, message) {
  if (!item.rule.editable) return el("span", { class: "muted" }, "Remove it from OBI's configuration file");
  const key = `stop ${item.rule.key}`;
  return el("button", {
    type: "button", class: item.kind === "live" ? "undo" : "", "data-focus": key, disabled: state.busy.has(key),
    onclick: () => stop(item, message),
  }, state.busy.has(key) ? "Stopping…" : label);
}

const undoButton = (item) => (item.kind === "live"
  ? stopButton(item, "Undo", `${model.fullName(item.function)} behaves as before.`) : stopButton(item, "Discard", "Preview discarded."));
const remaining = (item) => (item.expiresAt ? `${model.formatRemaining(Date.parse(item.expiresAt) - Date.now())} left` : "no time limit");

// ---- Navigation

function readLocation() {
  const parameters = new URLSearchParams(location.hash.slice(1));
  state.adding = parameters.has("add");
  select(parameters.get("service") || "", parameters.get("function") || "");
}

function navigate(service, symbol = "") {
  const parameters = new URLSearchParams();
  if (service) parameters.set("service", service);
  if (symbol) parameters.set("function", symbol);
  location.hash = parameters.toString();
}

function select(service, symbol) {
  const serviceChanged = service !== state.service;
  const symbolChanged = serviceChanged || symbol !== state.symbol;
  if (serviceChanged) {
    Object.assign(state, { service, serviceReady: false, profile: null, functions: null, functionsError: "", stripped: false, query: "" });
    byId("search").value = "";
  }
  if (symbolChanged) {
    Object.assign(state, { symbol, signature: null, signatureError: "", observed: null, calls: new Map(), callView: "recent" });
    composer.reset();
  }
  document.body.dataset.view = symbol ? "function" : service ? "service" : "home";
  if (serviceChanged) state.pendingFunctions = Boolean(service);
  if (symbolChanged) state.pendingSignature = Boolean(symbol);
  draw();
  loadSelection();
}

/** Loads what the selection needs, once the service is known. */
async function loadSelection() {
  const service = selectedService();
  if (!service) return;
  // A runtime such as Node.js lists its functions only after OBI attached to it.
  if (service.ready && (!state.serviceReady || state.functions?.length === 0)) {
    state.pendingFunctions = true;
    state.pendingSignature = Boolean(state.symbol);
  }
  state.serviceReady = service.ready;
  const work = [];
  if (state.pendingFunctions) {
    state.pendingFunctions = false;
    work.push(loadFunctions().then(loadProfile).catch((error) => { state.functionsError = error.message; }));
  }
  if (state.pendingSignature) {
    state.pendingSignature = false;
    work.push(loadSignature().then(draw), loadCalls());
  }
  if (!work.length) return;
  await Promise.all(work);
  draw();
}

function openItem(item) {
  const service = services().find((candidate) => runsIn(item, candidate));
  if (service) navigate(service.key, item.kind !== "timing" && item.results.length > 1 ? item.results[0].function : item.function);
}

// ---- Drawing

function drawStatus() {
  const problems = [...state.problems.values()];
  byId("connection").textContent = state.instances.length
    ? `Connected to ${state.instances.length === 1 ? state.instances[0].name || "OBI" : plural(state.instances.length, "node")}` : "Not connected";
  byId("problem").hidden = !problems.length;
  byId("problem").textContent = problems.length ? `OBI does not answer. ${problems.join(" · ")}` : "";
}

function drawLive() {
  const items = running().filter((item) => item.kind === "live");
  byId("live").hidden = !items.length;
  render(byId("live"), items.map((item) => el("div", { class: "live-row" },
    el("button", { type: "button", class: "link", "data-focus": `open ${item.rule.key}`, onclick: () => openItem(item) },
      el("strong", {}, item.status === "attached" ? "Changed" : item.status === "error" ? "Problem" : "Starting"),
      ` ${model.fullName(item.function)}`),
    el("span", {}, describe(item)),
    el("span", { class: "count" }, item.error || `${item.matched.toLocaleString()} of ${plural(item.calls, "call")} changed`),
    el("span", { class: "count" }, remaining(item)),
    undoButton(item))));
}

function drawServices() {
  const observed = services();
  const items = running();
  const row = (service) => {
    const kinds = new Set(items.filter((item) => runsIn(item, service)).map((item) => item.kind));
    const note = kinds.has("live") ? "changed" : kinds.has("preview") ? "preview" : kinds.has("watch") ? "watching" : service.ready ? "" : "starting";
    return el("button", {
      type: "button", "data-focus": service.key, "aria-current": service.key === state.service && "true",
      onclick: () => navigate(service.key),
    }, el("strong", {}, service.name),
    el("span", { class: "muted" }, [service.namespace, service.language, service.processes.length > 1 && `${service.processes.length} processes`].filter(Boolean).join(" · ")),
    note && el("span", { class: `mark ${note}` }, note));
  };
  render(byId("services"),
    el("h2", {}, "Services"),
    observed.map(row),
    !observed.length && el("p", { class: "muted" }, state.instances.length ? "OBI is not observing any service yet." : "Waiting for OBI…"),
    el("button", {
      type: "button", class: "link", "data-focus": "add",
      onclick: () => { location.hash = "add"; },
    }, "Add a service"));
}

function drawAdd() {
  byId("add").hidden = !state.adding;
  if (!state.adding) return;
  const candidates = model.candidateProcesses(state.processes, isStarted);
  const found = model.searchCandidates(candidates, state.processQuery);
  const shown = found.slice(0, maxListed);
  byId("process-count").textContent = state.processQuery
    ? `${plural(found.length, "match")}${found.length > shown.length ? `, showing the first ${shown.length}` : ""}`
    : `${found.length} of ${plural(candidates.length, "process")} listen on a port or belong to a workload. Search to find the others.`;
  const several = state.instances.length > 1;
  render(byId("process-list"), shown.length > 0 && el("table", {},
    el("thead", {}, el("tr", {}, ["Process", "Port", "Process ID", several && "Node", ""].filter((name) => name !== false).map((name) => el("th", {}, name)))),
    el("tbody", {}, shown.map((candidate) => {
      const key = `start ${candidate.key}`;
      return el("tr", {},
        el("td", {}, el("strong", {}, candidate.workload || candidate.name),
          el("div", { class: "muted" }, [candidate.namespace, candidate.executable].filter(Boolean).join(" · "))),
        el("td", {}, candidate.ports.join(", ")),
        el("td", { class: "count" }, candidate.processes.length > 3 ? plural(candidate.processes.length, "process") : candidate.processes.map((process) => process.pid).join(", ")),
        several && el("td", {}, [...new Set(candidate.processes.map((process) => process.instance.name))].join(", ")),
        el("td", {}, el("button", { type: "button", "data-focus": key, disabled: state.busy.has(key), onclick: () => startObserving(candidate) },
          state.busy.has(key) ? "Starting…" : "Start")));
    }))));
}

function drawFunctions() {
  byId("functions").hidden = !state.service;
  if (!state.service) return;
  const service = selectedService();
  byId("service-name").textContent = service?.name || state.service.split("/").pop();
  const list = byId("function-list");
  if (!state.functions) {
    byId("function-count").textContent = "";
    const message = state.functionsError || (service ? "Reading its functions…" : state.processes.length ? "This service is not running, or OBI is still attaching to it." : "Waiting for OBI…");
    render(list, el("p", { class: "muted" }, message));
    return;
  }

  const scoped = state.functions.filter((item) => item.own || state.libraries);
  const found = model.searchSymbols(scoped, state.query);
  const shown = found.slice(0, maxListed);
  byId("function-count").textContent = found.length > shown.length
    ? `First ${shown.length} of ${plural(found.length, "function")}. Type to narrow them down.` : plural(found.length, "function");

  const marks = new Map();
  if (service) {
    for (const item of running().filter((candidate) => candidate.kind !== "timing" && runsIn(candidate, service)).reverse()) {
      for (const name of [item.function, ...item.results.map((result) => result.function)]) marks.set(name, item.kind);
    }
  }
  const groups = new Map();
  for (const item of shown) groups.set(item.group, [...(groups.get(item.group) || []), item]);
  const hidden = state.functions.length - scoped.length;
  render(list,
    state.functionsError && el("p", { class: "muted" }, state.functionsError),
    state.stripped && el("p", { class: "muted" }, "This executable was stripped of its names, so functions show their address in the file."),
    !found.length && hidden > 0 && el("p", { class: "muted" }, `No match in the service's own code. ${plural(hidden, "function")} in libraries and the runtime are not searched.`),
    [...groups].map(([group, items]) => el("section", {},
      group && el("h3", { title: group }, el("bdi", {}, group)),
      items.map((item) => el("button", {
        type: "button", title: model.fullName(item.symbol), "data-focus": item.symbol, "aria-current": item.symbol === state.symbol && "true",
        onclick: () => navigate(state.service, item.symbol),
      }, el("code", {}, item.name),
      marks.has(item.symbol) && el("span", { class: `mark ${markName(marks.get(item.symbol))}` }, markName(marks.get(item.symbol)))))))
  );
}

const markName = (kind) => ({ live: "changed", preview: "preview", watch: "watching" })[kind];

const serviceName = (item) => services().find((service) => runsIn(item, service))?.name || item.rule.id;

function drawOverview() {
  const items = running();
  byId("overview").hidden = Boolean(state.symbol) || state.adding || Boolean(state.service && !items.length);
  if (byId("overview").hidden) return;
  if (!items.length) {
    render(byId("overview"),
      el("h1", {}, "Nothing is instrumented by hand"),
      el("p", {}, "The services run as they were built. From here you can look inside one, or change what it does, without a restart."),
      el("ol", { class: "steps" },
        el("li", {}, el("strong", {}, "Find the function."), " Choose a service, then search its functions."),
        el("li", {}, el("strong", {}, "Watch its calls."), " See how long each one takes and with which values."),
        el("li", {}, el("strong", {}, "Contain the problem."), " Skip the bad calls or replace an argument. Preview it first, and undo it with one click.")));
    return;
  }

  const editable = state.rules.filter((rule) => rule.editable).length;
  const confirming = state.confirming === "all";
  const status = (item) => {
    if (item.error) return el("span", { class: "error" }, item.error);
    if (item.kind === "service") return item.results.length ? "Observed" : "No matching process";
    if (item.kind === "timing") return `${plural(item.results.length, "function")}`;
    if (item.status !== "attached") return item.status;
    return item.kind === "watch" ? "Watching" : `${item.matched.toLocaleString()} of ${plural(item.calls, "call")} ${item.kind === "live" ? "changed" : "would change"}`;
  };
  render(byId("overview"),
    el("div", { class: "heading" },
      el("h1", {}, "Running now"),
      editable > 1 && el("button", {
        type: "button", class: confirming ? "undo" : "", "data-focus": "stop-all", disabled: state.busy.has("stop all"),
        onclick: () => {
          state.confirming = confirming ? "" : "all";
          if (confirming) stopAll();
          else setTimeout(() => { state.confirming = ""; draw(); }, 4000);
          draw();
        },
      }, confirming ? `Stop all ${editable}, including those of others?` : "Stop everything")),
    el("div", { class: "table" }, el("table", {},
      el("thead", {}, el("tr", {}, ["Function or service", "What it does", "Status", "Started by", "Time", ""].map((name) => el("th", {}, name)))),
      el("tbody", {}, items.map((item) => el("tr", { class: item.kind },
        el("td", {}, el("button", { type: "button", class: "link", "data-focus": `open ${item.rule.key} ${item.function}`, onclick: () => openItem(item) }, item.function ? el("code", { title: item.function }, model.fullName(item.function)) : serviceName(item)),
          el("div", { class: "muted" }, item.services.map((key) => key.replace(/^\//, "")).join(", "))),
        el("td", {}, item.kind === "service" ? "OBI observes this service" : item.kind === "timing" ? "Times its functions" : item.kind === "watch" ? "Records calls as spans" : `${item.kind === "live" ? "" : "Preview. "}${describe(item)}`),
        el("td", {}, status(item)),
        el("td", {}, model.ruleOwner(item.rule)),
        el("td", { class: "count" }, remaining(item)),
        el("td", {}, item.kind === "live" ? undoButton(item) : stopButton(item, "Stop", "Stopped.")))))),
    ));
}

/** The functions that a measurement would cover: the ones that the search shows. */
const timeable = () => model.searchSymbols((state.functions || []).filter((item) => item.own || state.libraries), state.query)
  .filter(({ symbol }) => symbol !== "main.main");

function drawTiming() {
  const service = selectedService();
  byId("timing").hidden = !service || Boolean(state.symbol) || state.adding || !state.functions?.length;
  if (byId("timing").hidden) return;
  const run = state.timing?.service === service.key ? state.timing : null;
  const active = state.profile && timeable().length > maxTimed ? profile.activeFunctions(state.profile).filter(({ symbol }) => symbol !== "main.main").slice(0, maxTimed) : [];
  const functions = active.length ? active : timeable();
  const running = state.timing && state.timing.phase !== "done";
  const start = (label) => el("button", {
    type: "button", class: run ? "" : "primary", "data-focus": "time", disabled: running || !functions.length || functions.length > maxTimed,
    onclick: () => timeFunctions(service, functions),
  }, label);
  const tooMany = functions.length > maxTimed && el("p", { class: "error" },
    `${plural(functions.length, "function")} are too many to time at once. ${state.stripped
      ? "Run the OpenTelemetry eBPF profiler next to OBI, so that this page can choose the ones that matter." : `Search for a package to choose at most ${maxTimed}.`}`);

  if (!run) {
    render(byId("timing"),
      el("h1", {}, "Where does the time go?"),
      el("p", {}, `Not sure which function to look at? OBI can time them for ${timingSeconds} seconds, or up to ${maxTimingSeconds} when slow calls are rare, and show where the slow requests spend their time. This adds spans to your traces while it runs.`),
      tooMany, start(`Time ${active.length ? "the " : ""}${plural(functions.length, "function")}${active.length ? " that worked or waited lately" : ""}`));
    return;
  }
  if (run.phase !== "done") {
    render(byId("timing"),
      el("h1", {}, "Where does the time go?"),
      el("p", { role: "status" }, run.phase === "attaching" ? "Attaching to the functions…"
        : `${run.cancelled || run.endsAt <= Date.now() ? "Finishing" : `${run.extended ? "Up to " : ""}${Math.ceil((run.endsAt - Date.now()) / 1000)} seconds left`}. ${plural(timing.servedRequests(run.requests).length, "request")} so far.`),
      run.extended && el("p", { class: "muted" }, "One value looks slow, but too few calls had it to be sure. Timing continues until more of them arrive."),
      el("button", { type: "button", "data-focus": "time-stop", disabled: run.phase === "attaching" || run.cancelled, onclick: () => { run.cancelled = true; drawTiming(); } }, "Finish now"));
    return;
  }

  const heading = el("div", { class: "heading" }, el("h1", {}, "Where the time goes"), start("Time again"));
  if (run.error || !run.requests.length) {
    render(byId("timing"), heading, tooMany, el("p", { class: run.error ? "error" : "" }, run.error
      || (run.busy.size ? "These functions run too often to time them this way." : "No request called any of these functions. Try again while the service handles requests.")));
    return;
  }
  render(byId("timing"), heading, tooMany, ...ranking(run, service));
}

/** Tells work from waiting, for calls that the profiler covered. */
function spentHow(calls) {
  const share = profile.cpuShare(calls, (call) => call.own);
  if (share === null) return null;
  return el("div", { class: "muted" }, share < 0.2 ? "mostly waiting" : share > 0.6 ? "mostly on the CPU" : `${Math.round(share * 100)}% on the CPU`);
}

/** Names what a function waits for. This also helps to recognize one that has no name. */
function waitNote(symbol) {
  const name = state.profile && profile.waitsIn(state.profile, symbol);
  return name ? el("div", { class: "muted" }, "waits in ", el("code", {}, name)) : null;
}

/** Without names, a library function such as sleep looks like the service's own, and its caller tells where to look. */
function callerNote(symbol, calls) {
  const caller = model.isAddress(symbol) && timing.mainCaller(calls);
  return caller ? el("div", { class: "muted" }, "called by ", el("code", {}, caller)) : null;
}

function drawCPU() {
  const service = selectedService();
  byId("cpu").hidden = !service || Boolean(state.symbol) || state.adding || !state.functions?.length;
  if (byId("cpu").hidden) return;
  if (!state.profile?.total) {
    render(byId("cpu"), el("p", { class: "muted" }, state.profilerActive
      ? "The profiler has not seen this service on the CPU in the last 2 minutes."
      : "To also see what uses the CPU, run the OpenTelemetry eBPF profiler next to OBI and let it send its data there."));
    return;
  }
  const ranked = profile.rankCPU(state.profile, state.libraries).filter((item) => item.share >= 0.005);
  const other = state.libraries ? "Unknown" : "Not in these functions, such as the runtime";
  render(byId("cpu"),
    el("h2", {}, "What uses the CPU"),
    el("p", {}, `In the last ${Math.round(state.profile.seconds)} seconds this service kept ${percent(state.profile.load)} of one CPU busy.${state.libraries ? "" : " Work in libraries counts toward the function that called them."}`),
    el("div", { class: "table" }, el("table", {}, el("tbody", {}, ranked.slice(0, maxRanked).map((item) => el("tr", {},
      el("td", {}, item.name ? el("code", { title: item.symbol ? model.fullName(item.symbol) : item.name }, item.name) : el("span", { class: "muted" }, other)),
      el("td", {}, el("div", { class: "share" }, el("progress", { max: 1, value: item.share, "aria-label": percent(item.share) }), el("span", { class: "count" }, percent(item.share)))),
      el("td", {}, item.symbol && el("button", { type: "button", "data-focus": `cpu ${item.symbol}`, "aria-label": `Open ${item.name}`, onclick: () => navigate(service.key, item.symbol) }, "Open"))))))));
}

const percent = (share) => `${share > 0 && share < 0.01 ? "<1" : Math.round(share * 100)}%`;

function ranking(run, service) {
  const all = timing.servedRequests(run.requests);
  const others = run.requests.length - all.length;
  const slow = timing.slowest(all);
  const requests = run.view === "slow" ? slow : all;
  const ranked = timing.rankFunctions(requests);
  const typical = (items) => model.formatDuration(model.quantile(items.map((request) => request.duration), 0.5));
  const calls = Map.groupBy(all.flatMap((request) => request.calls), (call) => call.function);
  const left = [
    timing.hasGaps(run.recording, run.busy) && "The service is busy, so this is a sample that can lack the longest requests.",
    others && `${plural(others, "call")} outside a request ${others === 1 ? "is" : "are"} left out.`,
    run.failed && `${plural(run.failed, "function")} could not be timed.`,
    run.busy.size && `Left out because they run very often: ${[...run.busy].map((symbol) => model.splitSymbol(symbol, service.language).name).join(", ")}. Their time counts toward the function that calls them.`,
  ].filter(Boolean).join(" ");
  return [
    el("p", {}, slow.length === 1 ? "The slowest" : `The slowest ${slow.length}`, ` of ${plural(all.length, "request")} took ${typical(slow)}. A typical one takes ${typical(all)}.`),
    el("div", { class: "tabs", role: "group", "aria-label": "Which requests" }, [["slow", "Slowest requests"], ["all", "All requests"]].map(([view, label]) => el("button", {
      type: "button", "aria-pressed": String(run.view === view), "data-focus": `requests ${view}`,
      onclick: () => { run.view = view; drawTiming(); },
    }, label))),
    el("div", { class: "table" }, el("table", {},
      el("thead", {}, el("tr", {}, ["Function", "Own time in a request", "Calls in a request", "What makes it slow", ""].map((name) => el("th", {}, name)))),
      el("tbody", {}, ranked.slice(0, maxRanked).map((item) => {
        const { name } = model.splitSymbol(item.function, service.language);
        const clue = timing.slowValue(calls.get(item.function));
        const argument = clue && model.valueLabel(state.signatures.get(signatureKey(service, item.function))?.args.find((arg) => arg.name === clue.name) || clue);
        return el("tr", {},
          el("td", {}, el("code", { title: model.fullName(item.function) }, name)),
          el("td", {}, el("div", { class: "share" },
            el("progress", { max: 1, value: item.share, "aria-label": `${Math.round(item.share * 100)}% of the time` }),
            el("span", { class: "count" }, model.formatDuration(Math.round(item.ownPerRequest)))), spentHow(calls.get(item.function)), waitNote(item.function), callerNote(item.function, calls.get(item.function))),
          el("td", { class: "count" }, Number(item.callsPerRequest.toPrecision(2)).toLocaleString()),
          el("td", {}, clue && [`${model.formatDuration(clue.typical)} when ${argument} is `, el("code", {}, clue.value === "" ? "empty" : clue.value), `, otherwise ${model.formatDuration(clue.otherwise)}`]),
          el("td", {}, el("button", {
            type: "button", "data-focus": `timed ${item.function}`, "aria-label": `Watch ${name}`, onclick: () => openTimed(service, item.function, clue),
          }, "Watch")));
      })))),
    el("p", { class: "muted" }, `Own time leaves out other functions in this list. It includes waiting, and work in libraries. ${left}`),
  ];
}

function drawTitle() {
  const { symbol, signature } = state;
  const language = selectedService()?.language || "";
  const { group, name } = model.splitSymbol(symbol, language);
  // OBI reports no arguments when it cannot tell them, such as for overloaded methods.
  const known = signature && (signature.args.length || signature.results.length || !signature.action_error);
  const list = (values) => values.map((value) => [value.parameter, value.type].filter(Boolean).join(" ")).join(", ");
  render(byId("title"),
    el("p", { class: "muted" }, [group, signature?.source].filter(Boolean).join(" · ")),
    el("h1", {}, el("code", { title: symbol }, name)),
    known && el("p", { class: "signature" }, el("code", {}, `(${list(signature.args)})${signature.results.length ? ` returns ${list(signature.results)}` : ""}`)));
}

const valueName = (name) => {
  const value = [...(state.signature?.args || []), ...(state.signature?.results || [])].find((item) => item.name === name);
  return model.valueLabel(value || { name });
};

function drawWatch() {
  const service = selectedService();
  const { symbol, observed } = state;
  const item = service && watchOf(service, symbol);
  const key = `watch ${symbol}`;
  const busy = state.busy.has(key);
  if (!service) {
    render(byId("watch"), el("p", {}, "This service is not running, or OBI is still attaching to it. This page keeps looking."));
    return;
  }
  if (!item) {
    render(byId("watch"),
      el("h2", {}, "What is it doing?"),
      el("p", {}, "Watch the calls to see how long they take and which values they carry. This adds a span to each call, and stops on its own after 15 minutes."),
      el("button", { type: "button", class: "primary", "data-focus": key, disabled: busy, onclick: () => watch(service, symbol) }, busy ? "Attaching…" : "Watch calls"));
    return;
  }

  const heading = el("div", { class: "heading" },
    el("h2", {}, "Calls"),
    el("span", { class: "muted" }, `Watched by ${model.ruleOwner(item.rule)}, ${remaining(item)}`),
    stopButton(item, "Stop watching", "Stopped watching."));
  if (item.error || !observed?.count) {
    render(byId("watch"), heading, item.error
      ? el("p", { class: "error" }, item.error)
      : el("p", {}, item.status === "attached" ? "Waiting for the first call. Calls appear a few seconds after they finish, or later when there are few." : "Attaching to the service…"));
    return;
  }

  // Rows must not move away from under the pointer.
  if (byId("watch").querySelector(".calls:hover")) return;

  const calls = [...state.calls.values()];
  const durations = calls.map((call) => call.duration_ns);
  const conditions = composer.conditions();
  const onCPU = profile.cpuShare(calls, (call) => call.duration_ns);
  const minutes = Math.max(1 / 60, (Date.now() - Math.max(observed.since, Date.now() - callWindow)) / 60000);
  const rows = observed[state.callView];
  const names = [...new Set(rows.flatMap((call) => Object.keys(call.values || {})))]
    .sort((a, b) => a.startsWith("return") - b.startsWith("return") || a.localeCompare(b, undefined, { numeric: true }));
  const matching = conditions.length ? calls.filter((call) => model.matchesConditions(call.values, conditions)).length : 0;
  const several = new Set(calls.map((call) => `${call.node}|${call.pid}`)).size > 1;
  const action = actionOf(service, symbol);
  const hidden = instancesOf(service).some((instance) => instance.include_values === false);
  const canUse = !action && names.some((name) => composer.accepts(name));

  const scrolled = byId("watch").querySelector(".calls")?.scrollTop || 0;
  render(byId("watch"), heading,
    el("dl", { class: "figures" },
      figure("Calls a minute", Math.round(calls.length / minutes).toLocaleString()),
      figure("Typical", model.formatDuration(model.quantile(durations, 0.5))),
      figure("Slowest 5%", model.formatDuration(model.quantile(durations, 0.95))),
      onCPU !== null && figure("On the CPU", percent(onCPU))),
    cpuNote(onCPU, symbol),
    callChart(calls, { conditions, since: observed.since, window: callWindow }),
    conditions.length > 0 && el("p", { class: "legend" }, `${matching.toLocaleString()} of the ${plural(calls.length, "call")} shown match your condition.`),
    el("div", { class: "tabs", role: "group", "aria-label": "Which calls" }, [["recent", "Latest"], ["slowest", "Slowest"]].map(([view, label]) => el("button", {
      type: "button", "aria-pressed": String(state.callView === view), "data-focus": view,
      onclick: () => { state.callView = view; drawWatch(); },
    }, label)), (canUse || hidden) && el("span", { class: "muted" }, hidden
      ? "Values are hidden. Start obi-mcp with -include-values to show them." : "Click a value to target the calls that have it.")),
    el("div", { class: "table calls" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "Finished"), el("th", {}, "Took"), names.map((name) => el("th", {}, valueName(name))), several && el("th", {}, "Process"))),
      el("tbody", {}, rows.map((call) => el("tr", { class: conditions.length && model.matchesConditions(call.values, conditions) ? "match" : "" },
        el("td", { class: "count" }, new Date(call.time).toLocaleTimeString()),
        el("td", { class: "count" }, model.formatDuration(call.duration_ns)),
        names.map((name) => el("td", {}, valueCell(call, name, canUse))),
        several && el("td", { class: "muted" }, `${call.node} ${call.pid}`)))))));
  byId("watch").querySelector(".calls").scrollTop = scrolled;
}

/** Says what a slow function does, as waiting and computing need different fixes. */
function cpuNote(share, symbol) {
  const work = state.profile && profile.rankCallees(state.profile, symbol);
  const found = work?.total >= minimumSamplesTime ? work.callees.filter((callee) => callee.share >= 0.1).slice(0, 3) : [];
  // Without calls into other functions there is nothing to look at next.
  const callees = found.some(({ name }) => name) ? found : [];
  const wait = state.profile && profile.waitsIn(state.profile, symbol);
  if (share === null && !callees.length && !wait) return null;
  const parts = callees.map(({ name, share: part }) => `${name || "its own code"} (${percent(part)})`).join(", ");
  return el("p", {}, share !== null && share < 0.2 && "It mostly waits, for example for a timer, a lock, or the network. ", parts && `Its CPU time goes to ${parts}. `, wait && ["It waits in ", el("code", {}, wait), "."]);
}

const figure = (label, value) => el("div", {}, el("dt", {}, label), el("dd", {}, value));

function valueCell(call, name, canUse) {
  const value = call.values?.[name];
  if (value === undefined) return el("span", { class: "muted" }, "–");
  const text = value === "" ? el("span", { class: "muted" }, "empty") : el("code", {}, value);
  if (!canUse || !composer.accepts(name)) return text;
  return el("button", { type: "button", class: "value", title: `Target calls where ${valueName(name)} is "${value}"`, onclick: () => composer.target(name, value) }, text);
}

function draw() {
  drawStatus();
  drawLive();
  drawServices();
  drawFunctions();
  drawTiming();
  drawCPU();
  drawOverview();
  drawAdd();
  byId("function").hidden = !state.symbol;
  if (!state.symbol) return;
  drawTitle();
  drawWatch();
  const service = selectedService();
  composer.draw(byId("change"), {
    service, symbol: state.symbol, signature: state.signature, signatureError: state.signatureError,
    item: service && actionOf(service, state.symbol), busy: state.busy.has(`action ${state.symbol}`),
    capability: service && capabilityOf(service), undoButton, remaining,
    apply: (action, message) => applyAction(service, state.symbol, action, message), redraw: drawWatch,
  });
  if (state.target?.symbol === state.symbol && composer.ready()) {
    const { name, value } = state.target;
    state.target = null;
    if (composer.accepts(name)) composer.target(name, value, false);
  }
}

/** The least that every node of the service supports. */
function capabilityOf(service) {
  const capabilities = instancesOf(service).map((instance) => (instance.allow_actions === false
    ? { allowed: false, reason: "Start obi-mcp with -allow-actions to change services from here." } : instance.actions)).filter(Boolean);
  return capabilities.find((item) => !item.allowed) || capabilities.find((item) => !item.live) || capabilities[0];
}

// ---- Start

async function poll(load, interval) {
  try {
    if (!document.hidden) {
      await load();
      draw();
      await loadSelection();
    }
  } catch (error) {
    state.problems.set("page", error.message);
    drawStatus();
  }
  setTimeout(() => poll(load, interval), interval);
}

byId("home").addEventListener("click", () => navigate(""));
byId("back").addEventListener("click", () => navigate(""));
byId("back-to-functions").addEventListener("click", () => navigate(state.service));
byId("search").addEventListener("input", (event) => { state.query = event.target.value; drawFunctions(); drawTiming(); });
byId("process-search").addEventListener("input", (event) => { state.processQuery = event.target.value; drawAdd(); });
byId("libraries").addEventListener("change", (event) => { state.libraries = event.target.checked; drawFunctions(); drawTiming(); drawCPU(); });
window.addEventListener("hashchange", readLocation);
setInterval(() => { drawLive(); drawOverview(); }, 1000);

readLocation();
await poll(async () => { await loadProcesses(); await loadProfile(); state.problems.delete("page"); }, processInterval);
poll(async () => { await loadRules(); await Promise.all([loadCalls(), loadRunningSignatures()]); }, statusInterval);
