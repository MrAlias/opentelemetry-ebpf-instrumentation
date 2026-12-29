// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Everything here is pure, so that `node --test` can check it without a browser.

const firstEphemeralPort = 32768;
const rulePrefix = "web-";

// Kubernetes selector fields from the most to the least stable owner.
const workloadFields = [
  "k8s_deployment_name", "k8s_statefulset_name", "k8s_daemonset_name", "k8s_cronjob_name", "k8s_job_name",
  "k8s_replicaset_name", "k8s_owner_name", "k8s_pod_name",
];

export function executableName(path) {
  return (path || "").split("/").pop();
}

/** Groups the processes of every instance into services, the ones OBI already observes first. */
export function groupServices(processes) {
  const services = new Map();
  for (const process of processes) {
    const executable = executableName(process.executable);
    if (!process.service_name && !executable) continue; // kernel threads
    const name = process.service_name || executable;
    const namespace = process.service_namespace || process.metadata?.k8s_namespace || "";
    const key = `${namespace}/${name}`;
    if (!services.has(key)) services.set(key, { key, name, namespace, language: "", ready: false, processes: [] });
    const service = services.get(key);
    service.processes.push(process);
    service.language ||= process.language || "";
    service.ready ||= Boolean(process.ready);
  }
  return [...services.values()].sort((a, b) => b.ready - a.ready || a.key.localeCompare(b.key));
}

const servicePorts = ({ metadata = {} }) => (metadata.open_ports || "").split(",").filter((port) => port && Number(port) < firstEphemeralPort);

/** The processes that OBI could start to observe. Those that listen on a port are most likely services, so they come first. */
export function candidateProcesses(processes, observed) {
  const candidates = new Map();
  for (const process of processes) {
    const name = executableName(process.executable);
    if (!name || process.ready || process.excluded || observed(process)) continue;
    const ports = servicePorts(process);
    const workload = workloadFields.map((field) => process.metadata?.[field]).find(Boolean) || "";
    // Without a port or a workload, only its ID tells one process of an executable from the others.
    const durable = ports.length > 0 || workload;
    const key = durable ? JSON.stringify(processSelector(process)) : `${process.instance?.base}|${process.pid}`;
    if (!candidates.has(key)) {
      candidates.set(key, { key, name, namespace: process.metadata?.k8s_namespace || "", workload, ports, executable: process.executable, durable: Boolean(durable), processes: [] });
    }
    candidates.get(key).processes.push(process);
  }
  return [...candidates.values()].sort((a, b) => b.durable - a.durable || a.name.localeCompare(b.name) || a.processes[0].pid - b.processes[0].pid);
}

export function searchCandidates(candidates, query) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return candidates.filter((candidate) => candidate.durable);
  return candidates.filter((candidate) => {
    const text = [candidate.executable, candidate.workload, candidate.namespace, ...candidate.ports, ...candidate.processes.map((process) => process.pid)].join(" ").toLowerCase();
    return words.every((word) => text.includes(word));
  });
}

/** Builds selectors that still match after a restart, or null when only the process ID identifies it. */
export function durableSelector(processes) {
  const selectors = new Map();
  for (const process of processes) {
    const selector = processSelector(process);
    if (!selector) return null;
    selectors.set(JSON.stringify(selector), selector);
  }
  return selectors.size ? [...selectors.values()] : null;
}

function processSelector({ metadata = {}, executable = "" }) {
  const workload = workloadFields.find((field) => metadata[field]);
  if (metadata.k8s_namespace && workload) {
    const selector = { k8s_namespace: metadata.k8s_namespace, [workload]: metadata[workload] };
    if (metadata.k8s_container_name) selector.k8s_container_name = metadata.k8s_container_name;
    return selector;
  }
  // Outgoing connections use ports from the ephemeral range, which change all the time.
  const ports = servicePorts({ metadata });
  // An executable alone can also match unrelated processes, such as other Python programs.
  if (!ports.length) return null;
  const path = /[*?[\]{}\\]/.test(executable) ? "" : executable;
  return { open_ports: ports.join(","), ...(path && { exe_path: path }) };
}

export function pidSelector(processes) {
  return [{ target_pids: processes.map((process) => process.pid) }];
}

const readableNames = new Map();

/** Remembers the readable names of mangled C++ and Rust symbols. The first name of a symbol stays. */
export function learnNames(names) {
  for (const [symbol, name] of Object.entries(names || {})) if (!readableNames.has(symbol)) readableNames.set(symbol, name);
}

/** Takes the names from the list of a service's functions, which tells apart the ones with equal names. */
export function replaceNames(names) {
  for (const [symbol, name] of Object.entries(names || {})) readableNames.set(symbol, name);
}

export const fullName = (symbol) => readableNames.get(symbol) || symbol;

/** Shortens the paths in type parameters, such as `Cart<shop::Order>`, but keeps the first path. */
function shortenTypes(name) {
  const inner = name.search(/[<&( ]/);
  return inner < 0 ? name : name.slice(0, inner) + name.slice(inner).replace(/(?:[A-Za-z_]\w*::)+(?=[A-Za-z_])/g, "");
}

/** Splits `shop::Cart<T>::total::<u8>` before the function's name. Closures keep the name of their function. */
function splitNativeName(name) {
  let depth = 0;
  let split = -1;
  for (let i = 0; i < name.length; i++) {
    if (name.startsWith("operator", i)) break;
    if ("<({[".includes(name[i])) depth++;
    else if (">)}]".includes(name[i]) && name[i - 1] !== "-") depth--;
    else if (depth === 0 && name.startsWith("::", i)) {
      if (!"<{".includes(name[i + 2])) split = i;
      i++;
    }
  }
  if (split < 0) return { group: "", name: shortenTypes(name) };
  const group = name.slice(0, split);
  const type = group.startsWith("<") && group.endsWith(">") ? group.slice(1, -1) : group;
  return { group: shortenTypes(type), name: shortenTypes(name.slice(split + 2)) };
}

/** Functions of stripped executables have an address in the file instead of a name. */
export const isAddress = (symbol) => /\+0x[0-9a-f]+$/.test(symbol);

export function splitSymbol(symbol, language) {
  if (isAddress(symbol)) return { group: "", name: symbol };
  if (readableNames.has(symbol)) return splitNativeName(readableNames.get(symbol));
  if (language === "go") {
    const generic = symbol.indexOf("[");
    const plain = generic < 0 ? symbol : symbol.slice(0, generic);
    const dot = symbol.indexOf(".", plain.lastIndexOf("/") + 1);
    if (dot < 0) return { group: "", name: symbol };
    return { group: symbol.slice(0, dot).replaceAll("%2e", "."), name: symbol.slice(dot + 1) };
  }
  if (language === "nodejs") {
    const colon = symbol.indexOf(":exports");
    if (colon < 0) return { group: "", name: symbol };
    return { group: symbol.slice(0, colon), name: symbol.slice(colon + 1).replace(/^exports\./, "") };
  }
  if (language === "ruby" && symbol.includes("#")) {
    const [group, name] = symbol.split("#");
    return { group, name };
  }
  const dot = symbol.lastIndexOf(".");
  return dot < 0 ? { group: "", name: symbol } : { group: symbol.slice(0, dot), name: symbol.slice(dot + 1) };
}

const javaLibraries = [
  "java.", "javax.", "jdk.", "sun.", "com.sun.", "net.bytebuddy.", "io.opentelemetry.", "ch.qos.logback.",
  "com.fasterxml.", "com.google.", "io.grpc.", "io.netty.", "jakarta.", "kotlin.", "kotlinx.", "org.apache.",
  "org.eclipse.", "org.hibernate.", "org.jboss.", "org.slf4j.", "org.springframework.", "okhttp3.", "okio.",
];

/** OBI itself leaves out the assemblies of .NET, but their namespaces can also be in other libraries. */
const dotnetLibraries = [
  "Amazon.", "Autofac.", "AutoMapper.", "Azure.", "Castle.", "Confluent.", "Dapper.", "FluentValidation.", "Google.",
  "Grpc.", "Hangfire.", "Humanizer.", "log4net.", "MassTransit.", "MediatR.", "Microsoft.", "MongoDB.", "MySql.",
  "MySqlConnector.", "Newtonsoft.", "NLog.", "Npgsql.", "OpenTelemetry.", "Polly.", "Quartz.", "RabbitMQ.", "Serilog.",
  "StackExchange.", "Swashbuckle.", "System.",
];

/** Guesses whether a function belongs to the service itself and not to a library or the runtime. */
export function isOwnCode(symbol, language, module, ownSymbols = null) {
  if (ownSymbols) return ownSymbols.has(symbol);
  switch (language) {
    case "go": {
      if (/\.(deferwrap|gowrap)\d+$|-fm$/.test(symbol)) return false; // generated by the compiler
      const { group } = splitSymbol(symbol, language);
      return group === "main" || (Boolean(module) && (group === module || group.startsWith(`${module}/`)));
    }
    case "java":
      return !javaLibraries.some((prefix) => symbol.startsWith(prefix));
    case "dotnet":
      return !dotnetLibraries.some((prefix) => symbol.startsWith(prefix));
    case "nodejs":
      return !symbol.startsWith("node:") && !symbol.includes("/node_modules/") && !symbol.includes("/internal/");
    default:
      return true;
  }
}

/** Spans for several functions. The spans of a rule need distinct names, so equal ones become full names. */
export function spansFor(functions) {
  const uses = new Map();
  for (const { name } of functions) uses.set(name, (uses.get(name) || 0) + 1);
  return functions.map(({ symbol, name }) => ({ name: uses.get(name) > 1 ? symbol : name, on: { function_span: symbol } }));
}

/** Orders matches in the function's own name before matches in its package. */
export function searchSymbols(functions, query) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return functions;
  return functions
    .filter(({ symbol }) => words.every((word) => fullName(symbol).toLowerCase().includes(word)))
    .map((item) => ({ item, rank: words.some((word) => item.name.toLowerCase().includes(word)) ? 0 : 1 }))
    .sort((a, b) => a.rank - b.rank)
    .map(({ item }) => item);
}

export function formatDuration(nanoseconds) {
  const units = [[1e9, "s"], [1e6, "ms"], [1e3, "µs"]];
  for (const [size, unit] of units) {
    if (nanoseconds >= size) return `${Number((nanoseconds / size).toPrecision(3))} ${unit}`;
  }
  return `${nanoseconds} ns`;
}

export function formatRemaining(milliseconds) {
  if (milliseconds <= 0) return "stopping";
  const seconds = Math.floor(milliseconds / 1000);
  const parts = [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60];
  if (!parts[0]) parts.shift();
  return parts.map((part, i) => (i ? String(part).padStart(2, "0") : part)).join(":");
}

export function quantile(durations, q) {
  if (!durations.length) return 0;
  const sorted = [...durations].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
}

/** Whether a captured call satisfies every condition, as the kernel would decide it. */
export function matchesConditions(values, conditions) {
  return conditions.every(({ arg, op = "equals", value }) => {
    const captured = values?.[arg];
    if (captured === undefined) return false;
    switch (op) {
      case "equals": return sameValue(captured, value);
      case "not_equals": return !sameValue(captured, value);
      case "greater_than": return compareNumbers(captured, value) > 0;
      case "less_than": return compareNumbers(captured, value) < 0;
      default: return false;
    }
  });
}

function toInteger(value) {
  const text = String(value).trim();
  if (text === "true") return 1n;
  if (text === "false") return 0n;
  if (!/^-?\d+$/.test(text)) return null;
  return BigInt(text);
}

function sameValue(captured, value) {
  if (captured === value) return true;
  const [a, b] = [toInteger(captured), toInteger(value)];
  // Strings of digits, such as "007", only match exactly.
  return a !== null && b !== null && /^(true|false)$/.test(value) && a === b;
}

function compareNumbers(captured, value) {
  // Integers can exceed the precision of a number.
  if (toInteger(captured) !== null && toInteger(value) !== null) return compareIntegers(captured, value);
  const [a, b] = [Number(captured), Number(value)];
  return a > b ? 1 : a < b ? -1 : 0;
}

function compareIntegers(captured, value) {
  const [a, b] = [toInteger(captured), toInteger(value)];
  if (a === null || b === null) return 0;
  return a > b ? 1 : a < b ? -1 : 0;
}

export const operators = {
  equals: "is", not_equals: "is not", greater_than: "is more than", less_than: "is less than",
};

export function valueLabel({ parameter, name }) {
  if (parameter) return parameter;
  const result = /^return(\d+)$/.exec(name);
  if (!result) return name;
  return result[1] === "0" ? "result" : `result ${Number(result[1]) + 1}`;
}

export function conditionOperators(kind) {
  if (kind === "string" || kind === "bool") return ["equals", "not_equals"];
  if (["int", "uint", "decimal", "any"].includes(kind)) return ["equals", "not_equals", "greater_than", "less_than"];
  return [];
}

export function validateValue(kind, bits, text) {
  if (kind === "bool") return /^(true|false)$/.test(text) ? "" : "Use true or false.";
  if (kind === "decimal") return /^-?\d+(\.\d+)?$/.test(text) ? "" : "Enter a number.";
  if (kind === "string" && bits === 16) return text.length === 1 ? "" : "Enter exactly one character.";
  if (kind === "string" || kind === "any") {
    return new TextEncoder().encode(text).length > 64 ? "Text is limited to 64 bytes." : "";
  }
  if (!/^-?\d+$/.test(text)) return "Enter a whole number.";
  const number = BigInt(text);
  const [low, high] = kind === "uint"
    ? [0n, (1n << BigInt(bits)) - 1n]
    : [-(1n << BigInt(bits - 1)), (1n << BigInt(bits - 1)) - 1n];
  return number < low || number > high ? `Must be between ${low} and ${high}.` : "";
}

/** The values that an action can write to target: a constant, an argument of the same type, or zero. */
export function replacementChoices(target, { args, can_fail: canFail }) {
  const writable = ["bool", "int", "uint", "string", "decimal", "any", "nilable"].includes(target.kind);
  if (!writable) return [];
  const choices = [];
  // Without exceptions, as in Go, there is no runtime that could allocate a new text.
  if (target.kind !== "nilable" && (target.kind !== "string" || canFail)) choices.push({ id: "constant", label: "this value" });
  if (target.kind !== "nilable") {
    for (const arg of args) {
      if (arg.kind === target.kind && arg.bits === target.bits && arg.name !== target.name) {
        choices.push({ id: arg.name, label: `the value of ${valueLabel(arg)}` });
      }
    }
  }
  const zero = { bool: "false", int: "0", uint: "0", string: "empty text", decimal: "0", any: "no value", nilable: canFail ? "null" : "nil" }[target.kind];
  choices.push({ id: "zero", label: zero });
  return choices;
}

/** A draft holds what the person chose. Problems are keyed by the field that causes them. */
export function draftProblems(draft, signature) {
  const problems = {};
  draft.when.forEach((condition, i) => {
    const arg = signature.args.find(({ name }) => name === condition.arg);
    const problem = arg ? validateValue(arg.kind, arg.bits, condition.value) : "Choose an argument.";
    if (problem) problems[`when${i}`] = problem;
  });
  if (draft.mode === "fail") {
    if (!draft.error.trim()) problems.error = "Enter a message.";
  } else if (draft.mode === "skip") {
    signature.results.forEach((result) => addReplacementProblem(problems, result, draft.returns[result.name]));
  } else {
    const replaced = Object.keys(draft.setArgs);
    if (!replaced.length) problems.setArgs = "Choose at least one argument to replace.";
    for (const name of replaced) {
      const target = signature.args.find((arg) => arg.name === name);
      addReplacementProblem(problems, target, draft.setArgs[name]);
      if (draft.setArgs[name]?.choice in draft.setArgs) problems[name] = "That argument is also being replaced.";
    }
  }
  return problems;
}

function addReplacementProblem(problems, target, replacement) {
  if (!replacement?.choice) problems[target.name] = "Choose a value.";
  else if (replacement.choice === "constant") {
    const value = replacement.value ?? "";
    const problem = /^(zero|arg\d+)$/.test(value) ? `"${value}" has a special meaning and cannot be used as a value.`
      : validateValue(target.kind, target.bits, value);
    if (problem) problems[target.name] = problem;
  }
}

function replacementValue(replacement) {
  return replacement.choice === "constant" ? replacement.value : replacement.choice;
}

export function draftAction(draft, signature, functionName, { name, dryRun, ttl }) {
  const action = { name, function: functionName, dry_run: dryRun, ttl };
  if (draft.when.length) action.when = draft.when.map(({ arg, op, value }) => ({ arg, op, value }));
  if (draft.mode === "fail") {
    action.skip = { error: draft.error };
  } else if (draft.mode === "skip") {
    action.skip = { returns: signature.results.map((result) => replacementValue(draft.returns[result.name])) };
  } else {
    action.set_args = Object.fromEntries(
      Object.entries(draft.setArgs).map(([arg, replacement]) => [arg, replacementValue(replacement)]),
    );
  }
  return action;
}

/** The reverse of draftAction, to edit an action that already runs. */
export function actionDraft(action, signature) {
  const replacement = (value) => (value === "zero" || signature.args.some((arg) => arg.name === value)
    ? { choice: value } : { choice: "constant", value });
  return {
    mode: action.skip?.error ? "fail" : action.skip ? "skip" : "set_args",
    error: action.skip?.error || "",
    when: (action.when || []).map(({ arg, op, value }) => ({ arg, op: op || "equals", value })),
    returns: Object.fromEntries((action.skip?.returns || []).map((value, i) => [`return${i}`, replacement(value)])),
    setArgs: Object.fromEntries(Object.entries(action.set_args || {}).map(([arg, value]) => [arg, replacement(value)])),
  };
}

export function emptyDraft(signature) {
  // nil is the only value these types accept, so there is nothing to choose.
  const returns = Object.fromEntries(
    signature.results.filter(({ kind }) => kind === "nilable").map(({ name }) => [name, { choice: "zero" }]),
  );
  return { mode: "skip", error: "", when: [], returns, setArgs: {} };
}

/** What can go wrong in the caller, in the person's terms. */
export function draftWarnings(draft, signature) {
  const warnings = [];
  if (!draft.when.length) warnings.push("There is no condition, so this changes every call.");
  if (draft.mode === "skip") {
    for (const result of signature.results) {
      if (result.kind !== "nilable") continue;
      warnings.push(result.type === "error"
        ? "The returned error is nil, so the caller will believe that the call succeeded."
        : `The caller gets ${signature.can_fail ? "null" : "nil"} for ${valueLabel(result)} (${result.type}). If it does not expect that, the service can fail.`);
    }
  }
  if (draft.mode !== "set_args") {
    warnings.push("Skipping also skips side effects, such as saving data or releasing a lock.");
  }
  return warnings;
}

export function describeAction(action, signature) {
  const label = (name) => {
    const value = [...(signature?.args || []), ...(signature?.results || [])].find((item) => item.name === name);
    return value ? valueLabel(value) : name;
  };
  const written = (value) => (/^arg\d+$/.test(value) ? label(value) : value === "" ? '""' : value);
  const what = action.skip?.error ? `skip and fail with "${action.skip.error}"` : action.skip
    ? `skip and return ${action.skip.returns?.length ? action.skip.returns.map(written).join(", ") : "nothing"}`
    : `run with ${Object.entries(action.set_args || {}).map(([arg, value]) => `${label(arg)} = ${written(value)}`).join(", ")}`;
  if (!action.when?.length) return `Every call: ${what}`;
  const conditions = action.when.map(({ arg, op, value }) => `${label(arg)} ${operators[op || "equals"]} "${value}"`);
  return `When ${conditions.join(" and ")}: ${what}`;
}

/** Joins the copies of a rule that run on several nodes. */
export function mergeRules(rulesByInstance) {
  const merged = new Map();
  for (const { instance, rules } of rulesByInstance) {
    for (const rule of rules) {
      // Rules from different configuration files are different even with the same position.
      const key = rule.origin === "api" ? rule.id : `${instance.base}|${rule.id}`;
      if (!merged.has(key)) merged.set(key, { ...rule, key, instances: [], probes: [], action_results: [], selected: [] });
      const target = merged.get(key);
      target.instances.push(instance);
      target.probes.push(...(rule.probes || []).filter((probe) => probe.pid).map((probe) => ({ ...probe, instance })));
      target.action_results.push(...(rule.action_results || []).filter((result) => result.pid).map((result) => ({ ...result, instance })));
      target.selected.push(...(rule.pids || []).map((pid) => ({ pid, instance, status: "attached" })));
      if (rule.expires_at && (!target.expires_at || rule.expires_at > target.expires_at)) target.expires_at = rule.expires_at;
    }
  }
  return [...merged.values()];
}

export function ruleOwner(rule) {
  if (rule.origin === "config") return "configuration file";
  if (rule.id.startsWith(rulePrefix)) return "this page";
  if (rule.id.startsWith("mcp-")) return "AI agent";
  return "API";
}

/** One entry for each thing that a rule does, in the order of urgency. */
export function activities(rules) {
  const items = [];
  for (const rule of rules) {
    for (const action of rule.actions || []) {
      const results = rule.action_results.filter((result) => result.function === action.function && result.name === action.name);
      const attached = results.filter((result) => result.status === "attached");
      if (results.length && results.every((result) => result.status === "expired")) continue;
      items.push({
        kind: action.dry_run ? "preview" : "live", rule, action, function: action.function, results,
        status: summarizeStatus(results), error: results.find((result) => result.error)?.error || "",
        calls: attached.reduce((sum, result) => sum + result.calls, 0),
        matched: attached.reduce((sum, result) => sum + result.matched, 0),
        expiresAt: results.find((result) => result.expires_at)?.expires_at || rule.expires_at,
        services: serviceKeys(results),
      });
    }
    if (rule.instrument) {
      items.push({
        kind: "service", rule, function: "", results: rule.selected, status: summarizeStatus(rule.selected),
        error: "", expiresAt: rule.expires_at, services: [],
      });
    }
    if (rule.id.startsWith(`${rulePrefix}time-`)) {
      // It has a span for each function of a service.
      items.push({
        kind: "timing", rule, function: "", results: rule.probes, status: summarizeStatus(rule.probes),
        error: "", expiresAt: rule.expires_at, services: serviceKeys(rule.probes),
      });
      continue;
    }
    for (const span of rule.spans || []) {
      const target = span.on?.function_span || span.on?.function_noret || span.on?.usdt_span || span.on?.usdt_noret || "";
      const results = rule.probes.filter((probe) => probe.span_name === span.name);
      items.push({
        kind: "watch", rule, span, function: target, results,
        status: summarizeStatus(results), error: results.find((result) => result.error)?.error || "",
        expiresAt: rule.expires_at, services: serviceKeys(results),
      });
    }
  }
  const order = { live: 0, preview: 1, watch: 2, timing: 3, service: 4 };
  return items.sort((a, b) => order[a.kind] - order[b.kind] || a.function.localeCompare(b.function));
}

function serviceKeys(results) {
  return [...new Set(results.filter((result) => result.service_name).map((result) => `${result.service_namespace || ""}/${result.service_name}`))];
}

function summarizeStatus(results) {
  const statuses = new Set(results.map((result) => result.status));
  for (const status of ["error", "pending", "attached"]) {
    if (statuses.has(status)) return status;
  }
  return results.length ? results[0].status : "pending";
}

export function ruleID(kind, service, functionName) {
  const slug = `${service.name}-${functionName.split("/").pop()}`.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60);
  return `${rulePrefix}${kind}-${slug}-${hash(`${service.key}|${functionName}`)}`;
}

function hash(text) {
  let value = 2166136261;
  for (const byte of new TextEncoder().encode(text)) value = Math.imul(value ^ byte, 16777619) >>> 0;
  return value.toString(36);
}
