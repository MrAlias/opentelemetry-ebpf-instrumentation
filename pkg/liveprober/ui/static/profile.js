// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

/** The names under which a profiler can report a function that OBI lists. */
function profiledNames({ symbol, group, name }, language) {
  if (language === "nodejs") return [`${group}|${name.split(".").pop()}`];
  // The profiler leaves out type parameters of Go functions, or shortens them.
  if (language === "go") return [symbol, symbol.replace(/\[.*\]/, "[...]")];
  return [symbol];
}

/**
 * Turns the profiler's name of a .NET method into the one that OBI lists. The profiler
 * reports the methods that the compiler generated for async methods and local functions.
 */
function dotnetName(name) {
  return name
    .replace(/`\d+/g, "")
    .replaceAll("/", "+")
    .replace(/\+<(.+)>d(__\d+)?\.MoveNext$/, ".$1")
    .replace(/(\+<>c\w*)?\.<.+>g__(\w+)\|[\d_]+$/, ".$2");
}

/**
 * Merges the profiles of a service's processes, and finds the functions of the stacks
 * among the ones that OBI lists. Returns null when no profiler sends samples.
 */
export function readProfile(processes, functions, language) {
  if (!processes.length) return null;
  const known = new Map();
  for (const item of functions) for (const name of profiledNames(item, language)) known.set(name, item);
  const stacks = processes.flatMap((process) => {
    const names = process.functions.map((frame) => {
      const { file = "" } = frame;
      const name = language === "dotnet" ? dotnetName(frame.name) : frame.name;
      return { name, file, item: known.get(name) || known.get(`${file}|${name.split(".").pop()}`) || null };
    });
    return process.stacks.map(({ frames, samples, wait_ns: wait = 0 }) => ({ time: samples * process.period_ns, wait, frames: frames.map((index) => names[index]) }));
  });
  const total = processes.reduce((sum, process) => sum + process.samples * process.period_ns, 0);
  const elapsed = processes.map((process) => (Date.parse(process.until) - Date.parse(process.since)) * 1e6);
  const load = processes.reduce((sum, process, i) => sum + (process.samples * process.period_ns) / Math.max(elapsed[i], 1), 0);
  return { stacks, total, load, seconds: Math.max(...elapsed) / 1e9 };
}

/** Below this much observed time, a sample every 10 ms says too little. */
const minimumMeasuredTime = 500e6;

/** Kernel functions have no file, and count toward the function that called into the kernel. */
const inProcess = (frame) => frame.file !== "";

/**
 * Orders functions by CPU time. Without libraries, the time in a library counts toward
 * the service's own function that called it.
 */
export function rankCPU(profile, libraries) {
  const times = new Map();
  for (const { frames, time } of profile.stacks.filter((stack) => stack.time > 0)) {
    const frame = libraries ? frames.find(inProcess) || frames[0] : frames.find(({ item }) => item?.own);
    const key = frame?.item?.symbol || (libraries && frame?.name) || "";
    const entry = times.get(key) || { symbol: frame?.item?.symbol || "", name: frame?.item?.name || frame?.name || "", time: 0 };
    entry.time += time;
    times.set(key, entry);
  }
  return [...times.values()].sort((a, b) => b.time - a.time).map((entry) => ({ ...entry, share: entry.time / profile.total }));
}

/** The service's own functions in the stacks, ordered by what `measure` sums up for them: "time" on the CPU or "wait". */
function rankInvolved(profile, measure) {
  const totals = new Map();
  for (const stack of profile.stacks.filter((candidate) => candidate[measure] > 0)) {
    for (const item of new Set(stack.frames.map((frame) => frame.item).filter((candidate) => candidate?.own))) totals.set(item, (totals.get(item) || 0) + stack[measure]);
  }
  return [...totals].sort((a, b) => b[1] - a[1]).map(([item]) => item);
}

/**
 * The service's own functions that worked on the CPU or waited, the most involved first. Takes
 * turns between the two, because the profiler can leave out waits, which makes their times too small to compare.
 */
export function activeFunctions(profile) {
  const [working, waiting] = [rankInvolved(profile, "time"), rankInvolved(profile, "wait")];
  const active = new Set();
  for (let i = 0; i < Math.max(working.length, waiting.length); i++) {
    for (const item of [working[i], waiting[i]]) if (item) active.add(item);
  }
  return [...active];
}

/** Below this much waiting, it says little about a function. */
const minimumWait = 50e6;

/** The function outside the service's own code in which a function itself waits the most, or "". */
export function waitsIn(profile, symbol) {
  const waits = new Map();
  for (const { frames, wait } of profile.stacks) {
    const position = frames.findIndex(({ item }) => item?.own);
    if (!wait || position < 1 || frames[position].item.symbol !== symbol) continue;
    const callee = frames.slice(0, position).findLast(inProcess);
    if (!callee) continue;
    const name = callee.item?.name || callee.name;
    waits.set(name, (waits.get(name) || 0) + wait);
  }
  const [name, wait] = [...waits].sort((a, b) => b[1] - a[1])[0] || ["", 0];
  return wait >= minimumWait ? name : "";
}

/** What a function runs on the CPU: the functions that it calls directly, or itself. */
export function rankCallees(profile, symbol) {
  const times = new Map();
  let total = 0;
  for (const { frames, time } of profile.stacks) {
    const position = frames.findIndex(({ item }) => item?.symbol === symbol);
    if (position < 0 || !time) continue;
    const callee = frames.slice(0, position).findLast(inProcess);
    const name = callee ? callee.item?.name || callee.name : "";
    times.set(name, (times.get(name) || 0) + time);
    total += time;
  }
  return { total, callees: [...times].sort((a, b) => b[1] - a[1]).map(([name, time]) => ({ name, share: time / total })) };
}

/** The share of the calls' time that was spent on the CPU, or null when it is not known. */
export function cpuShare(calls, duration) {
  const measured = calls.filter((call) => call.cpu_ns !== undefined);
  const total = measured.reduce((sum, call) => sum + duration(call), 0);
  if (total < minimumMeasuredTime) return null;
  return Math.min(1, measured.reduce((sum, call) => sum + call.cpu_ns, 0) / total);
}
