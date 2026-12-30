// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

import { quantile } from "./model.js";

const slowShare = 0.1;
const minimumSimilarCalls = 3;
const minimumSlowdown = 3;
const minimumMainShare = 0.2;

/** Nanoseconds since the epoch second `base`, which a number can hold exactly. */
function toNanoseconds(timestamp, base) {
  const [, seconds, fraction = ""] = /^([^.Z]+)(?:\.(\d+))?Z?$/.exec(timestamp);
  return (Date.parse(`${seconds}Z`) / 1000 - base) * 1e9 + Number(fraction.padEnd(9, "0"));
}

/** The time that a call did not spend in other timed calls. Children can run at the same time. */
function ownTime(call, children) {
  let own = call.end - call.start;
  let covered = call.start;
  for (const child of children) {
    const start = Math.max(child.start, covered);
    const end = Math.min(child.end, call.end);
    if (end <= start) continue;
    own -= end - start;
    covered = end;
  }
  return own;
}

/** Adds the time that each call of one request spent itself. */
function measure(calls) {
  calls.sort((a, b) => a.start - b.start || b.end - a.end);
  const children = new Map(calls.map((call) => [call, []]));
  const open = [];
  for (const call of calls) {
    while (open.length && open.at(-1).end < call.end) open.pop();
    call.caller = open.at(-1)?.function || "";
    if (open.length) children.get(open.at(-1)).push(call);
    open.push(call);
  }
  for (const call of calls) call.own = ownTime(call, children.get(call));
  const start = calls[0].start;
  return { calls, start, duration: Math.max(...calls.map((call) => call.end)) - start };
}

/** Keeps the calls that OBI returns while it times functions. OBI itself drops the oldest calls of a busy one. */
export function createRecording() {
  return { base: null, probes: new Map() };
}

/** Adds the latest calls of the functions of one process. */
export function recordCalls(recording, process, probes) {
  for (const { function: name, since, recent } of probes) {
    recording.base ??= Math.floor(Date.parse(since) / 1000);
    const at = (timestamp) => toNanoseconds(timestamp, recording.base);
    const key = `${process}|${name}`;
    if (!recording.probes.has(key)) recording.probes.set(key, { process, name, attached: since, since: at(since), seen: at(since), next: 0, known: new Map(), calls: [], gaps: [] });
    const probe = recording.probes.get(key);
    if (probe.attached !== since) {
      // It was attached again, and counts its calls from the start.
      probe.gaps.push([probe.seen, at(since)]);
      Object.assign(probe, { attached: since, seen: at(since), next: 0, known: new Map() });
    }
    for (const call of [...recent].sort((a, b) => a.sequence - b.sequence)) {
      const recorded = probe.known.get(call.sequence);
      if (recorded) {
        // The profiler reports later than the call ends.
        recorded.cpu_ns = call.cpu_ns;
        continue;
      }
      const end = at(call.ended_at);
      if (call.sequence > probe.next) probe.gaps.push([probe.seen, end]);
      const added = { ...call, function: name, start: end - call.duration_ns, end };
      probe.known.set(call.sequence, added);
      probe.calls.push(added);
      probe.seen = end;
      probe.next = call.sequence + 1;
    }
  }
}

/** When the last recorded call ended, by the clock of OBI. */
export const lastCallEnd = (recording) => Math.max(...[...recording.probes.values()].map(({ seen }) => seen));

const overlaps = (request, [from, to]) => request.start < to && request.start + request.duration > from;

/**
 * Groups the recorded calls into the requests that made them. Leaves out calls outside a
 * trace, and requests that can lack calls: the ones that ran while OBI dropped calls, or
 * before every function was timed, or that began after `until`, a time from lastCallEnd.
 */
export function toRequests(recording, until = Infinity, excluded = new Set()) {
  const probes = [...recording.probes.values()].filter(({ name }) => !excluded.has(name));
  return [...Map.groupBy(probes, ({ process }) => process).values()].flatMap((members) => {
    const since = Math.max(...members.map((probe) => probe.since));
    const gaps = members.flatMap((probe) => probe.gaps);
    const traces = Map.groupBy(members.flatMap(({ calls }) => calls).filter((call) => call.trace_id), (call) => call.trace_id);
    return [...traces].map(([trace, calls]) => ({ trace, ...measure(calls) }))
      .filter((request) => request.start >= since && request.start <= until && !gaps.some((gap) => overlaps(request, gap)));
  });
}

/** Whether OBI dropped calls of these functions, so that requests are missing. */
export function hasGaps(recording, excluded) {
  return [...recording.probes.values()].some(({ name, gaps }) => !excluded.has(name) && gaps.length > 0);
}

/**
 * Leaves out work that no request caused, such as waiting for the next connection. A service in
 * which OBI sees no requests, such as a queue worker, keeps all of its work.
 */
export function servedRequests(requests) {
  const served = requests.filter(({ calls }) => !calls.some(({ root }) => root));
  return served.length ? served : requests;
}

/** Orders functions by the time that the requests spent in them. */
export function rankFunctions(requests) {
  const functions = new Map();
  let total = 0;
  for (const call of requests.flatMap((request) => request.calls)) {
    const item = functions.get(call.function) || { function: call.function, own: 0, calls: 0 };
    item.own += call.own;
    item.calls += 1;
    total += call.own;
    functions.set(call.function, item);
  }
  return [...functions.values()].sort((a, b) => b.own - a.own).map((item) => ({
    ...item, share: total ? item.own / total : 0,
    ownPerRequest: item.own / requests.length, callsPerRequest: item.calls / requests.length,
  }));
}

/** The timed function that made most of these calls of one function, or "". */
export function mainCaller(calls) {
  const callers = [...Map.groupBy(calls, ({ caller }) => caller)].sort((a, b) => b[1].length - a[1].length);
  return callers[0]?.[0] || "";
}

/** The slowest tenth of the requests. */
export function slowest(requests) {
  const sorted = [...requests].sort((a, b) => b.duration - a.duration);
  return sorted.slice(0, Math.ceil(sorted.length * slowShare));
}

/** The argument value whose calls are all clearly slower than the others, if there is one. */
export function slowValue(calls, minimumCalls = minimumSimilarCalls) {
  let best = null;
  const names = new Set(calls.flatMap((call) => Object.keys(call.values || {})).filter((name) => name.startsWith("arg")));
  for (const name of names) {
    for (const value of new Set(calls.map((call) => call.values?.[name]).filter((item) => item !== undefined))) {
      const having = calls.filter((call) => call.values?.[name] === value).map((call) => call.duration_ns);
      const others = calls.filter((call) => call.values?.[name] !== value).map((call) => call.duration_ns);
      if (having.length < minimumCalls || others.length < minimumSimilarCalls) continue;
      const [slow, fast] = [quantile(having, 0.1), quantile(others, 0.9)];
      const slowdown = slow / Math.max(fast, 1);
      if (slowdown < minimumSlowdown || slowdown <= (best?.slowdown || 0)) continue;
      best = { name, value, slowdown, typical: quantile(having, 0.5), otherwise: quantile(others, 0.5) };
    }
  }
  return best;
}

/** Whether a main function of the slowest requests has a value that looks slow, in too few calls to be sure. */
export function needsMoreCalls(requests) {
  const served = servedRequests(requests);
  const calls = Map.groupBy(served.flatMap((request) => request.calls), (call) => call.function);
  return rankFunctions(slowest(served)).some(({ function: name, share }) => (
    share >= minimumMainShare && !slowValue(calls.get(name)) && slowValue(calls.get(name), 1) !== null
  ));
}
