// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

import { quantile } from "./model.js";

const slowShare = 0.1;
const minimumSimilarCalls = 3;
const minimumSlowdown = 3;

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
    if (open.length) children.get(open.at(-1)).push(call);
    open.push(call);
  }
  for (const call of calls) call.own = ownTime(call, children.get(call));
  const start = calls[0].start;
  return { calls, start, duration: Math.max(...calls.map((call) => call.end)) - start };
}

/** The times from which every call of a function is known: OBI drops the oldest calls of a busy one. */
export function knownSince(probe) {
  return probe.count > probe.recent.length ? [probe.since, probe.recent.at(-1).ended_at] : [probe.since];
}

/**
 * Groups the calls of one process into the requests that made them. Leaves out calls outside
 * a request, and requests that began before one of the times, as those can lack calls.
 */
export function toRequests(calls, times) {
  const traced = calls.filter((call) => call.trace_id);
  if (!traced.length) return [];
  const base = Math.floor(Date.parse(traced[0].ended_at) / 1000);
  const groups = new Map();
  for (const call of traced) {
    const end = toNanoseconds(call.ended_at, base);
    groups.set(call.trace_id, [...(groups.get(call.trace_id) || []), { ...call, start: end - call.duration_ns, end }]);
  }
  const complete = Math.max(...times.map((time) => toNanoseconds(time, base)));
  return [...groups].map(([trace, members]) => ({ trace, ...measure(members) })).filter((request) => request.start >= complete);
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

/** The slowest tenth of the requests. */
export function slowest(requests) {
  const sorted = [...requests].sort((a, b) => b.duration - a.duration);
  return sorted.slice(0, Math.ceil(sorted.length * slowShare));
}

/** The argument value whose calls are all clearly slower than the others, if there is one. */
export function slowValue(calls) {
  let best = null;
  const names = new Set(calls.flatMap((call) => Object.keys(call.values || {})).filter((name) => name.startsWith("arg")));
  for (const name of names) {
    for (const value of new Set(calls.map((call) => call.values?.[name]).filter((item) => item !== undefined))) {
      const having = calls.filter((call) => call.values?.[name] === value).map((call) => call.duration_ns);
      const others = calls.filter((call) => call.values?.[name] !== value).map((call) => call.duration_ns);
      if (having.length < minimumSimilarCalls || others.length < minimumSimilarCalls) continue;
      const [slow, fast] = [quantile(having, 0.1), quantile(others, 0.9)];
      const slowdown = slow / Math.max(fast, 1);
      if (slowdown < minimumSlowdown || slowdown <= (best?.slowdown || 0)) continue;
      best = { name, value, slowdown, typical: quantile(having, 0.5), otherwise: quantile(others, 0.5) };
    }
  }
  return best;
}
