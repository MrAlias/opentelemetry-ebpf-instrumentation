// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

import { svg } from "./dom.js";
import { formatDuration, matchesConditions } from "./model.js";

const width = 720;
const height = 170;
const margin = { left: 52, right: 8, top: 8, bottom: 22 };
const minimumSpan = 60 * 1000;

/** Draws every call as a dot, by time and by duration on a logarithmic scale. */
export function callChart(calls, { conditions, since, window: longest }) {
  const now = Date.now();
  const span = Math.min(longest, Math.max(minimumSpan, now - since));
  const durations = calls.map((call) => Math.max(1, call.duration_ns));
  const low = Math.floor(Math.log10(Math.min(...durations, 1e6)));
  const high = Math.max(low + 2, Math.ceil(Math.log10(Math.max(...durations, 1))));
  const x = (time) => margin.left + (1 - (now - time) / span) * (width - margin.left - margin.right);
  const y = (duration) => margin.top + (1 - (Math.log10(duration) - low) / (high - low)) * (height - margin.top - margin.bottom);

  const step = Math.ceil((high - low) / 4);
  const lines = [];
  for (let power = low; power <= high; power += step) {
    lines.push(
      svg("line", { x1: margin.left, x2: width - margin.right, y1: y(10 ** power), y2: y(10 ** power) }),
      svg("text", { x: margin.left - 6, y: y(10 ** power) + 4, "text-anchor": "end" }, formatDuration(10 ** power)));
  }
  const ages = [span, span / 2, 0].map((age) => svg("text", {
    x: x(now - age), y: height - 4, "text-anchor": age === span ? "start" : age ? "middle" : "end",
  }, age ? `${Math.round(age / 1000)} s ago` : "now"));
  const dots = calls.filter((call) => call.time >= now - span).map((call) => svg("circle", {
    cx: x(call.time).toFixed(1), cy: y(Math.max(1, call.duration_ns)).toFixed(1), r: 3,
    class: conditions.length && matchesConditions(call.values, conditions) ? "match" : "",
  }));
  return svg("svg", { class: "chart", viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `Duration of the last ${calls.length} calls` },
    ...lines, ...ages, ...dots);
}
