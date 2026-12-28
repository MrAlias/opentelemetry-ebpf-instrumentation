// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const prefix = "v1/dynamic-instrumentation";

async function send(path, options) {
  const response = await fetch(path, { cache: "no-store", ...options });
  const text = await response.text();
  let body = {};
  try {
    body = text ? JSON.parse(text) : {};
  } catch {
    body = { error: text.trim() };
  }
  if (!response.ok) throw new Error(body.error || `${response.status} ${response.statusText}`);
  return body;
}

function url(instance, path, query = {}) {
  const parameters = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) {
    if (value === undefined) continue;
    parameters.set(name, typeof value === "string" ? value : JSON.stringify(value));
  }
  const base = instance.base ? `${instance.base}/` : "";
  const suffix = parameters.size ? `?${parameters}` : "";
  return `${base}${prefix}${path}${suffix}`;
}

export const listInstances = () => send(`${prefix}/instances`);
export const get = (instance, path, query) => send(url(instance, path, query));
export const deleteRule = (instance, id) => send(url(instance, `/rules/${encodeURIComponent(id)}`), { method: "DELETE" });
export const putRule = (instance, id, rule, ttl) => send(url(instance, `/rules/${encodeURIComponent(id)}`, { ttl }), {
  method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(rule),
});
