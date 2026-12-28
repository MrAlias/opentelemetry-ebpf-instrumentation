// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

const svgNamespace = "http://www.w3.org/2000/svg";

function fill(node, properties, children) {
  for (const [name, value] of Object.entries(properties || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "value" || name === "checked") node[name] = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  // Strings become text nodes, so values from the observed application are never markup.
  node.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

export const el = (tag, properties, ...children) => fill(document.createElement(tag), properties, children);
export const svg = (tag, properties, ...children) => fill(document.createElementNS(svgNamespace, tag), properties, children);
export const byId = (id) => document.getElementById(id);

let pressed = null;
document.addEventListener("pointerdown", (event) => { pressed = event.target; });
for (const name of ["pointerup", "pointercancel"]) {
  // The click event follows, and it needs the element that was pressed.
  document.addEventListener(name, () => setTimeout(() => { pressed = null; }));
}
// By then the click has its target, so its handlers can draw at once.
document.addEventListener("click", () => { pressed = null; }, true);

/** Replaces the content unless it would look the same, so that focus and selection survive polling. */
export function render(container, ...children) {
  if (pressed && container.contains(pressed)) return;
  const next = document.createElement("div");
  next.append(...children.flat().filter(Boolean));
  if (container.dataset.rendered === next.innerHTML) return;
  const focused = container.contains(document.activeElement) ? document.activeElement.dataset.focus : "";
  container.dataset.rendered = next.innerHTML;
  const scrolled = container.scrollTop;
  container.replaceChildren(...next.childNodes);
  if (focused) container.querySelector(`[data-focus="${CSS.escape(focused)}"]`)?.focus({ preventScroll: true });
  container.scrollTop = scrolled;
}
