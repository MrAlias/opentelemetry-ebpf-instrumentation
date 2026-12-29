// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

import { el, render } from "./dom.js";
import * as model from "./model.js";

const previewTTL = "15m";
const durations = { "5m": "5 minutes", "15m": "15 minutes", "30m": "30 minutes", "1h": "1 hour", "4h": "4 hours" };
const maxConditions = 4;

let draft = null;
let editing = false;
let liveTTL = "30m";
let view = null;
let container = null;
let built = "";

/** The form that turns a function's signature into an action. It keeps its input while OBI is polled. */
export const composer = {
  reset() {
    draft = null;
    editing = false;
    built = "";
  },

  /** The conditions that are complete enough to compare with observed calls. */
  conditions() {
    if (view?.item && !editing) return view.item.action.when || [];
    if (!draft || !view?.signature) return [];
    const problems = model.draftProblems(draft, view.signature);
    return draft.when.filter((_, i) => !problems[`when${i}`]);
  },

  /** Whether a condition can use the captured value with this name. */
  accepts(name) {
    if (!view?.signature || view.signature.action_error || !view.capability?.allowed) return false;
    const arg = view.signature.args.find((item) => item.name === name);
    return Boolean(arg) && model.conditionOperators(arg.kind).length > 0;
  },

  target(name, value, reveal = true) {
    const condition = draft.when.find((item) => item.arg === name);
    if (condition) Object.assign(condition, { op: "equals", value });
    else if (draft.when.length < maxConditions) draft.when.push({ arg: name, op: "equals", value });
    rebuild();
    if (reveal) container.scrollIntoView({ block: "nearest", behavior: "smooth" });
  },

  /** Whether the form is shown, so that it can take a target. */
  ready: () => Boolean(draft && built),

  draw(target, next) {
    container = target;
    view = next;
    if (view.signature && !draft) draft = model.emptyDraft(view.signature);
    if (!view.item) {
      if (editing && !view.busy) editing = false;
      if (view.signature && !view.signature.action_error && view.capability?.allowed) {
        drawForm();
        return;
      }
      built = "";
      render(container, el("h2", {}, "Change what it does"), unavailable());
      return;
    }
    if (editing) {
      drawForm();
      return;
    }
    built = "";
    render(container, ...current());
  },
};

/** Why an action on this function cannot go live. Some languages do not depend on the kernel. */
const liveError = () => (view.signature ? view.signature.live_error || "" : view.capability?.live ? "" : view.capability?.reason || "OBI cannot tell yet.");

function unavailable() {
  const { service, signature, signatureError, capability } = view;
  if (!service) return el("p", { class: "muted" }, "The service is not running.");
  if (capability && !capability.allowed) {
    return el("p", {}, `Changing services is turned off. ${capability.reason?.includes("allow_actions") ? "Set dynamic_instrumentation.allow_actions to true in OBI's configuration and restart it." : capability.reason || ""}`);
  }
  if (signature?.action_error?.includes("dynamic_instrumentation.")) return el("p", {}, `This function cannot be changed yet: ${signature.action_error}.`);
  if (signature?.action_error) return el("p", {}, `This function cannot be changed safely: ${signature.action_error}. Try the function that calls it.`);
  if (signatureError) return el("p", { class: "error" }, signatureError);
  return el("p", { class: "muted" }, "Reading its arguments…");
}

// ---- The action that runs now

function current() {
  const { item, signature, busy } = view;
  const live = item.kind === "live";
  const share = item.calls ? Math.round((100 * item.matched) / item.calls) : 0;
  const counted = item.matched
    ? `${item.matched.toLocaleString()} of ${item.calls.toLocaleString()} calls (${share || "<1"}%) ${live ? "were changed" : "would have changed"}`
    : `${item.calls.toLocaleString()} calls so far, and none of them matched`;
  const button = (key, label, onclick, options = {}) => el("button", { type: "button", "data-focus": key, disabled: busy || options.disabled, class: options.class, onclick }, label);
  return [
    el("div", { class: "heading" },
      el("h2", {}, live ? "Changed" : "Preview"),
      el("span", { class: "muted" }, `Started by ${model.ruleOwner(item.rule)}, ${view.remaining(item)}`)),
    el("p", { class: "sentence" }, model.describeAction(item.action, signature)),
    item.error ? el("p", { class: "error" }, item.error)
      : el("p", {}, el("strong", { class: "tally" }, item.status === "attached" ? counted : "Attaching to the service…"),
        !live && " Nothing has changed yet."),
    !live && liveError() && el("p", { class: "error" }, `It cannot go live here: ${liveError()}`),
    item.rule.editable && el("div", { class: "buttons" },
      !live && button("go-live", busy ? "Working…" : `${item.matched ? "Make it live" : "Make it live anyway"} for ${durations[liveTTL]}`, () => apply(view.item.action, false),
        { class: "undo", disabled: Boolean(liveError()) || item.status !== "attached" }),
      live && button("extend", busy ? "Working…" : `Restart the ${durations[liveTTL]}`, () => apply(view.item.action, false)),
      button("edit", "Edit", edit),
      view.undoButton(view.item)),
    !item.rule.editable && el("p", { class: "muted" }, "It comes from OBI's configuration file. Remove it there to undo it."),
  ];
}

function edit() {
  draft = model.actionDraft(view.item.action, view.signature);
  editing = true;
  rebuild();
}

async function apply(action, dryRun) {
  const ttl = dryRun ? previewTTL : liveTTL;
  const message = dryRun ? "" : `${view.symbol} is changed. Undo it at the top of the page.`;
  await view.apply({ ...action, dry_run: dryRun, ttl }, message);
}

// ---- The form

function rebuild() {
  built = "";
  drawForm();
  view.redraw();
}

function drawForm() {
  const stamp = JSON.stringify([view.symbol, view.busy, view.capability, editing, view.item?.kind]);
  if (stamp === built) return;
  const focused = container.contains(document.activeElement) ? document.activeElement.id : "";
  built = stamp;
  delete container.dataset.rendered;
  container.replaceChildren(...form());
  if (focused) document.getElementById(focused)?.focus();
  check();
}

function form() {
  const replacingLive = editing && view.item?.kind === "live";
  const submit = (id, label, dryRun, className) => el("button", { type: "button", id, class: className, onclick: () => submitDraft(dryRun) }, view.busy ? "Working…" : label);
  return [
    el("h2", {}, "Change what it does"),
    el("fieldset", {}, el("legend", {}, "Which calls"), ...conditionRows()),
    el("fieldset", {}, el("legend", {}, "What happens instead"), modeChoice(), ...({ skip: returnRows, fail: errorRow, set_args: argumentRows })[draft.mode]()),
    el("ul", { id: "warnings" }),
    el("div", { class: "buttons" },
      el("label", { for: "ttl" }, "Once live, keep it for"),
      select("ttl", Object.entries(durations), liveTTL, (value) => { liveTTL = value; })),
    el("div", { class: "buttons" },
      replacingLive && submit("update", "Update the live change", false, "undo"),
      submit("preview", replacingLive ? "Go back to a preview" : "Preview", true, replacingLive ? "" : "primary"),
      editing && el("button", { type: "button", onclick: () => { editing = false; built = ""; composer.draw(container, view); } }, "Cancel")),
    el("p", { class: "muted" }, replacingLive ? "A preview restores the original behavior until you make it live again."
      : "A preview counts the calls that would change. The service keeps its behavior."),
  ];
}

async function submitDraft(dryRun) {
  const name = `${{ skip: "skip", fail: "fail", set_args: "change" }[draft.mode]} ${model.splitSymbol(view.symbol, view.service.language).name}`;
  const action = model.draftAction(draft, view.signature, view.symbol, { name, dryRun, ttl: previewTTL });
  await apply(action, dryRun);
  if (view.item && !view.item.error) editing = false;
  built = "";
  composer.draw(container, view);
}

function select(id, options, value, onchange, label) {
  return el("select", { id, "aria-label": label, onchange: (event) => onchange(event.target.value) },
    options.map(([key, text]) => el("option", { value: key, selected: key === value }, text)));
}

const problem = (key) => el("span", { class: "error", "data-problem": key });

function conditionRows() {
  const args = view.signature.args.filter((arg) => model.conditionOperators(arg.kind).length);
  if (!args.length) return [el("p", {}, "Every call. None of its arguments can be used in a condition.")];
  const rows = draft.when.map((condition, i) => {
    const arg = args.find(({ name }) => name === condition.arg) || args[0];
    return el("div", { class: "row" },
      el("span", {}, i ? "and" : "When"),
      select(`when-arg-${i}`, args.map((item) => [item.name, model.valueLabel(item)]), condition.arg, (value) => {
        Object.assign(condition, { arg: value, op: "equals", value: "" });
        rebuild();
      }, "Argument"),
      select(`when-op-${i}`, model.conditionOperators(arg.kind).map((op) => [op, model.operators[op]]), condition.op, (value) => {
        condition.op = value;
        changed();
      }, "Comparison"),
      constant(`when-value-${i}`, arg, condition),
      el("button", { type: "button", "aria-label": `Remove condition ${i + 1}`, onclick: () => { draft.when.splice(i, 1); rebuild(); } }, "Remove"),
      problem(`when${i}`));
  });
  if (!rows.length) rows.push(el("p", {}, "Every call."));
  if (rows.length < maxConditions) {
    rows.push(el("button", {
      type: "button", id: "add-condition", onclick: () => { draft.when.push({ arg: args[0].name, op: "equals", value: "" }); rebuild(); },
    }, draft.when.length ? "Add another condition" : "Only some calls"));
  }
  return rows;
}

/** An input for a constant that is stored in holder.value. */
function constant(id, target, holder) {
  if (target.kind === "bool") {
    if (!holder.value) holder.value = "true";
    return select(id, [["true", "true"], ["false", "false"]], holder.value, (value) => { holder.value = value; changed(); }, "Value");
  }
  return el("input", {
    id, type: "text", value: holder.value ?? "", "aria-label": "Value", autocomplete: "off", spellcheck: "false",
    inputmode: { int: "numeric", uint: "numeric", decimal: "decimal" }[target.kind] || "text",
    placeholder: { string: "empty text", any: "7, true, null, text or JSON" }[target.kind] || "number",
    oninput: (event) => { holder.value = event.target.value; changed(); },
  });
}

function modeChoice() {
  const writable = view.signature.args.some((arg) => model.replacementChoices(arg, view.signature).length);
  const option = (mode, label, disabled) => el("label", { class: "check" },
    el("input", { type: "radio", name: "mode", id: `mode-${mode}`, checked: draft.mode === mode, disabled, onchange: () => { draft.mode = mode; rebuild(); } }), ` ${label}`);
  const float = view.signature.results.some((result) => result.kind === "float");
  return el("div", { class: "row" },
    option("skip", float ? "Skip it (not possible, because it returns a decimal number)" : "Skip it and return right away", float),
    view.signature.can_fail && option("fail", "Skip it and fail"),
    option("set_args", "Run it with other arguments", !writable));
}

function replacementRow(target, replacements, label) {
  const holder = replacements[target.name] ||= {};
  const choices = model.replacementChoices(target, view.signature);
  return el("div", { class: "row" },
    label,
    choices.length === 1
      ? el("span", {}, choices[0].label)
      : select(`choice-${target.name}`, [["", "Choose…"], ...choices.map(({ id, label: text }) => [id, text])], holder.choice, (value) => {
        holder.choice = value;
        rebuild();
      }, `Value for ${model.valueLabel(target)}`),
    holder.choice === "constant" && constant(`constant-${target.name}`, target, holder),
    problem(target.name));
}

function returnRows() {
  const { results } = view.signature;
  if (!results.length) return [el("p", {}, "It returns nothing.")];
  return results.map((result) => replacementRow(result, draft.returns,
    el("span", {}, `Return ${result.parameter ? `${result.parameter} ` : ""}`, el("code", {}, result.type))));
}

function errorRow() {
  return [el("div", { class: "row" },
    el("label", { for: "error" }, "Error message"),
    el("input", {
      id: "error", type: "text", value: draft.error, autocomplete: "off", placeholder: "Shown to the caller",
      oninput: (event) => { draft.error = event.target.value; changed(); },
    }),
    problem("error"))];
}

function argumentRows() {
  return view.signature.args.map((arg) => {
    const choices = model.replacementChoices(arg, view.signature);
    const name = [`${model.valueLabel(arg)} `, el("code", {}, arg.type)];
    if (!choices.length) return el("div", { class: "row muted" }, el("span", {}, name, " cannot be replaced"));
    const label = el("label", { class: "check" }, el("input", {
      type: "checkbox", id: `replace-${arg.name}`, checked: arg.name in draft.setArgs,
      onchange: (event) => {
        if (event.target.checked) draft.setArgs[arg.name] = choices.length === 1 ? { choice: choices[0].id } : {};
        else delete draft.setArgs[arg.name];
        rebuild();
      },
    }), " Replace ", name);
    return arg.name in draft.setArgs ? replacementRow(arg, draft.setArgs, label) : el("div", { class: "row" }, label);
  });
}

function changed() {
  check();
  view.redraw();
}

/** Updates the messages without replacing the input that has the focus. */
function check() {
  const problems = model.draftProblems(draft, view.signature);
  for (const node of container.querySelectorAll("[data-problem]")) {
    const text = problems[node.dataset.problem] || "";
    // An untouched field is not a mistake yet.
    node.textContent = /^(Choose|Enter)/.test(text) ? "" : text;
  }
  const blocked = Object.keys(problems).length > 0 || view.busy;
  for (const id of ["preview", "update"]) {
    const button = container.querySelector(`#${id}`);
    if (button) button.disabled = blocked || (id === "update" && Boolean(liveError()));
  }
  container.querySelector("#warnings")?.replaceChildren(...model.draftWarnings(draft, view.signature).map((warning) => el("li", {}, warning)));
}
