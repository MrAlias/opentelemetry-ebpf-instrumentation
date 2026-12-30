// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";

import * as model from "./static/model.js";
import * as profile from "./static/profile.js";
import * as timing from "./static/timing.js";

const applyCoupon = {
  args: [
    { name: "arg0", parameter: "code", type: "string", kind: "string", bits: 128 },
    { name: "arg1", parameter: "subtotal", type: "int64", kind: "int", bits: 64 },
  ],
  results: [{ name: "return0", type: "int64", kind: "int", bits: 64 }],
};

test("selectors follow the service across restarts", () => {
  const checkout = { pid: 7, executable: "/checkout", metadata: { open_ports: "18080,56326" } };
  assert.deepEqual(model.durableSelector([checkout]), [{ open_ports: "18080", exe_path: "/checkout" }]);
  const pod = (name) => ({ pid: 1, metadata: { k8s_namespace: "shop", k8s_deployment_name: "checkout", k8s_replicaset_name: `checkout-${name}`, k8s_pod_name: `checkout-${name}-x`, open_ports: "80" } });
  assert.deepEqual(model.durableSelector([pod("a"), pod("b")]), [{ k8s_namespace: "shop", k8s_deployment_name: "checkout" }]);
  assert.equal(model.durableSelector([{ pid: 7, metadata: { open_ports: "50000" } }]), null);
});

test("services hide kernel threads and list observed processes first", () => {
  const services = model.groupServices([
    { pid: 2 }, { pid: 3, executable: "/usr/bin/bash" },
    { pid: 4, executable: "/checkout", service_name: "checkout", service_namespace: "demo", language: "go", ready: true },
    { pid: 5, executable: "/checkout", service_name: "checkout", service_namespace: "demo", language: "go", ready: false },
  ]);
  assert.deepEqual(services.map(({ key, processes }) => [key, processes.length]), [["demo/checkout", 2], ["/bash", 1]]);
});

test("own code is told apart from libraries", () => {
  const own = (symbol) => model.isOwnCode(symbol, "go", "example.com/shop");
  assert.ok(own("main.applyCoupon"));
  assert.ok(own("example.com/shop/internal/coupon.(*Store).Find"));
  assert.ok(!own("example.com/shopping.Find"));
  assert.ok(!own("net/http.(*Client).Do"));
  assert.deepEqual(model.splitSymbol("example.com/shop/internal/coupon.(*Store).Find", "go"), { group: "example.com/shop/internal/coupon", name: "(*Store).Find" });
  assert.deepEqual(model.splitSymbol("main.Map[go.shape.int,a/b.C]", "go"), { group: "main", name: "Map[go.shape.int,a/b.C]" });
  assert.deepEqual(model.splitSymbol("/app/catalog.cjs:exports.lookupStock", "nodejs"), { group: "/app/catalog.cjs", name: "lookupStock" });
});

test("conditions match like the kernel does", () => {
  const values = { arg0: "FROG20", arg1: "10011", arg2: "1" };
  const matches = (arg, op, value) => model.matchesConditions(values, [{ arg, op, value }]);
  assert.ok(matches("arg0", "equals", "FROG20"));
  assert.ok(!matches("arg0", "not_equals", "FROG20"));
  assert.ok(matches("arg1", "greater_than", "9999"));
  assert.ok(!matches("arg1", "less_than", "9999"));
  assert.ok(matches("arg2", "equals", "true"));
  assert.ok(!matches("arg9", "not_equals", "x"), "a value that was not captured never matches");
  assert.ok(model.matchesConditions(values, []));
});

test("a draft becomes an action and back", () => {
  const draft = { mode: "skip", error: "", when: [{ arg: "arg0", op: "equals", value: "FROG20" }], returns: { return0: { choice: "arg1" } }, setArgs: {} };
  assert.deepEqual(model.draftProblems(draft, applyCoupon), {});
  const action = model.draftAction(draft, applyCoupon, "main.applyCoupon", { name: "x", dryRun: true, ttl: "15m" });
  assert.deepEqual(action.skip, { returns: ["arg1"] });
  assert.deepEqual(model.actionDraft(action, applyCoupon), draft);
  assert.equal(model.describeAction(action, applyCoupon), 'When code is "FROG20": skip and return subtotal');
});

test("incomplete and impossible drafts are refused", () => {
  const draft = model.emptyDraft(applyCoupon);
  assert.deepEqual(Object.keys(model.draftProblems(draft, applyCoupon)), ["return0"]);
  draft.returns.return0 = { choice: "constant", value: "1.5" };
  assert.ok(model.draftProblems(draft, applyCoupon).return0);
  assert.ok(model.draftProblems({ ...draft, mode: "set_args" }, applyCoupon).setArgs);
  assert.ok(model.validateValue("uint", 8, "256"));
  assert.equal(model.validateValue("int", 64, "-9223372036854775808"), "");
  assert.ok(model.validateValue("string", 128, "é".repeat(33)));
});

test("callers are warned about nil results", () => {
  const signature = { args: [], results: [{ name: "return0", type: "*Order", kind: "nilable" }, { name: "return1", type: "error", kind: "nilable" }] };
  const warnings = model.draftWarnings(model.emptyDraft(signature), signature).join("\n");
  assert.match(warnings, /every call/);
  assert.match(warnings, /can fail/);
  assert.match(warnings, /believe that the call succeeded/);
});

test("the same rule on two nodes is one activity", () => {
  const rule = (pid, matched) => ({
    id: "mcp-1", origin: "api", editable: true, spans: [], probes: [],
    actions: [{ name: "a", function: "main.f", skip: { returns: [] } }],
    action_results: [{ pid, name: "a", function: "main.f", status: "attached", calls: 10, matched, service_name: "s" }],
  });
  const merged = model.mergeRules([{ instance: { base: "a" }, rules: [rule(1, 2)] }, { instance: { base: "b" }, rules: [rule(2, 3)] }]);
  const [item] = model.activities(merged);
  assert.equal(item.kind, "live");
  assert.equal(item.matched, 5);
  assert.equal(item.rule.instances.length, 2);
  assert.equal(model.ruleOwner(item.rule), "AI agent");
});

test("processes to add are the ones that OBI neither observes nor excludes", () => {
  const instance = { base: "" };
  const processes = [
    { pid: 1, executable: "/bin/bash", instance }, { pid: 2, executable: "/bin/bash", instance },
    { pid: 3, executable: "/bin/api", metadata: { open_ports: "8080,45000" }, instance },
    { pid: 4, executable: "/bin/api", metadata: { open_ports: "8080" }, instance },
    { pid: 5, executable: "/bin/seen", ready: true, instance }, { pid: 6, executable: "/bin/obi", excluded: true, instance },
    { pid: 7, executable: "/bin/started", instance }, { pid: 8, instance },
  ];
  const candidates = model.candidateProcesses(processes, ({ pid }) => pid === 7);
  assert.deepEqual(candidates.map((item) => item.processes.map(({ pid }) => pid)), [[3, 4], [1], [2]]);
  assert.deepEqual(model.searchCandidates(candidates, "").map(({ name }) => name), ["api"]);
  assert.deepEqual(model.searchCandidates(candidates, "bash 2").map(({ processes: [{ pid }] }) => pid), [2]);
});

test("functions that can fail offer an error, constants for text, and JSON values", () => {
  const signature = {
    can_fail: true,
    args: [{ name: "arg0", parameter: "sku", type: "any", kind: "any", bits: 0 }, { name: "arg1", type: "double", kind: "decimal", bits: 64 }],
    results: [{ name: "return0", type: "String", kind: "string", bits: 0 }],
  };
  assert.deepEqual(model.replacementChoices(signature.results[0], signature).map(({ id }) => id), ["constant", "zero"]);
  assert.deepEqual(model.replacementChoices(applyCoupon.args[0], applyCoupon).map(({ id }) => id), ["zero"]);

  const draft = { ...model.emptyDraft(signature), mode: "fail" };
  assert.ok(model.draftProblems(draft, signature).error);
  draft.error = "out of stock";
  draft.when.push({ arg: "arg1", op: "greater_than", value: "1.5" });
  assert.deepEqual(model.draftProblems(draft, signature), {});
  const action = model.draftAction(draft, signature, "f", { name: "fail f", dryRun: true, ttl: "15m" });
  assert.deepEqual(action.skip, { error: "out of stock" });
  assert.equal(model.actionDraft(action, signature).mode, "fail");
  assert.match(model.describeAction(action, signature), /fail with "out of stock"/);
  assert.ok(model.matchesConditions({ arg1: "2.25" }, draft.when));
  assert.ok(!model.matchesConditions({ arg1: "1.25" }, draft.when));

  draft.mode = "skip";
  draft.returns.return0 = { choice: "constant", value: "zero" };
  assert.ok(model.draftProblems(draft, signature).return0);
});

const timedCall = (sequence, end, milliseconds, trace = "a", more = {}) => ({
  sequence, trace_id: trace, ended_at: `2026-01-01T00:00:0${end}Z`, duration_ns: milliseconds * 1e6, ...more,
});
const timedProbe = (name, recent, since = "2026-01-01T00:00:00.2Z") => ({ function: name, since, recent });

test("own time leaves out nested calls, and requests that began before the timing are dropped", () => {
  const recording = timing.createRecording();
  timing.recordCalls(recording, "1", [
    timedProbe("handler", [timedCall(1, "1.1", 100), timedCall(0, "0.6", 50, "early")]),
    timedProbe("lookup", [timedCall(0, "1.05", 40)], "2026-01-01T00:00:00.9Z"),
    timedProbe("parse", [timedCall(0, "1.03", 10)]), timedProbe("save", [timedCall(0, "1.07", 40)]), timedProbe("job", [timedCall(0, "1.2", 5, "")]),
  ]);
  const requests = timing.toRequests(recording);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].duration, 100e6);
  const own = Object.fromEntries(timing.rankFunctions(requests).map((item) => [item.function, item.own / 1e6]));
  // lookup and save overlap for 20 ms.
  assert.deepEqual(own, { handler: 40, lookup: 30, save: 40, parse: 10 });
  assert.equal(timing.toRequests(recording, Infinity, new Set(["lookup"])).find(({ trace }) => trace === "a").calls.length, 3);
});

test("requests that ran while OBI dropped calls are left out", () => {
  const recording = timing.createRecording();
  timing.recordCalls(recording, "1", [timedProbe("read", [timedCall(0, "0.5", 10, "a")]), timedProbe("serve", [])]);
  assert.equal(timing.hasGaps(recording, new Set()), false);
  timing.recordCalls(recording, "1", [
    timedProbe("read", [timedCall(4, "3", 10, "d"), timedCall(3, "2", 10, "c"), timedCall(0, "0.5", 10, "a", { cpu_ns: 7 })]),
    timedProbe("serve", [timedCall(2, "3.1", 200, "d"), timedCall(1, "1", 200, "b"), timedCall(0, "0.6", 200, "a")]),
  ]);
  const requests = timing.toRequests(recording);
  // Request b lost its call of read, and a and c could have more of them.
  assert.deepEqual(requests.map(({ trace }) => trace), ["d"]);
  assert.equal(timing.hasGaps(recording, new Set()), true);
  assert.equal(timing.hasGaps(recording, new Set(["read"])), false);
  assert.equal(timing.toRequests(recording, Infinity, new Set(["read"])).length, 3);
  assert.equal(recording.probes.get("1|read").calls[0].cpu_ns, 7);
  assert.equal(timing.toRequests(recording, timing.lastCallEnd(recording) - 1e9).length, 0);
});

test("work outside a request counts only when there are no requests", () => {
  const request = { calls: [{ function: "serve" }] };
  const accept = { calls: [{ function: "accept", root: true }, { function: "poll" }] };
  assert.deepEqual(timing.servedRequests([request, accept]), [request]);
  assert.deepEqual(timing.servedRequests([accept]), [accept]);
  assert.deepEqual(timing.servedRequests([request, { calls: [...accept.calls].reverse() }]), [request]);
});

test("a function without a name shows its main caller", () => {
  const recording = timing.createRecording();
  timing.recordCalls(recording, "1", [
    timedProbe("shop+0x10", [timedCall(0, "0.6", 100), timedCall(1, "1.6", 100, "b")]),
    timedProbe("shop+0x20", [timedCall(0, "0.59", 80), timedCall(1, "1.59", 80, "b"), timedCall(2, "2.5", 80, "c")]),
  ]);
  const calls = Map.groupBy(timing.toRequests(recording).flatMap((request) => request.calls), (call) => call.function);
  assert.equal(timing.mainCaller(calls.get("shop+0x20")), "shop+0x10");
  assert.equal(timing.mainCaller(calls.get("shop+0x10")), "");
});

test("functions that only wait are timed too, and show what they wait in", () => {
  const symbols = ["shop+0x10", "shop+0x20", "shop+0x30"];
  const functions = symbols.map((symbol) => ({ symbol, ...model.splitSymbol(symbol, "rust"), own: true }));
  assert.deepEqual(model.splitSymbol("shop.v2+0x1a40", "generic"), { group: "", name: "shop.v2+0x1a40" });
  const read = profile.readProfile([{
    period_ns: 10e6, samples: 5, since: "2026-01-01T00:00:00Z", until: "2026-01-01T00:00:01Z",
    functions: [...symbols.map((name) => ({ name, file: "shop" })), { name: "usleep", file: "libc.so.6" }, { name: "schedule" }],
    stacks: [{ frames: [1, 0], samples: 5 }, { frames: [4, 3, 2, 0], samples: 0, wait_ns: 900e6 }],
  }], functions, "rust");
  assert.deepEqual(profile.activeFunctions(read).map((item) => item.symbol), ["shop+0x20", "shop+0x30", "shop+0x10"]);
  assert.equal(profile.waitsIn(read, "shop+0x30"), "usleep");
  assert.equal(profile.waitsIn(read, "shop+0x10"), "");
  assert.deepEqual(profile.rankCPU(read, false).map((item) => [item.symbol, item.share]), [["shop+0x20", 1]]);
});

test("a value is named only when its calls are clearly slower", () => {
  const calls = (value, durations) => durations.map((duration) => ({ duration_ns: duration, values: { arg0: value, return0: "x" } }));
  const clue = timing.slowValue([...calls("FROG20", [900, 910, 905]), ...calls("", [1, 2, 3, 2])]);
  assert.deepEqual([clue.name, clue.value, clue.typical], ["arg0", "FROG20", 905]);
  assert.equal(timing.slowValue([...calls("a", [900, 910, 1]), ...calls("", [1, 2, 3, 2])]), null);
  assert.equal(timing.slowValue([...calls("a", [900, 910]), ...calls("", [1, 2, 3, 2])]), null);
});

test("timing goes on while a value that looks slow is too rare", () => {
  const requests = (value, durations, name = "score") => durations.map((duration) => {
    const call = { function: name, duration_ns: duration, own: duration, values: { arg0: value } };
    return { duration, calls: [call] };
  });
  const usual = requests("card", Array(20).fill(5));
  assert.equal(timing.needsMoreCalls([...usual, ...requests("gift_card", [130])]), true);
  assert.equal(timing.needsMoreCalls([...usual, ...requests("gift_card", [130, 131])]), true);
  assert.equal(timing.needsMoreCalls([...usual, ...requests("gift_card", [130, 131, 132])]), false);
  assert.equal(timing.needsMoreCalls(usual), false);
  assert.equal(timing.needsMoreCalls([]), false);
  // A small function that varies does not explain the slow requests.
  const small = usual.map((request, index) => ({
    duration: 1000, calls: [...requests("card", [1000])[0].calls, { function: "tag", duration_ns: index ? 1 : 9, own: index ? 1 : 9, values: { arg0: String(index) } }],
  }));
  assert.equal(timing.needsMoreCalls(small), false);
});

test("CPU time counts toward the service's own function, and to its callees", () => {
  const functions = [
    { symbol: "main.handle", group: "main", name: "handle", own: true },
    { symbol: "main.burn", group: "main", name: "burn", own: true },
    { symbol: "math.Sqrt", group: "math", name: "Sqrt", own: false },
  ];
  const read = profile.readProfile([{
    period_ns: 10e6, samples: 10, since: "2026-01-01T00:00:00Z", until: "2026-01-01T00:00:01Z",
    functions: [{ name: "main.handle", file: "main.go" }, { name: "main.burn", file: "main.go" }, { name: "math.Sqrt", file: "sqrt.go" }, { name: "schedule" }, { name: "runtime.mcall", file: "asm.s" }],
    stacks: [{ frames: [3, 2, 1, 0], samples: 6 }, { frames: [0], samples: 1 }, { frames: [3, 4], samples: 3 }],
  }], functions, "go");
  const shares = (items) => Object.fromEntries(items.map((item) => [item.name, item.share]));
  assert.equal(read.load, 0.1);
  assert.deepEqual(shares(profile.rankCPU(read, false)), { burn: 0.6, "": 0.3, handle: 0.1 });
  assert.deepEqual(shares(profile.rankCPU(read, true)), { Sqrt: 0.6, "runtime.mcall": 0.3, handle: 0.1 });
  assert.deepEqual(profile.activeFunctions(read).map((item) => item.name), ["handle", "burn"]);
  assert.deepEqual(profile.rankCallees(read, "main.handle").callees.map((callee) => callee.name), ["burn", ""]);
  assert.equal(profile.readProfile([], functions, "go"), null);
});

test("profiled Node.js functions are found by file and name", () => {
  const item = { symbol: "/app/catalog.cjs:exports.price", ...model.splitSymbol("/app/catalog.cjs:exports.price", "nodejs"), own: true };
  const read = profile.readProfile([{
    period_ns: 1, samples: 1, since: "2026-01-01T00:00:00Z", until: "2026-01-01T00:00:01Z",
    functions: [{ name: "price", file: "/app/catalog.cjs" }], stacks: [{ frames: [0], samples: 1 }],
  }], [item], "nodejs");
  assert.equal(profile.rankCPU(read, false)[0].symbol, item.symbol);
});

test("the share on the CPU is known only for enough measured time", () => {
  const share = (calls) => profile.cpuShare(calls, (call) => call.duration_ns);
  assert.equal(share([{ duration_ns: 900e6, cpu_ns: 90e6 }, { duration_ns: 100e6 }]), 0.1);
  assert.equal(share([{ duration_ns: 900e6 }]), null);
  assert.equal(share([{ duration_ns: 1e6, cpu_ns: 0 }]), null);
});

test("spans of functions with the same name get distinct names", () => {
  const functions = [{ symbol: "shop/a.New", name: "New" }, { symbol: "shop/b.New", name: "New" }, { symbol: "main.run", name: "run" }];
  assert.deepEqual(model.spansFor(functions).map((span) => span.name), ["shop/a.New", "shop/b.New", "run"]);
  assert.equal(model.spansFor(functions)[1].on.function_span, "shop/b.New");
});

test("profiled .NET methods are found by the names that OBI lists", () => {
  const names = {
    "Shop.Checkout.Total": "Shop.Checkout.Total",
    "Shop.Checkout/Rules.Pick": "Shop.Checkout+Rules.Pick",
    "Shop.Repository`1.Find": "Shop.Repository.Find",
    "Shop.Coupons/<Later>d__0.MoveNext": "Shop.Coupons.Later",
    "Program.<<Main>$>g__Total|0_0": "Program.Total",
    "Program/<>c__DisplayClass0_0.<<Main>$>g__Total|1": "Program.Total",
    "Program/<<<Main>$>g__Load|0_1>d.MoveNext": "Program.Load",
  };
  for (const [profiled, symbol] of Object.entries(names)) {
    const item = { symbol, ...model.splitSymbol(symbol, "dotnet"), own: model.isOwnCode(symbol, "dotnet", "") };
    const read = profile.readProfile([{
      period_ns: 1, samples: 1, since: "2026-01-01T00:00:00Z", until: "2026-01-01T00:00:01Z",
      functions: [{ name: profiled, file: "shop.dll" }], stacks: [{ frames: [0], samples: 1 }],
    }], [item], "dotnet");
    assert.equal(profile.rankCPU(read, false)[0].symbol, symbol, profiled);
  }
  assert.equal(model.isOwnCode("Newtonsoft.Json.JsonConvert.SerializeObject", "dotnet", ""), false);
});

test("mangled functions show their readable names", () => {
  const names = {
    _R1: ["fraud::scoring::risk_score", "fraud::scoring", "risk_score"],
    _R2: ["orders::main::{closure#0}", "orders", "main::{closure#0}"],
    _R3: ["<orders::Order as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<bytes::BytesMut>>", "orders::Order as Serialize", "serialize::<&mut Serializer<BytesMut>>"],
    _R4: ["<orders::pricing::Cart<orders::Order>>::copies", "orders::pricing::Cart<Order>", "copies"],
    _Z5: ["shop::quote(int, std::string)", "shop", "quote(int, string)"],
    _Z6: ["shop::Money::operator<", "shop::Money", "operator<"],
  };
  model.replaceNames(Object.fromEntries(Object.entries(names).map(([symbol, [name]]) => [symbol, name])));
  for (const [symbol, [, group, name]] of Object.entries(names)) assert.deepEqual(model.splitSymbol(symbol, "rust"), { group, name });
  model.learnNames({ _R1: "other" });
  assert.equal(model.fullName("_R1"), "fraud::scoring::risk_score");
  const functions = Object.keys(names).map((symbol) => ({ symbol, ...model.splitSymbol(symbol, "rust") }));
  assert.deepEqual(model.searchSymbols(functions, "scoring::risk").map((item) => item.symbol), ["_R1"]);
  assert.equal(model.isOwnCode("_R1", "rust", "", new Set(["_R1"])), true);
  assert.equal(model.isOwnCode("_R2", "rust", "", new Set(["_R1"])), false);
});
