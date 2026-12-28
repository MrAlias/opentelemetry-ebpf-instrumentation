// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

(() => {
  const KEY = Symbol.for('otel-ebpf-instrumentation.node.dynamic');
  if (globalThis[KEY]) return;

  const fs = require('fs');
  const net = require('net');
  const crypto = require('crypto');
  const { AsyncLocalStorage, createHook } = require('async_hooks');
  const { types } = require('util');
  const { performance } = require('perf_hooks');
  const Module = require('module');
  const API = Symbol.for('opentelemetry.js.api.1');
  const SPAN = Symbol.for('OpenTelemetry Context Key SPAN');
  const PREFIX = '/dev/null/obi-dy/';
  const ZERO = '0000000000000000';
  const MAX_SYMBOLS = 100000;
  const MAX_OBJECTS = 20000;
  const MAX_SYMBOL_BYTES = 64 * 1024 * 1024;
  const MAX_DEPTH = 5;
  const MAX_ARGS = 12;
  const MAX_STRING = 127;
  const MAX_PAYLOAD = 1900;
  const MAX_REQUEST = 2 * 65536;
  const scopes = new AsyncLocalStorage();
  // An action stops when OBI has not renewed it for this long, for example after a crash.
  const ACTION_LEASE_MS = 30000;
  const probes = new Map();
  const actions = new Map();
  const hooks = new Set();
  const wrappers = new WeakMap();
  const token = crypto.randomBytes(16);
  let session;
  let revision = 1n;
  let catalog = new Map();
  let nextInvocation = 0n;
  let emitting = false;
  let lastScope;

  function signal(value) {
    if (emitting) return;
    emitting = true;
    try { fs.existsSync(PREFIX + value); } catch (_) {}
    finally { emitting = false; }
  }

  function current() {
    let scope = scopes.getStore();
    while (scope && (!scope.active || !probes.has(scope.cookie))) scope = scope.previous;
    return scope;
  }

  function refresh() {
    const scope = current();
    if (scope === lastScope) return;
    lastScope = scope;
    signal('c' + (scope ? scope.cookie + scope.id : ZERO + ZERO));
  }

  function stringValue(value) {
    try {
      const text = String(value);
      let end = Math.min(text.length, MAX_STRING);
      while (end && Buffer.byteLength(text.slice(0, end)) > MAX_STRING) end--;
      if (end && /[\uD800-\uDBFF]/.test(text[end - 1])) end--;
      return text.slice(0, end);
    } catch (_) { return undefined; }
  }

  function sdkContext() {
    const api = globalThis[API];
    const manager = api && api.context;
    if (!manager || typeof manager.active !== 'function' || typeof manager.with !== 'function') return;
    const context = manager.active();
    const span = context && context.getValue(SPAN);
    const parent = span && span.spanContext();
    return { manager, context, parent };
  }

  function validParent(parent) {
    return parent && /^[a-f0-9]{32}$/.test(parent.traceId) &&
      parent.traceId !== ZERO + ZERO && /^[a-f0-9]{16}$/.test(parent.spanId) && parent.spanId !== ZERO;
  }

  function nonRecordingSpan(context) {
    return {
      spanContext: () => context,
      isRecording: () => false,
      setAttribute() { return this; }, setAttributes() { return this; },
      addEvent() { return this; }, addLink() { return this; }, addLinks() { return this; },
      setStatus() { return this; }, updateName() { return this; },
      end() {}, recordException() {},
    };
  }

  // Values have no declared type, so a constant is JSON, or a string when it is not valid JSON.
  function constant(text) {
    if (text === 'zero') return undefined;
    try { return JSON.parse(text); } catch (_) { return text; }
  }

  // Converts text to the type of an argument that was passed. Throws when it has no such value.
  function convert(text, like) {
    switch (typeof like) {
      case 'string': return text === 'zero' ? '' : text;
      case 'number': {
        const number = text === 'zero' ? 0 : text.trim() ? Number(text) : NaN;
        if (Number.isNaN(number)) throw new TypeError(text + ' is not a number');
        return number;
      }
      case 'bigint': return text === 'zero' ? 0n : BigInt(text);
      case 'boolean':
        if (!['true', 'false', 'zero'].includes(text)) throw new TypeError(text + ' is not a boolean');
        return text === 'true';
      default: return constant(text);
    }
  }

  function matches({ index, op, value }, args) {
    const actual = args[index];
    if (!['string', 'number', 'bigint', 'boolean'].includes(typeof actual)) return false;
    let expected;
    try { expected = convert(value, actual); } catch (_) { return false; }
    switch (op) {
      case 'equals': return actual === expected;
      case 'not_equals': return actual !== expected;
      case 'greater_than': return typeof actual !== 'string' && actual > expected;
      case 'less_than': return typeof actual !== 'string' && actual < expected;
      default: return false;
    }
  }

  function copyOr(text, args, otherwise) {
    const source = /^arg(\d+)$/.exec(text);
    return source ? args[source[1]] : otherwise(text);
  }

  // Returns undefined when a value does not fit the argument that was passed.
  function replace(action, args) {
    const replaced = [...args];
    try {
      for (const { index, value } of action.replacements) {
        replaced[index] = copyOr(value, args, text => convert(text, args[index]));
      }
    } catch (_) { return undefined; }
    return replaced;
  }

  function run(hook, receiver, args) {
    const { action, original } = hook;
    const now = performance.now();
    if (!action || now >= action.expires || now - action.renewed >= ACTION_LEASE_MS) {
      return Reflect.apply(original, receiver, args);
    }
    action.calls++;
    const replaced = action.conditions.every(condition => matches(condition, args)) && replace(action, args);
    if (!replaced) return Reflect.apply(original, receiver, args);
    action.matched++;
    if (action.dryRun) return Reflect.apply(original, receiver, args);
    if (action.mode === 'set') return Reflect.apply(original, receiver, replaced);

    const asynchronous = types.isAsyncFunction(original);
    if (action.mode === 'error') {
      const error = new Error(action.error);
      if (asynchronous) return Promise.reject(error);
      throw error;
    }
    const result = action.returns === undefined ? undefined : copyOr(action.returns, args, constant);
    return asynchronous ? Promise.resolve(result) : result;
  }

  function invoke(probe, hook, receiver, args) {
    if (!probe.active || emitting) return run(hook, receiver, args);
    let scope;
    let sdk;
    try {
      const previous = current();
      sdk = sdkContext();
      const sdkParent = sdk && validParent(sdk.parent) ? sdk.parent : undefined;
      const sdkRoot = sdk && previous && previous.sdk && !sdkParent;
      if (!sdkParent && !sdkRoot) sdk = undefined;
      const parent = sdkRoot ? undefined : sdkParent || (previous && previous.context);
      const context = {
        traceId: parent ? parent.traceId : crypto.randomBytes(16).toString('hex'),
        spanId: crypto.randomBytes(8).toString('hex'),
        traceFlags: parent ? parent.traceFlags : 1,
        traceState: parent && parent.traceState,
        isRemote: false,
      };
      scope = {
        cookie: probe.cookie, id: (++nextInvocation).toString(16).padStart(16, '0'),
        context, parentId: parent ? parent.spanId : ZERO, previous, active: true, sdk: !!sdk,
        start: process.hrtime.bigint(), attrs: {},
      };
      // Conversion may execute application code. Suppress recursive probes in it.
      emitting = true;
      try {
        for (let i = 0; i < Math.min(args.length, MAX_ARGS); i++) {
          const value = stringValue(args[i]);
          if (value !== undefined) scope.attrs['arg' + i] = value;
        }
      } finally { emitting = false; }
      signal('s' + scope.cookie + scope.id + context.traceId + context.spanId + scope.parentId +
        (context.traceFlags & 255).toString(16).padStart(2, '0') +
        (sdk ? '0' : '1'));
      lastScope = scope;
    } catch (_) { return run(hook, receiver, args); }

    const finish = (value, failed) => {
      if (!scope.active) return;
      scope.active = false;
      try {
        emitting = true;
        let text;
        try { text = stringValue(failed && value ? value.message || value : value); }
        finally { emitting = false; }
        if (text !== undefined) scope.attrs[failed ? 'exception.message' : 'return0'] = text;
        const record = {
          v: 1, name: 'dynamic', tid: scope.context.traceId, sid: scope.context.spanId,
          durNs: String(process.hrtime.bigint() - scope.start),
          status: failed ? 2 : 0, attrs: scope.attrs,
        };
        let payload = JSON.stringify(record);
        // Keep return/exception attributes when the combined argument budget is full.
        for (let i = MAX_ARGS - 1; Buffer.byteLength(payload) > MAX_PAYLOAD && i >= 0; i--) {
          delete record.attrs['arg' + i];
          payload = JSON.stringify(record);
        }
        signal('e' + scope.cookie + scope.id + payload);
      } catch (_) {} finally { refresh(); }
    };

    const call = () => {
      try {
        const result = run(hook, receiver, args);
        if (types.isPromise(result)) {
          // Return the chained promise so rejection semantics remain observable
          // to the caller; an ignored side-chain would mask unhandled rejections.
          return result.then(value => { finish(value, false); return value; }, error => {
            finish(error, true); throw error;
          });
        }
        finish(result, false);
        return result;
      } catch (error) { finish(error, true); throw error; }
    };
    try {
      return scopes.run(scope, () => sdk
        ? sdk.manager.with(sdk.context.setValue(SPAN, nonRecordingSpan(scope.context)), call)
        : call());
    } finally { refresh(); }
  }

  function discover() {
    const found = new Map();
    let visited = 0;
    let symbolBytes = 0;
    for (const mod of Object.values(Module._cache)) {
      if (!mod || !mod.filename || /[/\\]@opentelemetry[/\\]/.test(mod.filename)) continue;
      const seen = new WeakSet();
      function walk(owner, key, value, name, depth, descriptor) {
        if (!value || (typeof value !== 'object' && typeof value !== 'function') || depth > MAX_DEPTH) return;
        const wrapped = wrappers.get(value);
        if (++visited > MAX_OBJECTS || found.size >= MAX_SYMBOLS || (types.isProxy(value) && !wrapped)) return;
        const original = wrapped ? wrapped.original : value;
        if (typeof original === 'function' && descriptor && (descriptor.writable || descriptor.configurable) &&
            !types.isGeneratorFunction(original) && !/^class\s/.test(Function.prototype.toString.call(original))) {
          const bytes = Buffer.byteLength(name);
          if (bytes <= 65536 && symbolBytes + bytes <= MAX_SYMBOL_BYTES) {
            found.set(name, { owner, key, original, descriptor });
            symbolBytes += bytes;
          }
        }
        if (seen.has(value)) return;
        seen.add(value);
        for (const prop of Object.getOwnPropertyNames(value)) {
          if (prop === 'constructor' || prop === 'caller' || prop === 'arguments') continue;
          const desc = Object.getOwnPropertyDescriptor(value, prop);
          if (!desc || !('value' in desc)) continue;
          walk(value, prop, desc.value, name + '.' + prop, depth + 1, desc);
        }
      }
      try {
        walk(mod, 'exports', mod.exports, mod.filename + ':exports', 0,
          Object.getOwnPropertyDescriptor(mod, 'exports'));
      } catch (_) {}
      if (visited > MAX_OBJECTS || found.size >= MAX_SYMBOLS) break;
    }
    if (found.size !== catalog.size || [...found].some(([name, entry]) => {
      const old = catalog.get(name);
      return !old || old.original !== entry.original || old.owner !== entry.owner;
    })) revision++;
    catalog = found;
    return catalog;
  }

  function find(name) {
    const entry = discover().get(name);
    if (!entry) throw new Error('No writable CommonJS function matches ' + name);
    return entry;
  }

  // A hook replaces one export for as long as it has a probe or an action.
  function hookFor(entry) {
    for (const hook of hooks) {
      if (hook.owner === entry.owner && hook.key === entry.key && hook.original === entry.original) return hook;
    }
    const hook = { ...entry };
    hook.wrapper = new Proxy(entry.original, {
      apply(_, receiver, args) {
        return hook.probe ? invoke(hook.probe, hook, receiver, args) : run(hook, receiver, args);
      },
    });
    Object.defineProperty(entry.owner, entry.key, { ...entry.descriptor, value: hook.wrapper });
    wrappers.set(hook.wrapper, hook);
    hooks.add(hook);
    return hook;
  }

  function release(hook) {
    if (hook.probe || hook.action) return;
    const descriptor = Object.getOwnPropertyDescriptor(hook.owner, hook.key);
    if (descriptor && descriptor.value === hook.wrapper) {
      Object.defineProperty(hook.owner, hook.key, { ...descriptor, value: hook.original });
    }
    hooks.delete(hook);
  }

  function detach(cookie) {
    const probe = probes.get(cookie);
    if (!probe) return;
    probe.active = false;
    probes.delete(cookie);
    if (probe.hook.probe === probe) probe.hook.probe = undefined;
    release(probe.hook);
  }

  function attach(name, cookie) {
    const hook = hookFor(find(name));
    const prior = hook.probe;
    if (prior && prior.cookie === cookie) return;
    hook.probe = { cookie, hook, active: true };
    probes.set(cookie, hook.probe);
    if (prior) detach(prior.cookie);
  }

  function detachAction(cookie) {
    const action = actions.get(cookie);
    if (!action) return;
    actions.delete(cookie);
    action.hook.action = undefined;
    release(action.hook);
  }

  function argumentIndex(name) { return Number(name.slice('arg'.length)); }

  function attachAction(name, cookie, definition) {
    const next = () => definition.string();
    const list = () => Array.from({ length: Number(next()) }, next);
    const now = performance.now();
    const action = {
      renewed: now, expires: now + Number(next()), dryRun: next() === 'true', mode: next(),
      calls: 0, matched: 0, conditions: [], replacements: [],
    };
    const conditions = list();
    for (let i = 0; i < conditions.length; i += 3) {
      action.conditions.push({ index: argumentIndex(conditions[i]), op: conditions[i + 1], value: conditions[i + 2] });
    }
    const values = list();
    if (action.mode === 'error') action.error = values[0];
    else if (action.mode === 'skip') {
      if (values.length > 1) throw new Error('skip.returns has ' + values.length + ' values, a function has one result');
      action.returns = values[0];
    } else {
      for (let i = 0; i < values.length; i += 2) {
        action.replacements.push({ index: argumentIndex(values[i]), value: values[i + 1] });
      }
    }
    const hook = hookFor(find(name));
    if (hook.action) throw new Error('The function already has an action');
    action.hook = hook;
    hook.action = action;
    actions.set(cookie, action);
  }

  function renewAction(cookie) {
    const action = actions.get(cookie);
    if (!action) throw new Error('The action is no longer attached');
    action.renewed = performance.now();
    return [action.calls, action.matched].map(String);
  }

  // The argument count, then name, type, kind and bits of each argument and of the result.
  function describe(name) {
    const { original } = find(name);
    const value = ['', 'any', 'any', '0'];
    return [String(original.length), ...Array(original.length + 1).fill(value).flat()];
  }

  function wireString(value) {
    const text = Buffer.from(value);
    const size = Buffer.alloc(4); size.writeUInt32BE(text.length);
    return Buffer.concat([size, text]);
  }

  // Reads the fields of a request. Throws a RangeError when the request is incomplete.
  function reader(data, offset = 0) {
    const take = size => {
      if (offset + size > data.length) throw new RangeError('Incomplete agent command');
      return data.subarray(offset, offset += size);
    };
    const bytes = () => take(take(4).readUInt32BE());
    return {
      take, bytes,
      string: () => bytes().toString(),
      cookie: () => take(8).toString('hex'),
    };
  }

  function parse(data) {
    const input = reader(data);
    const request = { token: input.take(16), session: input.take(16).toString('hex'), op: input.take(1)[0] };
    if ([2, 5, 8].includes(request.op)) request.name = input.string();
    if ([2, 3, 5, 6, 7].includes(request.op)) request.cookie = input.cookie();
    if (request.op === 5) request.definition = input.bytes();
    return request;
  }

  function reply(strings) {
    const count = Buffer.alloc(4); count.writeUInt32BE(strings.length);
    return Buffer.concat([Buffer.from([0]), count, ...strings.map(wireString)]);
  }

  function command(request) {
    if (!crypto.timingSafeEqual(request.token, token)) throw new Error('Invalid agent token');
    if (request.op === 4) {
      if (request.session !== session) {
        for (const cookie of probes.keys()) detach(cookie);
        for (const cookie of actions.keys()) detachAction(cookie);
        session = request.session;
      }
      return Buffer.from([0]);
    }
    if (request.session !== session) throw new Error('Agent session was replaced');
    switch (request.op) {
      case 1: return reply([...discover().keys()].sort());
      case 2: attach(request.name, request.cookie); break;
      case 3: detach(request.cookie); break;
      case 5: attachAction(request.name, request.cookie, reader(request.definition)); break;
      case 6: detachAction(request.cookie); break;
      case 7: return reply(renewAction(request.cookie));
      case 8: return reply(describe(request.name));
      default: throw new Error('Unknown agent command');
    }
    return Buffer.from([0]);
  }

  const server = net.createServer(socket => {
    socket.unref();
    socket.setTimeout(5000, () => socket.destroy());
    socket.on('error', () => {});
    let data = Buffer.alloc(0);
    let complete = false;
    socket.on('data', chunk => {
      if (complete) return;
      data = Buffer.concat([data, chunk]);
      if (data.length > MAX_REQUEST) { socket.destroy(); return; }
      let request;
      try { request = parse(data); } catch (_) { return; }
      complete = true;
      try { socket.end(command(request)); }
      catch (error) { socket.end(Buffer.concat([Buffer.from([1]), wireString(String(error.message))])); }
    });
  });
  server.on('error', () => {});
  server.listen(0, '127.0.0.1', () => { server.unref(); announce(); });
  function announce() {
    const address = server.address();
    if (!address) return;
    discover();
    signal('r' + BigInt(address.port).toString(16).padStart(16, '0') + token.toString('hex') +
      revision.toString(16).padStart(16, '0'));
  }
  const hook = createHook({ before: refresh, after: refresh });
  hook.enable();
  const timer = setInterval(announce, 1000);
  timer.unref();
  globalThis[KEY] = { version: 1 };
})();
