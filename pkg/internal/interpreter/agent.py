# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# OBI runs this in the interpreter of an instrumented process, with ENDPOINT and TOKEN set.
# It serves the protocol of pkg/internal/agentctl on an abstract Unix socket.

import _socket
import _thread
import contextvars
import datetime
import decimal
import functools
import hmac
import inspect
import itertools
import json
import os
import re
import struct
import sys
import time
import types

KEY = "_obi_dynamic_agent"
# An action stops when OBI has not renewed it for this long, for example after a crash.
ACTION_LEASE_SECONDS = 30
ACCEPT_TIMEOUT_SECONDS = 5
MAX_SYMBOLS = 100000
MAX_SYMBOL_BYTES = 65536
MAX_CATALOG_BYTES = 64 * 1024 * 1024
MAX_DEPTH = 5
MAX_REQUEST = 2 * 65536
LIST, ATTACH, DETACH, CLAIM, ACT, DETACH_ACTION, RENEW_ACTION, DESCRIBE, HEARTBEAT = range(1, 10)
# Spans pause while OBI has not sent a request for this long.
SPAN_LEASE_SECONDS = 30
# OBI recognizes this ioctl on descriptor 0, and the first byte of its argument.
IOCTL_REQUEST = 0x0B10B1
IOCTL_OPERATION = b"\x0b"
MAX_ARGS = 12
MAX_VALUE_BYTES = 127
MAX_PAYLOAD = 1900
MAX_RENDER_DEPTH = 2
MAX_RENDER_ITEMS = 8
SCALARS = (bool, int, float, decimal.Decimal, datetime.datetime, datetime.date, datetime.time, datetime.timedelta)
NO_ID = "0" * 16
COMPARABLE = (str, int, float, decimal.Decimal)
UNSUPPORTED_FLAGS = inspect.CO_GENERATOR | inspect.CO_ASYNC_GENERATOR | inspect.CO_ITERABLE_COROUTINE
STDLIB = getattr(sys, "stdlib_module_names", ())
STDLIB_DIR = os.path.dirname(os.__file__) + os.sep
MISSING = object()


def unpatched(module, name):
    """Returns a function of the interpreter even when gevent or eventlet replaced it."""
    for library in ("gevent.monkey", "eventlet.patcher"):
        patcher = sys.modules.get(library)
        try:
            if library == "gevent.monkey" and patcher:
                return patcher.get_original(module, name)
            if patcher:
                return getattr(patcher.original(module), name)
        except Exception:
            pass
    return getattr(sys.modules[module], name)


try:
    import fcntl
except ImportError:
    fcntl = None  # Some minimal builds lack it. Spans need it, actions do not.

start_thread = unpatched("_thread", "start_new_thread")
monotonic = time.monotonic


def constant(text):
    """Values have no declared type, so a constant is JSON, or a string when it is not valid JSON."""
    if text == "zero":
        return None
    try:
        return json.loads(text)
    except ValueError:
        return text


def convert(text, like):
    """Converts text to the type of an argument that was passed. Raises when it has no such value."""
    zero = text == "zero"
    if isinstance(like, bool):
        return {"true": True, "false": False, "zero": False}[text]
    if isinstance(like, str):
        return "" if zero else text
    if isinstance(like, (int, float, decimal.Decimal)):
        kind = next(kind for kind in (int, float, decimal.Decimal) if isinstance(like, kind))
        return kind(0) if zero else kind(text)
    return constant(text)


class Action:
    def __init__(self, cookie, hook, definition):
        now = monotonic()
        self.cookie, self.hook = cookie, hook
        self.renewed = now
        self.expires = now + int(definition.string()) / 1000
        self.dry_run = definition.string() == "true"
        self.mode = definition.string()
        conditions, values = definition.strings(), definition.strings()
        self.conditions = [
            (hook.parameter(arg), op, value)
            for arg, op, value in zip(conditions[::3], conditions[1::3], conditions[2::3])
        ]
        self.replacements = []
        self.value = None
        if self.mode == "set":
            self.replacements = [(hook.parameter(arg), self.source(value)) for arg, value in zip(values[::2], values[1::2])]
        elif self.mode == "error":
            self.value = values[0]
        elif len(values) > 1:
            raise ValueError("skip.returns has %d values, a function has one result" % len(values))
        elif values:
            self.value = self.source(values[0])
        self.calls = self.matched = 0

    def source(self, text):
        """Returns the parameter that a value names, or the text of a constant."""
        return self.hook.parameter(text) if re.match(r"arg\d+\Z", text) else text

    def active(self):
        now = monotonic()
        return now < self.expires and now - self.renewed < ACTION_LEASE_SECONDS


def render(value, depth=0):
    """Describes a value without running code of the application, which could be slow or have effects."""
    kind = type(value)
    if value is None or kind in SCALARS:
        return str(value)
    if isinstance(value, str):
        text = str.__getitem__(value, slice(MAX_VALUE_BYTES))
        return text if depth == 0 else str.__repr__(text)
    if depth < MAX_RENDER_DEPTH:
        nested = functools.partial(render, depth=depth + 1)
        if kind in (list, tuple, set, frozenset):
            opening, closing = {list: "[]", tuple: "()"}.get(kind, "{}")
            return opening + ", ".join(map(nested, itertools.islice(value, MAX_RENDER_ITEMS))) + closing
        if kind is dict:
            items = itertools.islice(value.items(), MAX_RENDER_ITEMS)
            return "{" + ", ".join(nested(key) + ": " + nested(item) for key, item in items) + "}"
        if not isinstance(value, (type, types.ModuleType, types.FunctionType)):
            try:
                fields = object.__getattribute__(value, "__dict__")
            except AttributeError:
                fields = None
            if type(fields) is dict and fields:
                items = itertools.islice(fields.items(), MAX_RENDER_ITEMS)
                return kind.__name__ + "(" + ", ".join("%s=%s" % (name, nested(item)) for name, item in items) + ")"
    return "<" + kind.__name__ + ">"


def attribute(value):
    try:
        text = render(value)
    except Exception:
        text = "<" + type(value).__name__ + ">"
    return text.encode("utf-8", "replace")[:MAX_VALUE_BYTES].decode("utf-8", "ignore")


# The innermost call that is being reported. New tasks inherit it.
current_call = contextvars.ContextVar("obi_call", default=None)
# What OBI believes to run on this thread. Unlike threading.local, gevent does not patch this.
thread_state = unpatched("_thread", "_local")()
invocations = itertools.count(int.from_bytes(os.urandom(7), "big"))
last_request = monotonic()


def spans_wanted():
    return monotonic() - last_request < SPAN_LEASE_SECONDS


def signal(message):
    try:
        fcntl.ioctl(0, IOCTL_REQUEST, bytearray(IOCTL_OPERATION + message.encode("utf-8", "replace") + b"\0"), True)
    except OSError:
        pass  # No driver knows this request. OBI saw it when the system call started.


def activate(call):
    """Tells OBI which call the requests of this thread belong to."""
    if call is not None and not call.active:
        call = None
    if getattr(thread_state, "call", None) is not call:
        thread_state.call = call
        signal("c" + (call.key if call else NO_ID + NO_ID))


def in_greenlet():
    greenlet = sys.modules.get("greenlet")
    return greenlet is not None and greenlet.getcurrent().parent is not None


def sdk_parent():
    """Returns the OpenTelemetry modules and the context of the active span of the application."""
    trace, context = sys.modules.get("opentelemetry.trace"), sys.modules.get("opentelemetry.context")
    if trace is None or context is None:
        return None
    parent = trace.get_current_span().get_span_context()
    return (trace, context, parent) if parent.is_valid else None


class Call:
    """One call of a function that has a span."""

    def __init__(self, cookie, hook, args, kwargs):
        previous = current_call.get()
        while previous is not None and not previous.active:
            previous = previous.previous
        self.previous = previous
        self.key = cookie.hex() + "%016x" % next(invocations)
        self.span_id = os.urandom(8).hex()
        self.attributes = {}
        self.detach = None
        for index in range(min(len(hook.parameters), MAX_ARGS)):
            value = hook.value(index, args, kwargs)
            if value is not MISSING:
                self.attributes["arg%d" % index] = attribute(value)

        try:
            sdk = sdk_parent()
        except Exception:
            sdk = None
        self.sdk = sdk is not None
        # The application left its trace on purpose, inside a call that belongs to that trace.
        new_root = previous is not None and previous.sdk and not self.sdk
        parent_id, self.flags = NO_ID, 1
        if self.sdk:
            parent = sdk[2]
            self.trace_id, parent_id, self.flags = "%032x" % parent.trace_id, "%016x" % parent.span_id, int(parent.trace_flags)
        elif previous is not None and not new_root:
            self.trace_id, parent_id, self.flags = previous.trace_id, previous.span_id, previous.flags
        else:
            self.trace_id = os.urandom(16).hex()

        # Without a span of the application, OBI looks for the request that this call belongs to.
        adopt = not self.sdk and not new_root
        if adopt:
            activate(previous)
        self.active = True
        self.started = time.perf_counter_ns()
        signal("s%s%s%s%s%02x%d" % (self.key, self.trace_id, self.span_id, parent_id, self.flags & 255, adopt))
        thread_state.call = self
        if in_greenlet():
            # Other greenlets run on this thread before the call ends.
            activate(None)
        self.token = current_call.set(self)
        if self.sdk:
            self.attach_sdk(*sdk)

    def attach_sdk(self, trace, context, parent):
        try:
            own = trace.SpanContext(
                parent.trace_id, int(self.span_id, 16), False, parent.trace_flags, parent.trace_state
            )
            token = context.attach(trace.set_span_in_context(trace.NonRecordingSpan(own)))
            self.detach = lambda: context.detach(token)
        except Exception:
            pass

    def finish(self, result=None, error=None):
        try:
            duration = time.perf_counter_ns() - self.started
            if self.detach is not None:
                self.detach()
            if error is None:
                self.attributes["return0"] = attribute(result)
            else:
                self.attributes["exception.message"] = self.message(error)
            signal("e" + self.key + self.payload(duration, error is not None))
        except Exception:
            pass
        finally:
            self.active = False
            try:
                current_call.reset(self.token)
            except ValueError:
                pass  # The coroutine was closed from another context.
            if getattr(thread_state, "call", None) is self:
                activate(None if in_greenlet() else self.previous)

    @staticmethod
    def message(error):
        try:
            return attribute(str(error) or type(error).__name__)
        except Exception:
            return type(error).__name__

    def payload(self, duration, failed):
        record = {
            "v": 1, "name": "dynamic", "tid": self.trace_id, "sid": self.span_id,
            "durNs": str(duration), "status": 2 if failed else 0, "attrs": self.attributes,
        }
        for index in range(MAX_ARGS - 1, -2, -1):
            text = json.dumps(record, ensure_ascii=False)
            if len(text.encode("utf-8", "replace")) <= MAX_PAYLOAD:
                break
            # Results and errors matter more than the last arguments.
            self.attributes.pop("arg%d" % index, None)
        return text


class Steps:
    """Runs a coroutine, and tells OBI each time that it resumes or waits."""

    def __init__(self, coroutine, call):
        self.coroutine, self.call = coroutine, call

    def __await__(self):
        return self

    def __iter__(self):
        return self

    def __next__(self):
        return self.send(None)

    def step(self, advance, *args):
        before = getattr(thread_state, "call", None)
        activate(self.call)
        try:
            return advance(*args)
        finally:
            activate(before)

    def send(self, value):
        return self.step(self.coroutine.send, value)

    def throw(self, *error):
        return self.step(self.coroutine.throw, *error)

    def close(self):
        return self.step(self.coroutine.close)


class Hook:
    """Replaces the code of one function while it has an action or a span."""

    def __init__(self, function):
        self.function = function
        self.code = code = function.__code__
        self.parameters = code.co_varnames[: code.co_argcount + code.co_kwonlyargcount]
        self.positional = code.co_argcount
        self.positional_only = code.co_posonlyargcount
        self.original = types.FunctionType(
            code, function.__globals__, function.__name__, function.__defaults__, function.__closure__
        )
        self.original.__kwdefaults__ = function.__kwdefaults__
        self.action = None
        self.span = None
        self.signed = False

    def parameter(self, name):
        index = int(name[len("arg"):])
        if index >= len(self.parameters):
            raise ValueError("the function has no %s" % name)
        return index

    def install(self):
        asynchronous = self.code.co_flags & inspect.CO_COROUTINE
        cells = ["_%d" % i for i in range(len(self.code.co_freevars))]
        # The code must have as many free variables as the closure of the function.
        source = (
            "def outer(%s):\n"
            "    %sdef hook(*args, **kwargs):\n"
            "        run = 'obi-hook'\n"
            "        if 0: (%s)\n"
            "        return %srun(args, kwargs)\n"
            "    return hook\n"
        ) % (", ".join(cells), "async " if asynchronous else "", ", ".join(cells), "await " if asynchronous else "")
        scope = {}
        exec(compile(source, self.code.co_filename, "exec"), scope)
        code = scope["outer"](*cells).__code__
        run = self.run_async if asynchronous else self.run
        names = {"co_name": self.code.co_name, "co_firstlineno": self.code.co_firstlineno}
        if hasattr(code, "co_qualname"):
            names["co_qualname"] = self.code.co_qualname
        self.hooked = code.replace(
            co_consts=tuple(run if value == "obi-hook" else value for value in code.co_consts), **names
        )
        # Frameworks can inspect the parameters while the hook is active.
        if "__signature__" not in self.function.__dict__:
            try:
                self.function.__signature__ = inspect.signature(self.original)
                self.signed = True
            except Exception:
                pass
        self.function.__code__ = self.hooked

    def remove(self):
        if self.function.__code__ is self.hooked:
            self.function.__code__ = self.code
        if self.signed:
            self.function.__dict__.pop("__signature__", None)

    def value(self, index, args, kwargs):
        if index < self.positional and index < len(args):
            return args[index]
        name = self.parameters[index]
        if index >= self.positional_only and name in kwargs:
            return kwargs[name]
        if index >= self.positional:
            return (self.original.__kwdefaults__ or {}).get(name, MISSING)
        defaults = self.original.__defaults__ or ()
        position = index - (self.positional - len(defaults))
        return defaults[position] if position >= 0 else MISSING

    def matches(self, condition, args, kwargs):
        index, op, text = condition
        actual = self.value(index, args, kwargs)
        if not isinstance(actual, COMPARABLE):
            return False
        expected = convert(text, actual)
        if op == "equals":
            return bool(actual == expected)
        if op == "not_equals":
            return bool(actual != expected)
        if isinstance(actual, str):
            return False
        return bool(actual > expected if op == "greater_than" else actual < expected)

    def resolve(self, source, args, kwargs, otherwise):
        if isinstance(source, str):
            return otherwise(source)
        value = self.value(source, args, kwargs)
        if value is MISSING:
            raise ValueError("argument was not passed")
        return value

    def replace(self, action, args, kwargs):
        replaced, named = list(args), dict(kwargs)
        for index, source in action.replacements:
            like = self.value(index, args, kwargs)
            value = self.resolve(source, args, kwargs, lambda text: convert(text, like))
            if index < self.positional and index < len(args):
                replaced[index] = value
            elif index >= self.positional_only:
                named[self.parameters[index]] = value
            else:
                raise ValueError("argument was not passed")
        return replaced, named

    def decide(self, args, kwargs):
        """Returns the arguments to call the function with, or None and an outcome that replaces the call."""
        action = self.action
        if action is None or os.getpid() != PID or not action.active():
            return args, kwargs, None
        action.calls += 1
        try:
            if not all(self.matches(condition, args, kwargs) for condition in action.conditions):
                return args, kwargs, None
            # Nothing changes when a value does not fit the argument that was passed.
            replaced, named = self.replace(action, args, kwargs)
            result = None
            if action.mode == "skip" and action.value is not None:
                result = self.resolve(action.value, args, kwargs, constant)
        except Exception:
            return args, kwargs, None
        action.matched += 1
        if action.dry_run:
            return args, kwargs, None
        if action.mode == "set":
            return replaced, named, None
        return None, result, action

    def call(self, args, kwargs):
        args, kwargs, skipped = self.decide(args, kwargs)
        if skipped is None:
            return self.original(*args, **kwargs)
        if skipped.mode == "error":
            raise RuntimeError(skipped.value)
        return kwargs

    async def call_async(self, args, kwargs):
        args, kwargs, skipped = self.decide(args, kwargs)
        if skipped is None:
            return await self.original(*args, **kwargs)
        if skipped.mode == "error":
            raise RuntimeError(skipped.value)
        return kwargs

    def start(self, args, kwargs):
        """Returns the call to report, or None."""
        cookie = self.span
        if cookie is None or os.getpid() != PID or not spans_wanted():
            return None
        try:
            return Call(cookie, self, args, kwargs)
        except Exception:
            return None

    def run(self, args, kwargs):
        call = self.start(args, kwargs)
        if call is None:
            return self.call(args, kwargs)
        try:
            result = self.call(args, kwargs)
        except BaseException as error:
            call.finish(error=error)
            raise
        call.finish(result)
        return result

    async def run_async(self, args, kwargs):
        outside = getattr(thread_state, "call", None)
        call = self.start(args, kwargs)
        if call is None:
            return await self.call_async(args, kwargs)
        activate(outside)
        try:
            result = await Steps(self.call_async(args, kwargs), call)
        except BaseException as error:
            call.finish(error=error)
            raise
        call.finish(result)
        return result


def application_module(name, module):
    root = name.partition(".")[0]
    if root in STDLIB or root == "opentelemetry" or not isinstance(module, types.ModuleType):
        return False
    path = vars(module).get("__file__")
    if not isinstance(path, str):
        return name == "__main__"
    return not path.startswith(STDLIB_DIR) or "-packages" + os.sep in path


def unwrap(value):
    """Returns the function under descriptors and decorators, or None."""
    for _ in range(20):
        if isinstance(value, (staticmethod, classmethod)):
            value = value.__func__
        elif type(value) is property:
            value = value.fget
        elif type(value) in (types.FunctionType, functools._lru_cache_wrapper):
            wrapped = value.__dict__.get("__wrapped__")
            if wrapped is None:
                break
            value = wrapped
        else:
            break
    return value if type(value) is types.FunctionType else None


def discover():
    found = {}
    size = 0

    def walk(namespace, prefix, module, depth):
        nonlocal size
        for name, value in list(namespace.items()):
            if len(found) >= MAX_SYMBOLS or not isinstance(name, str):
                return
            path = prefix + "." + name
            if isinstance(value, type):
                nested = depth < MAX_DEPTH and type.__getattribute__(value, "__dict__")
                # Skips classes that were imported from other modules and aliases of classes.
                if nested and nested.get("__module__") == module and value.__name__ == name:
                    walk(nested, path, module, depth + 1)
                continue
            function = unwrap(value)
            if function is None or function.__module__ != module or function.__code__.co_flags & UNSUPPORTED_FLAGS:
                continue
            length = len(path.encode("utf-8", "replace"))
            if length <= MAX_SYMBOL_BYTES and size + length <= MAX_CATALOG_BYTES:
                size += length
                found[path] = function

    for name, module in list(sys.modules.items()):
        try:
            if application_module(name, module):
                walk(vars(module), name, vars(module).get("__name__"), 0)
        except Exception:
            pass
    return found


class Reader:
    """Reads the fields of a request. Raises an IndexError when the request is incomplete."""

    def __init__(self, data):
        self.data, self.offset = data, 0

    def take(self, size):
        end = self.offset + size
        if end > len(self.data):
            raise IndexError("incomplete agent command")
        taken = self.data[self.offset:end]
        self.offset = end
        return taken

    def bytes(self):
        return self.take(struct.unpack(">I", self.take(4))[0])

    def string(self):
        return self.bytes().decode()

    def strings(self):
        return [self.string() for _ in range(int(self.string()))]


def wire_string(text):
    data = text.encode("utf-8", "replace")
    return struct.pack(">I", len(data)) + data


def reply(strings):
    return b"\0" + struct.pack(">I", len(strings)) + b"".join(map(wire_string, strings))


class Agent:
    def __init__(self):
        self.session = None
        self.actions = {}
        self.hooks = {}
        self.stopped = False
        self.server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM | _socket.SOCK_CLOEXEC)
        self.server.bind("\0" + ENDPOINT)
        self.server.listen(16)
        self.server.settimeout(ACCEPT_TIMEOUT_SECONDS)

    def stop(self):
        self.stopped = True
        self.reset()

    def reset(self):
        for cookie in list(self.actions):
            self.detach_action(cookie)
        for hook in list(self.hooks.values()):
            hook.span = None
            self.release(hook)

    def serve(self):
        while not self.stopped:
            try:
                self.handle()
            except Exception:
                pass
            # Expired actions do nothing. Dropping them restores the functions as well.
            for cookie, action in list(self.actions.items()):
                if not action.active():
                    self.detach_action(cookie)
        self.server.close()

    def handle(self):
        descriptor, _ = self.server._accept()
        connection = _socket.socket(fileno=descriptor)
        try:
            connection.settimeout(ACCEPT_TIMEOUT_SECONDS)
            connection.sendall(self.receive(connection))
        finally:
            connection.close()

    def receive(self, connection):
        data = b""
        while len(data) <= MAX_REQUEST:
            chunk = connection.recv(65536)
            if not chunk:
                break
            data += chunk
            try:
                request = self.parse(Reader(data))
            except IndexError:
                continue
            try:
                return self.command(*request)
            except Exception as error:
                return b"\1" + wire_string(str(error) or type(error).__name__)
        return b""

    @staticmethod
    def parse(reader):
        token, session, operation = reader.take(16), reader.take(16), reader.take(1)[0]
        name = reader.string() if operation in (ATTACH, ACT, DESCRIBE) else None
        cookie = reader.take(8) if operation in (ATTACH, DETACH, ACT, DETACH_ACTION, RENEW_ACTION) else None
        definition = Reader(reader.bytes()) if operation == ACT else None
        return token, session, operation, name, cookie, definition

    def command(self, token, session, operation, name, cookie, definition):
        if not hmac.compare_digest(token, bytes.fromhex(TOKEN)):
            raise ValueError("invalid agent token")
        if operation == CLAIM:
            if session != self.session:
                self.reset()
                self.session = session
            return b"\0"
        if session != self.session:
            raise ValueError("agent session was replaced")
        global last_request
        last_request = monotonic()
        if operation == HEARTBEAT:
            # Loading a module can add functions that a pattern matches.
            return reply([str(len(sys.modules))])
        if operation == ATTACH:
            self.attach_span(name, cookie)
            return b"\0"
        if operation == DETACH:
            self.detach_span(cookie)
            return b"\0"
        if operation == LIST:
            return reply(sorted(discover()))
        if operation == ACT:
            self.attach_action(name, cookie, definition)
            return b"\0"
        if operation == DETACH_ACTION:
            self.detach_action(cookie)
            return b"\0"
        if operation == RENEW_ACTION:
            action = self.actions.get(cookie)
            if action is None:
                raise ValueError("the action is no longer attached")
            action.renewed = monotonic()
            return reply([str(action.calls), str(action.matched)])
        if operation == DESCRIBE:
            return reply(self.describe(name))
        raise ValueError("unknown agent command")

    @staticmethod
    def find(name):
        function = discover().get(name)
        if function is None:
            raise ValueError("no loaded Python function is named %s" % name)
        return function

    def hook(self, name):
        """Returns the hook of a function. Call release when it did not get an action or a span."""
        function = self.find(name)
        hook = self.hooks.get(id(function))
        if hook is None:
            hook = Hook(function)
            hook.install()
            self.hooks[id(function)] = hook
        return hook

    def release(self, hook):
        if hook.action is None and hook.span is None:
            self.hooks.pop(id(hook.function), None)
            hook.remove()

    def attach_span(self, name, cookie):
        if fcntl is None:
            raise ValueError("spans need the fcntl module, which this Python lacks")
        self.hook(name).span = cookie

    def detach_span(self, cookie):
        for hook in list(self.hooks.values()):
            if hook.span == cookie:
                hook.span = None
                self.release(hook)

    def attach_action(self, name, cookie, definition):
        hook = self.hook(name)
        try:
            if hook.action is not None:
                raise ValueError("the function already has an action")
            hook.action = self.actions[cookie] = Action(cookie, hook, definition)
        finally:
            self.release(hook)

    def detach_action(self, cookie):
        action = self.actions.pop(cookie, None)
        if action is not None:
            action.hook.action = None
            self.release(action.hook)

    def describe(self, name):
        """Lists the argument count, then name, type, kind and bits of each argument and of the result."""
        function = self.find(name)
        hook = self.hooks.get(id(function))
        code = hook.code if hook else function.__code__
        parameters = code.co_varnames[: code.co_argcount + code.co_kwonlyargcount]
        fields = [str(len(parameters))]
        for parameter in parameters + ("return",):
            fields += ["" if parameter == "return" else parameter, self.annotation(function, parameter), "any", "0"]
        return fields

    @staticmethod
    def annotation(function, parameter):
        try:
            declared = function.__annotations__.get(parameter)
            if declared is None:
                return "any"
            return declared.__name__ if isinstance(declared, type) else str(declared)
        except Exception:
            return "any"


PID = os.getpid()
previous = getattr(sys, KEY, None)
if previous is None or previous[0] != (PID, ENDPOINT):
    if previous is not None:
        previous[1]()
    agent = Agent()
    setattr(sys, KEY, ((PID, ENDPOINT), agent.stop))
    start_thread(agent.serve, ())
