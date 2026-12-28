/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.opentelemetry.obi.java.dynamic;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Decides, inside the application, whether a call is skipped or runs with other arguments. It is
 * visible to the bootstrap loader and never calls application code.
 */
public final class DynamicActionRuntime {
  /** An action stops when OBI has not renewed it for this long, for example after a crash. */
  private static final long LEASE_NANOS = TimeUnit.SECONDS.toNanos(30);

  private static final String ZERO = "zero";
  private static final ConcurrentHashMap<String, Action> ACTIONS = new ConcurrentHashMap<>();

  private DynamicActionRuntime() {}

  /** Compiles the definition against the signature of the method, and activates it. */
  public static void add(String name, long cookie, Method method, byte[] definition)
      throws IOException {
    ACTIONS.put(name, new Action(cookie, method, new Definition(definition)));
  }

  public static void remove(String name, long cookie) {
    Action action = ACTIONS.get(name);
    if (action != null && action.cookie == cookie) {
      ACTIONS.remove(name, action);
    }
  }

  /** Extends the lease and returns the number of calls and of matched calls. */
  public static long[] renew(long cookie) {
    for (Action action : ACTIONS.values()) {
      if (action.cookie == cookie) {
        action.renewed = System.nanoTime();
        return new long[] {action.calls.get(), action.matched.get()};
      }
    }
    throw new IllegalArgumentException("The action is no longer attached");
  }

  /** Returns a Skip, an Object[] with the arguments to use, or null to run the call unchanged. */
  public static Object enter(Class<?> owner, String method, String signature, Object[] arguments) {
    Action action = ACTIONS.get(owner.getName() + "." + method);
    if (action == null || !action.signature.equals(signature) || !action.active()) {
      return null;
    }
    action.calls.incrementAndGet();
    for (Condition condition : action.conditions) {
      if (!condition.matches(arguments[condition.index])) {
        return null;
      }
    }
    action.matched.incrementAndGet();
    if (action.dryRun) {
      return null;
    }
    if (action.error != null) {
      return new Skip(action.result.get(arguments), new IllegalStateException(action.error));
    }
    if (action.result != null) {
      return new Skip(action.result.get(arguments), null);
    }
    Object[] replaced = arguments.clone();
    for (int i = 0; i < replaced.length; i++) {
      if (action.replacements[i] != null) {
        replaced[i] = action.replacements[i].get(arguments);
      }
    }
    return replaced;
  }

  /**
   * Describes a method as the argument count, then name, type, kind and bits of each argument, and
   * of the result unless the method is void.
   */
  public static List<String> describe(Method method) {
    List<String> description = new ArrayList<>();
    Class<?>[] parameters = method.getParameterTypes();
    description.add(String.valueOf(parameters.length));
    for (int i = 0; i < parameters.length; i++) {
      java.lang.reflect.Parameter parameter = method.getParameters()[i];
      describe(description, parameters[i], parameter.isNamePresent() ? parameter.getName() : "");
    }
    if (method.getReturnType() != void.class) {
      describe(description, method.getReturnType(), "");
    }
    return description;
  }

  private static void describe(List<String> description, Class<?> declared, String name) {
    Class<?> type = boxed(declared);
    String kind = "nilable";
    int bits = 0;
    if (type == Boolean.class) {
      kind = "bool";
      bits = 8;
    } else if (type == String.class || type == Character.class) {
      kind = "string";
      bits = type == String.class ? 0 : Character.SIZE;
    } else if (type == Float.class || type == Double.class || type == BigDecimal.class) {
      kind = "decimal";
      bits = type == Float.class ? 32 : type == Double.class ? 64 : 0;
    } else if (isInteger(type)) {
      kind = "int";
      bits = type == Byte.class ? 8 : type == Short.class ? 16 : type == Integer.class ? 32 : 64;
    }
    description.add(name);
    description.add(declared.getTypeName());
    description.add(kind);
    description.add(String.valueOf(bits));
  }

  private static boolean isInteger(Class<?> type) {
    return type == Byte.class || type == Short.class || type == Integer.class || type == Long.class;
  }

  private static Class<?> boxed(Class<?> type) {
    return type.isPrimitive()
        ? java.lang.invoke.MethodType.methodType(type).wrap().returnType()
        : type;
  }

  /** Parses a constant of a boxed type. */
  private static Object parse(Class<?> type, String value) {
    try {
      if (type == String.class) {
        return value;
      }
      if (type == Boolean.class && (value.equals("true") || value.equals("false"))) {
        return Boolean.valueOf(value);
      }
      if (type == Character.class && value.length() == 1) {
        return value.charAt(0);
      }
      if (type == Byte.class) {
        return Byte.decode(value);
      }
      if (type == Short.class) {
        return Short.decode(value);
      }
      if (type == Integer.class) {
        return Integer.decode(value);
      }
      if (type == Long.class) {
        return Long.decode(value);
      }
      if (type == Float.class) {
        return Float.valueOf(value);
      }
      if (type == Double.class) {
        return Double.valueOf(value);
      }
      if (type == BigDecimal.class) {
        return new BigDecimal(value);
      }
    } catch (NumberFormatException invalid) {
      // Reported below, with the other values that do not fit the type.
    }
    if (isInteger(type)
        || type == Boolean.class
        || type == Character.class
        || type == Float.class
        || type == Double.class
        || type == BigDecimal.class) {
      throw new IllegalArgumentException(
          "\"" + value + "\" is not a valid " + type.getSimpleName());
    }
    throw new IllegalArgumentException(
        "type " + type.getTypeName() + " only accepts \"zero\" or an argument");
  }

  private static Object zero(Class<?> type) {
    if (type == String.class) {
      return "";
    }
    if (type == Boolean.class) {
      return false;
    }
    if (type == Character.class) {
      return '\0';
    }
    boolean number = isInteger(type) || type == Float.class || type == Double.class;
    return number || type == BigDecimal.class ? parse(type, "0") : null;
  }

  private static int argumentIndex(String name, Class<?>[] parameters) {
    int index = Integer.parseInt(name.substring("arg".length()));
    if (index >= parameters.length) {
      throw new IllegalArgumentException(
          name + " does not exist, the method has " + parameters.length + " arguments");
    }
    return index;
  }

  /** The outcome of a call that does not run. */
  public static final class Skip {
    public final Object result;
    public final Throwable error;

    Skip(Object result, Throwable error) {
      this.result = result;
      this.error = error;
    }
  }

  /** The action as OBI sends it: length-prefixed strings, see agentctl.encodeAction. */
  private static final class Definition {
    final long remainingMillis;
    final boolean dryRun;
    final String mode;
    final String[] conditions;
    final String[] values;

    Definition(byte[] encoded) throws IOException {
      DataInputStream input = new DataInputStream(new ByteArrayInputStream(encoded));
      remainingMillis = Long.parseLong(read(input));
      dryRun = Boolean.parseBoolean(read(input));
      mode = read(input);
      conditions = readList(input);
      values = readList(input);
    }

    private static String[] readList(DataInputStream input) throws IOException {
      String[] list = new String[Integer.parseInt(read(input))];
      for (int i = 0; i < list.length; i++) {
        list[i] = read(input);
      }
      return list;
    }

    private static String read(DataInputStream input) throws IOException {
      byte[] bytes = new byte[input.readInt()];
      input.readFully(bytes);
      return new String(bytes, StandardCharsets.UTF_8);
    }
  }

  private static final class Action {
    final long cookie;
    final String signature;
    final boolean dryRun;
    final List<Condition> conditions = new ArrayList<>();
    final Value[] replacements;
    final Value result;
    final String error;
    final long started = System.nanoTime();
    final long lifetime;
    final AtomicLong calls = new AtomicLong();
    final AtomicLong matched = new AtomicLong();
    volatile long renewed = started;

    Action(long cookie, Method method, Definition definition) {
      this.cookie = cookie;
      Class<?>[] parameters = method.getParameterTypes();
      signature = signature(parameters);
      dryRun = definition.dryRun;
      lifetime = TimeUnit.MILLISECONDS.toNanos(definition.remainingMillis);
      for (int i = 0; i < definition.conditions.length; i += 3) {
        conditions.add(
            new Condition(
                parameters,
                definition.conditions[i],
                definition.conditions[i + 1],
                definition.conditions[i + 2]));
      }
      replacements = new Value[parameters.length];
      Class<?> returned = boxed(method.getReturnType());
      String[] values = definition.values;
      if (definition.mode.equals("error")) {
        error = values[0];
        result = new Value(returned, ZERO, parameters);
        return;
      }
      error = null;
      if (definition.mode.equals("skip")) {
        int results = method.getReturnType() == void.class ? 0 : 1;
        if (values.length != results) {
          throw new IllegalArgumentException(
              "skip.returns has "
                  + values.length
                  + " values, the method has "
                  + results
                  + " results");
        }
        result = new Value(returned, results == 0 ? ZERO : values[0], parameters);
        return;
      }
      result = null;
      for (int i = 0; i < values.length; i += 2) {
        int index = argumentIndex(values[i], parameters);
        replacements[index] = new Value(boxed(parameters[index]), values[i + 1], parameters);
      }
    }

    boolean active() {
      long now = System.nanoTime();
      return now - started < lifetime && now - renewed < LEASE_NANOS;
    }

    /** Uses the format of Byte Buddy's "#s", so an overload loaded later does not match. */
    private static String signature(Class<?>[] parameters) {
      StringBuilder text = new StringBuilder("(");
      for (Class<?> parameter : parameters) {
        text.append(text.length() == 1 ? "" : ",").append(parameter.getName());
      }
      return text.append(')').toString();
    }
  }

  /** A constant, or the argument to copy. */
  private static final class Value {
    final int source;
    final Object constant;

    Value(Class<?> type, String text, Class<?>[] parameters) {
      if (!text.matches("arg\\d+")) {
        source = -1;
        constant = text.equals(ZERO) ? zero(type) : parse(type, text);
        return;
      }
      source = argumentIndex(text, parameters);
      constant = null;
      if (!type.isAssignableFrom(boxed(parameters[source]))) {
        throw new IllegalArgumentException(
            text
                + " has type "
                + parameters[source].getTypeName()
                + ", want "
                + type.getTypeName());
      }
    }

    Object get(Object[] arguments) {
      return source < 0 ? constant : arguments[source];
    }
  }

  private static final class Condition {
    final int index;
    final String operator;
    final Object expected;

    Condition(Class<?>[] parameters, String name, String operator, String value) {
      index = argumentIndex(name, parameters);
      this.operator = operator;
      Class<?> type = boxed(parameters[index]);
      expected = parse(type, value);
      boolean ordered = expected instanceof Number;
      if (!ordered && !operator.equals("equals") && !operator.equals("not_equals")) {
        throw new IllegalArgumentException(
            operator + " does not apply to type " + type.getTypeName());
      }
    }

    @SuppressWarnings("unchecked")
    boolean matches(Object actual) {
      // A null argument matches nothing, not even not_equals.
      if (actual == null || actual.getClass() != expected.getClass()) {
        return false;
      }
      int order = ((Comparable<Object>) actual).compareTo(expected);
      switch (operator) {
        case "equals":
          return order == 0;
        case "not_equals":
          return order != 0;
        case "greater_than":
          return order > 0;
        case "less_than":
          return order < 0;
        default:
          return false;
      }
    }
  }
}
