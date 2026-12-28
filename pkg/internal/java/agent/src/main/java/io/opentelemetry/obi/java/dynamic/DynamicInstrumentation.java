/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.opentelemetry.obi.java.dynamic;

import static net.bytebuddy.matcher.ElementMatchers.*;

import java.lang.instrument.Instrumentation;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.description.method.MethodDescription;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.implementation.bytecode.assign.Assigner;
import net.bytebuddy.matcher.ElementMatcher;
import net.bytebuddy.matcher.ElementMatchers;
import net.bytebuddy.utility.JavaModule;

public final class DynamicInstrumentation {
  private static final int MAX_SYMBOLS = 100000;
  private final Instrumentation inst;
  private final Map<String, Long> probes = new ConcurrentHashMap<>();
  private final Map<String, Throwable> failures = new ConcurrentHashMap<>();
  private final Map<String, Long> actions = new ConcurrentHashMap<>();
  private final Method add;
  private final Method remove;
  private final Method addAction;
  private final Method removeAction;
  private final Method renewAction;
  private final Method describe;

  public DynamicInstrumentation(Instrumentation inst) throws Exception {
    this.inst = inst;
    Class<?> runtime = Class.forName(DynamicSpanRuntime.class.getName(), true, null);
    add = runtime.getMethod("add", String.class, long.class);
    remove = runtime.getMethod("remove", String.class, long.class);
    Class<?> actionRuntime = Class.forName(DynamicActionRuntime.class.getName(), true, null);
    addAction =
        actionRuntime.getMethod("add", String.class, long.class, Method.class, byte[].class);
    removeAction = actionRuntime.getMethod("remove", String.class, long.class);
    renewAction = actionRuntime.getMethod("renew", long.class);
    describe = actionRuntime.getMethod("describe", Method.class);
    new AgentBuilder.Default()
        .disableClassFormatChanges()
        .ignore(
            new ElementMatcher.Junction.AbstractBase<TypeDescription>() {
              @Override
              public boolean matches(TypeDescription type) {
                return excluded(type.getName());
              }
            })
        .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
        .with(AgentBuilder.InitializationStrategy.NoOp.INSTANCE)
        .with(
            new AgentBuilder.Listener.Adapter() {
              @Override
              public void onError(
                  String name,
                  ClassLoader loader,
                  JavaModule module,
                  boolean loaded,
                  Throwable error) {
                failures.put(name, error);
              }
            })
        .type(
            new ElementMatcher.Junction.AbstractBase<TypeDescription>() {
              @Override
              public boolean matches(TypeDescription type) {
                return methods(type, probes).length + methods(type, actions).length > 0;
              }
            })
        .transform(
            (builder, type, loader, module, domain) ->
                // The visitor that comes first wraps the others: a span has to see a skipped call.
                builder
                    .visit(Advice.to(MethodAdvice.class).on(selected(methods(type, probes))))
                    .visit(Advice.to(ActionAdvice.class).on(selected(methods(type, actions)))))
        .installOn(inst);
  }

  private static String[] methods(TypeDescription type, Map<String, Long> names) {
    return names.keySet().stream()
        .filter(name -> name.substring(0, name.lastIndexOf('.')).equals(type.getName()))
        .map(name -> name.substring(name.lastIndexOf('.') + 1))
        .toArray(String[]::new);
  }

  private static ElementMatcher<MethodDescription> selected(String[] methods) {
    return ElementMatchers.<MethodDescription>namedOneOf(methods)
        .and(isMethod())
        .and(not(isAbstract()))
        .and(not(isNative()))
        .and(not(isSynthetic()));
  }

  public synchronized List<String> symbols() {
    Set<String> names = new TreeSet<>();
    for (Class<?> type : inst.getAllLoadedClasses()) {
      if (!eligible(type)) {
        continue;
      }
      try {
        for (Method method : type.getDeclaredMethods()) {
          if (!Modifier.isNative(method.getModifiers())
              && !Modifier.isAbstract(method.getModifiers())
              && !method.isSynthetic()) {
            names.add(type.getName() + "." + method.getName());
            if (names.size() > MAX_SYMBOLS) {
              throw new IllegalStateException(
                  "Java method catalog exceeds " + MAX_SYMBOLS + " methods");
            }
          }
        }
      } catch (LinkageError | SecurityException ignored) {
      }
    }
    return new ArrayList<>(names);
  }

  public synchronized void attach(String method, long cookie) throws Exception {
    if (probes.size() >= 4096) {
      throw new IllegalArgumentException("Java dynamic probe limit reached");
    }
    if (!symbols().contains(method)) {
      throw new IllegalArgumentException("No loaded, modifiable Java method: " + method);
    }
    Long prior = probes.put(method, cookie);
    add.invoke(null, method, cookie);
    try {
      retransform(method);
    } catch (Exception error) {
      if (prior == null) {
        probes.remove(method);
        remove.invoke(null, method, cookie);
      } else {
        probes.put(method, prior);
        add.invoke(null, method, prior);
      }
      try {
        retransform(method);
      } catch (Exception rollback) {
        error.addSuppressed(rollback);
      }
      throw error;
    }
  }

  public synchronized void detach(long cookie) throws Exception {
    for (Map.Entry<String, Long> entry : probes.entrySet()) {
      if (entry.getValue() != cookie) {
        continue;
      }
      String method = entry.getKey();
      remove.invoke(null, method, cookie);
      probes.remove(method, cookie);
      retransform(method);
      return;
    }
  }

  /** Changes how a method executes. A method has one action at a time. */
  public synchronized void attachAction(String method, long cookie, byte[] definition)
      throws Exception {
    if (actions.containsKey(method)) {
      throw new IllegalArgumentException("The method already has an action");
    }
    invoke(addAction, method, cookie, onlyMethod(method), definition);
    actions.put(method, cookie);
    try {
      retransform(method);
    } catch (Exception error) {
      try {
        detachAction(cookie);
      } catch (Exception rollback) {
        error.addSuppressed(rollback);
      }
      throw error;
    }
  }

  public synchronized void detachAction(long cookie) throws Exception {
    for (Map.Entry<String, Long> entry : actions.entrySet()) {
      if (entry.getValue() == cookie) {
        String method = entry.getKey();
        invoke(removeAction, method, cookie);
        actions.remove(method);
        retransform(method);
        return;
      }
    }
  }

  public long[] renewAction(long cookie) throws Exception {
    return (long[]) invoke(renewAction, cookie);
  }

  @SuppressWarnings("unchecked")
  public List<String> describe(String method) throws Exception {
    return (List<String>) invoke(describe, onlyMethod(method));
  }

  private static Object invoke(Method method, Object... arguments) throws Exception {
    try {
      return method.invoke(null, arguments);
    } catch (InvocationTargetException error) {
      if (error.getCause() instanceof Exception) {
        throw (Exception) error.getCause();
      }
      throw error;
    }
  }

  /**
   * Finds the method that a name refers to. An action needs one signature, so overloads and class
   * loaders that disagree about it are refused.
   */
  private Method onlyMethod(String name) {
    int separator = name.lastIndexOf('.');
    Method found = null;
    for (Class<?> type : inst.getAllLoadedClasses()) {
      if (!type.getName().equals(name.substring(0, separator)) || !eligible(type)) {
        continue;
      }
      for (Method method : type.getDeclaredMethods()) {
        if (!method.getName().equals(name.substring(separator + 1))
            || method.isSynthetic()
            || Modifier.isNative(method.getModifiers())
            || Modifier.isAbstract(method.getModifiers())) {
          continue;
        }
        if (found != null && !signature(found).equals(signature(method))) {
          throw new IllegalArgumentException(
              "The method is overloaded, and an action cannot tell the overloads apart");
        }
        found = method;
      }
    }
    if (found == null) {
      throw new IllegalArgumentException("No loaded, modifiable Java method: " + name);
    }
    return found;
  }

  private static String signature(Method method) {
    return method.getReturnType().getName() + Arrays.toString(method.getParameterTypes());
  }

  public synchronized void reset() throws Exception {
    for (Long cookie : new ArrayList<>(actions.values())) {
      detachAction(cookie);
    }
    List<String> methods = new ArrayList<>(probes.keySet());
    for (String method : methods) {
      remove.invoke(null, method, probes.get(method));
    }
    probes.clear();
    for (String method : methods) {
      retransform(method);
    }
  }

  private void retransform(String method) throws Exception {
    String name = method.substring(0, method.lastIndexOf('.'));
    for (Class<?> type : inst.getAllLoadedClasses()) {
      if (!eligible(type) || !type.getName().equals(name)) {
        continue;
      }
      failures.remove(name);
      inst.retransformClasses(type);
      Throwable failure = failures.remove(name);
      if (failure != null) {
        throw new IllegalStateException("Retransforming " + name, failure);
      }
    }
  }

  private boolean eligible(Class<?> type) {
    return !type.isArray()
        && !type.isPrimitive()
        && !excluded(type.getName())
        && inst.isModifiableClass(type);
  }

  private static boolean excluded(String name) {
    return name.startsWith("java.")
        || name.startsWith("javax.")
        || name.startsWith("jdk.")
        || name.startsWith("sun.")
        || name.startsWith("com.sun.")
        || name.startsWith("net.bytebuddy.")
        || name.startsWith("io.opentelemetry.")
        || name.contains("$$Lambda$");
  }

  public static final class MethodAdvice {
    @Advice.OnMethodEnter(suppress = Throwable.class)
    public static DynamicSpanRuntime.Invocation enter(
        @Advice.Origin Class<?> owner,
        @Advice.Origin("#m") String method,
        @Advice.Origin("#r") String result,
        @Advice.AllArguments Object[] arguments) {
      return DynamicSpanRuntime.enter(owner, method, arguments, !"void".equals(result));
    }

    @Advice.OnMethodExit(onThrowable = Throwable.class, suppress = Throwable.class)
    public static void exit(
        @Advice.Enter DynamicSpanRuntime.Invocation call,
        @Advice.Return(typing = Assigner.Typing.DYNAMIC) Object result,
        @Advice.Thrown Throwable error) {
      DynamicSpanRuntime.exit(call, result, error);
    }
  }

  public static final class ActionAdvice {
    @Advice.OnMethodEnter(skipOn = DynamicActionRuntime.Skip.class, suppress = Throwable.class)
    public static Object enter(
        @Advice.Origin Class<?> owner,
        @Advice.Origin("#m") String method,
        @Advice.Origin("#s") String signature,
        @Advice.AllArguments(readOnly = false, typing = Assigner.Typing.DYNAMIC)
            Object[] arguments) {
      Object outcome = DynamicActionRuntime.enter(owner, method, signature, arguments);
      if (outcome instanceof Object[]) {
        arguments = (Object[]) outcome;
      }
      return outcome;
    }

    @Advice.OnMethodExit(onThrowable = Throwable.class)
    public static void exit(
        @Advice.Enter Object outcome,
        @Advice.Return(readOnly = false, typing = Assigner.Typing.DYNAMIC) Object result,
        @Advice.Thrown(readOnly = false) Throwable error) {
      if (outcome instanceof DynamicActionRuntime.Skip) {
        result = ((DynamicActionRuntime.Skip) outcome).result;
        error = ((DynamicActionRuntime.Skip) outcome).error;
      }
    }
  }
}
