/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package testutil;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/** Exercises actions through the agent that is attached to this JVM. */
public final class DynamicActionTarget {
  private static final String PREFIX = "testutil.DynamicActionTarget.";
  private static final String[] NONE = {};
  private static Object instrumenter;
  private static long cookie = 100;
  private static int executed;

  public static void main(String[] args) throws Exception {
    Class<?> control = Class.forName("io.opentelemetry.obi.java.dynamic.DynamicControl");
    instrumenter = field(control, "instrumentation").get(field(control, "instance").get(null));

    skipsMatchingCalls();
    replacesArguments();
    returnsEveryKindOfValue();
    fails();
    countsDryRuns();
    expires();
    stopsWithoutRenewal();
    refusesInvalidActions();
    describesMethods();
    worksWithSpan();
    System.out.println("DYNAMIC_OK");
  }

  private static void skipsMatchingCalls() throws Exception {
    attach("discount", 60000, false, "skip", strings("arg0", "equals", "FROG20"), "arg1");
    executed = 0;
    check(discount("FROG20", 500L) == 500L, "matching call was not skipped");
    check(executed == 0, "skipped method ran");
    check(discount("OTHER", 500L) == 400L, "other call changed");
    check(discount(null, 500L) == 400L, "null matched");
    check(Arrays.equals(renew(), new long[] {3, 1}), "wrong counts " + Arrays.toString(renew()));
    detach();
    check(discount("FROG20", 500L) == 400L, "detach did not restore the method");

    attach("discount", 60000, false, "skip", strings("arg1", "greater_than", "1000"), "-7");
    check(discount("A", 1001L) == -7L && discount("A", 1000L) == 800L, "wrong comparison");
    detach();

    attach("sideEffect", 60000, false, "skip", NONE);
    executed = 0;
    new DynamicActionTarget().sideEffect(new String[] {"a"});
    check(executed == 0, "void method ran");
    detach();
  }

  private static void replacesArguments() throws Exception {
    attach("join", 60000, false, "set", NONE, "arg0", "7", "arg2", "arg1", "arg4", "0.5");
    check(
        join(1, "b", "c", 'd', 2.0).equals("7bbd0.5"),
        "wrong arguments " + join(1, "b", "c", 'd', 2.0));
    detach();
  }

  private static void returnsEveryKindOfValue() throws Exception {
    attach("price", 60000, false, "skip", NONE, "12.50");
    check(price(1).equals(new BigDecimal("12.50")), "wrong decimal");
    detach();
    attach("price", 60000, false, "skip", NONE, "zero");
    check(price(1).signum() == 0, "zero is not a number");
    detach();
    attach("lookup", 60000, false, "skip", NONE, "zero");
    check(lookup("a") == null, "zero object is not null");
    detach();
    attach("lookup", 60000, false, "skip", NONE, "arg0");
    check(lookup("a").equals("a"), "argument was not returned");
    detach();
    attach("ratio", 60000, false, "skip", NONE, "0.25");
    check(ratio(4f, true) == 0.25f, "wrong float");
    detach();
  }

  private static void fails() throws Exception {
    attach("discount", 60000, false, "error", NONE, "coupons are disabled");
    try {
      discount("FROG20", 500L);
      throw new AssertionError("no error was thrown");
    } catch (IllegalStateException expected) {
      check(expected.getMessage().equals("coupons are disabled"), "wrong message");
    }
    detach();
  }

  private static void countsDryRuns() throws Exception {
    attach("discount", 60000, true, "skip", NONE, "0");
    check(discount("A", 500L) == 400L, "dry run changed the call");
    check(Arrays.equals(renew(), new long[] {1, 1}), "dry run did not count");
    detach();
  }

  private static void expires() throws Exception {
    attach("discount", 300, false, "skip", NONE, "0");
    check(discount("A", 500L) == 0L, "action is not active");
    Thread.sleep(400);
    renew();
    check(discount("A", 500L) == 400L, "expired action is active");
    detach();
  }

  private static void stopsWithoutRenewal() throws Exception {
    attach("discount", 60000, false, "skip", NONE, "0");
    Class<?> runtime =
        Class.forName("io.opentelemetry.obi.java.dynamic.DynamicActionRuntime", true, null);
    Object action =
        ((java.util.Map<?, ?>) field(runtime, "ACTIONS").get(null)).values().toArray()[0];
    Field renewed = field(action.getClass(), "renewed");
    renewed.setLong(action, System.nanoTime() - 31_000_000_000L);
    check(discount("A", 500L) == 400L, "action outlived OBI");
    renew();
    check(discount("A", 500L) == 0L, "renewal did not resume the action");
    detach();
  }

  private static void refusesInvalidActions() throws Exception {
    refuse("discount", "skip.returns has 0 values", "skip", NONE);
    refuse("discount", "arg7 does not exist", "skip", NONE, "arg7");
    refuse("discount", "is not a valid Long", "skip", NONE, "abc");
    refuse("discount", "want java.lang.Long", "skip", NONE, "arg0");
    refuse("discount", "does not apply", "skip", strings("arg0", "less_than", "a"), "0");
    refuse("lookup", "only accepts", "skip", NONE, "text");
    refuse("overloaded", "is overloaded", "skip", NONE, "0");
    refuse("missing", "No loaded", "skip", NONE, "0");
    attach("discount", 60000, false, "skip", NONE, "0");
    refuse("discount", "already has an action", "skip", NONE, "1");
    detach();
  }

  private static void describesMethods() throws Exception {
    List<?> description =
        (List<?>) call("describe", new Class<?>[] {String.class}, PREFIX + "discount");
    check(
        String.join("|", description.toArray(new String[0]))
            .matches(
                "2\\|\\w*\\|java.lang.String\\|string\\|0\\|\\w*\\|long\\|int\\|64\\|\\|long\\|int\\|64"),
        "wrong description " + description);
  }

  private static void worksWithSpan() throws Exception {
    Class<?>[] types = {String.class, long.class};
    call("attach", types, PREFIX + "discount", 1L);
    attach("discount", 60000, false, "skip", NONE, "3");
    check(discount("SPAN", 500L) == 3L, "span disabled the action");
    check(packetText(112).equals("3"), "span does not have the changed result");
    detach();
    check(discount("SPAN", 500L) == 400L, "action was not removed");
    check(packetText(112).equals("400"), "span stopped with the action");
    attach("discount", 60000, false, "skip", NONE, "3");
    call("detach", new Class<?>[] {long.class}, 1L);
    check(discount("SPAN", 500L) == 3L, "action stopped with the span");
    call("reset", new Class<?>[0]);
    check(discount("SPAN", 500L) == 400L, "a new OBI did not remove the action");
  }

  public static long discount(String coupon, long total) {
    executed++;
    return total * 8 / 10;
  }

  public void sideEffect(String[] values) {
    executed++;
  }

  public static String join(int a, String b, String c, char d, double e) {
    return a + b + c + d + e;
  }

  public static BigDecimal price(Integer quantity) {
    return BigDecimal.ONE;
  }

  public static Object lookup(String key) {
    return new Object();
  }

  public static float ratio(float value, boolean half) {
    return half ? value / 2 : value;
  }

  public static int overloaded(int value) {
    return value;
  }

  public static int overloaded(String value) {
    return value.length();
  }

  private static void refuse(
      String method, String message, String mode, String[] conditions, String... values)
      throws Exception {
    long active = cookie;
    try {
      attach(method, 60000, false, mode, conditions, values);
    } catch (InvocationTargetException error) {
      cookie = active;
      String actual = String.valueOf(error.getCause().getMessage());
      check(actual.contains(message), "wrong refusal: " + actual);
      return;
    }
    throw new AssertionError(method + " was not refused: " + message);
  }

  private static void attach(
      String method, long ttl, boolean dryRun, String mode, String[] conditions, String... values)
      throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    DataOutputStream output = new DataOutputStream(bytes);
    write(output, String.valueOf(ttl), String.valueOf(dryRun), mode);
    write(output, String.valueOf(conditions.length));
    write(output, conditions);
    write(output, String.valueOf(values.length));
    write(output, values);
    call(
        "attachAction",
        new Class<?>[] {String.class, long.class, byte[].class},
        PREFIX + method,
        ++cookie,
        bytes.toByteArray());
  }

  private static void write(DataOutputStream output, String... values) throws Exception {
    for (String value : values) {
      byte[] text = value.getBytes(StandardCharsets.UTF_8);
      output.writeInt(text.length);
      output.write(text);
    }
  }

  private static void detach() throws Exception {
    call("detachAction", new Class<?>[] {long.class}, cookie);
  }

  private static long[] renew() throws Exception {
    return (long[]) call("renewAction", new Class<?>[] {long.class}, cookie);
  }

  private static Object call(String name, Class<?>[] types, Object... arguments) throws Exception {
    Method method = instrumenter.getClass().getMethod(name, types);
    return method.invoke(instrumenter, arguments);
  }

  private static String packetText(int offset) throws Exception {
    Class<?> runtime =
        Class.forName("io.opentelemetry.obi.java.dynamic.DynamicSpanRuntime", true, null);
    Object memory = ((ThreadLocal<?>) field(runtime, "PACKET").get(null)).get();
    java.nio.ByteBuffer packet =
        (java.nio.ByteBuffer) memory.getClass().getMethod("getBuffer").invoke(memory);
    StringBuilder text = new StringBuilder();
    for (int i = offset; packet.get(i) != 0; i++) {
      text.append((char) packet.get(i));
    }
    return text.toString();
  }

  private static String[] strings(String... values) {
    return values;
  }

  private static Field field(Class<?> type, String name) throws Exception {
    Field field = type.getDeclaredField(name);
    field.setAccessible(true);
    return field;
  }

  private static void check(boolean condition, String message) {
    if (!condition) {
      throw new AssertionError(message);
    }
  }
}
