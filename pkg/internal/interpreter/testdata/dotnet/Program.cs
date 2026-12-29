// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Shop;

CultureInfo.CurrentCulture = new CultureInfo("de-DE"); // Must not affect values.
var cart = new Cart { Owner = "ann" };
var source = new ActivitySource("app");
ActivitySource.AddActivityListener(new ActivityListener
{
    ShouldListenTo = listened => listened.Name == "app",
    Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
});

int Local(int value) => value + cart.Lines;

string InSdkSpan()
{
    using Activity outer = source.StartActivity("outer");
    var span = $"{outer.TraceId} {outer.SpanId}";
    string inner = Calls.SdkChild(source);
    return span + " " + inner + " " + (Activity.Current == outer);
}

var expressions = new Dictionary<string, Func<object>>
{
    ["Charge(1)"] = () => Calls.Charge(1),
    ["Charge(1, FROG20)"] = () => Calls.Charge(1, "FROG20"),
    ["Charge(9, FROG20, 7)"] = () => Calls.Charge(9, "FROG20", 7),
    ["Inlined(1)"] = () => Calls.CallsInlined(1),
    ["Rate(2.5)"] = () => Calls.Rate(2.5m, null).ToString(CultureInfo.InvariantCulture),
    ["Rate(2.5, 2)"] = () => Calls.Rate(2.5m, 2).ToString(CultureInfo.InvariantCulture),
    ["Paint(Red)"] = () => Calls.Paint(Color.Red),
    ["Total(3)"] = () => cart.Total(3),
    ["Local(1)"] = () => Local(1),
    ["Find(ann)"] = () => new Repository<Cart>().Find("ann", cart).Owner,
    ["FindNumber(1)"] = () => new Repository<int>().Find("one", 1),
    ["Struct"] = () => new Point { X = 1, Y = 2 }.Move(3).ToString(),
    ["Parse(12)"] = () => { Calls.TryParse("12", out int value); return value; },
    ["Sum"] = () => Calls.Sum(new[] { 1, 2, 3 }),
    ["Branches(1)"] = () => Calls.Branches(1),
    ["Branches(2)"] = () => Calls.Branches(2),
    ["Branches(3)"] = () => Calls.Branches(3),
    ["Branches(-1)"] = () => Calls.Branches(-1),
    ["Reset"] = () => { cart.Reset(); return cart.Resets; },
    ["Fetch(2)"] = () => Calls.Fetch(2).Result,
    ["FetchValue(2)"] = () => Calls.FetchValue(2).AsTask().Result,
    ["FetchNow(2)"] = () => Calls.FetchNow(2).Result,
    ["FetchFails"] = () => Calls.Fetch(-1).Result,
    ["Save"] = () => { Calls.Save().Wait(); return "saved"; },
    ["Race"] = () => Calls.Race().Result,
    ["Nested(3, 2)"] = () => Calls.Nested(3, 2),
    ["Nested(3, -1)"] = () => Calls.Nested(3, -1),
    ["InSdkSpan"] = InSdkSpan,
    ["recorded"] = Recorder.Take,
    ["Show(text)"] = () => Calls.Show("text"),
    ["Show(null)"] = () => Calls.Show(null),
    ["Show(1.5)"] = () => Calls.Show(1.5),
    ["Show(list)"] = () => Calls.Show(new List<object> { 1, "two", new Dictionary<string, double> { ["three"] = 3.5 } }),
    ["Show(cart)"] = () => Calls.Show(cart),
    ["Show(record)"] = () => Calls.Show(new Order(7, "FROG20")),
    ["Show(nested)"] = () => Calls.Show(new[] { new[] { new[] { 1 } } }),
    ["Show(query)"] = () => Calls.Show(Enumerable.Range(0, 3).Select(i => i)),
    ["Show(long)"] = () => Calls.Show(new string('é', 100)),
    ["Show(quoted)"] = () => Calls.Show("a \"b\"\n\\"),
};
// The runtime compiles hot methods again in the background, and inlines others into them.
for (int round = 0; round < 3; round++)
{
    foreach (string warm in expressions.Keys.Where(key => key != "FetchFails" && key != "recorded" && !key.Contains('-')))
    {
        for (int i = 0; i < (warm == "Race" ? 1 : 40); i++)
        {
            expressions[warm]();
        }
    }

    Thread.Sleep(200);
}

Console.WriteLine("ready");
while (Console.ReadLine() is { } line)
{
    try
    {
        Console.WriteLine(expressions[line]());
    }
    catch (Exception error)
    {
        error = (error as AggregateException)?.InnerException ?? error;
        Console.WriteLine($"{error.GetType().Name}: {error.Message}");
    }
}

/// <summary>Records what the agent would tell OBI.</summary>
internal static unsafe class Recorder
{
    private static readonly List<string> Messages = new();
    private static bool installed;

    public static object Take()
    {
        Type profiler = AppDomain.CurrentDomain.GetAssemblies().Select(a => a.GetType("OpenTelemetry.Obi.Profiler")).FirstOrDefault(t => t != null);
        if (!installed && profiler != null)
        {
            delegate* unmanaged<nint, nint, byte*, void> record = &Record;
            profiler.GetField("ioctl", BindingFlags.NonPublic | BindingFlags.Static).SetValue(null, (nint)record);
            installed = true;
        }

        lock (Messages)
        {
            string json = JsonSerializer.Serialize(Messages);
            Messages.Clear();
            return json;
        }
    }

    [UnmanagedCallersOnly]
    private static void Record(nint descriptor, nint request, byte* message)
    {
        if (descriptor == 0 && request == 0x0b10b1 && message[0] == 11)
        {
            lock (Messages)
            {
                Messages.Add(Marshal.PtrToStringUTF8((nint)message + 1));
            }
        }
    }
}

namespace Shop
{
    internal enum Color { Red, Green }

    internal record Order(int Id, string Code);

    internal struct Point
    {
        public int X, Y;

        public Point Move(int by) => new() { X = X + by, Y = Y + by };

        public override string ToString() => $"{X},{Y}";
    }

    internal class Repository<T>
    {
        public T Find(string key, T fallback) => key == "none" ? default : fallback;
    }

    internal class Cart
    {
        public string Owner { get; set; }

        public int Lines => 2;

        public int Resets { get; private set; }

        public int Total(int price) => price * Lines;

        public void Reset() => Resets = 1;

        public override string ToString() => throw new InvalidOperationException("must not run");
    }

    internal static class Calls
    {
        public static string Charge(int amount, string coupon = "NONE", long retries = 3) => $"{amount} {coupon} {retries}";

        private static int Inlined(int value) => value + 1;

        public static int CallsInlined(int value) => Inlined(value) * 10;

        public static decimal Rate(decimal price, int? percent) => price * (percent ?? 1);

        public static string Paint(Color color) => color.ToString();

        public static bool TryParse(string text, out int value) => int.TryParse(text, out value);

        public static int Sum(ReadOnlySpan<int> values)
        {
            int sum = 0;
            foreach (int value in values)
            {
                sum += value;
            }

            return sum;
        }

        public static string Branches(int value)
        {
            try
            {
                switch (value)
                {
                    case 1: return "one";
                    case 2: return "two";
                    case 3:
                        for (int i = 0; ; i++)
                        {
                            if (i == 200)
                            {
                                return "three";
                            }
                        }
                    default: throw new ArgumentException("negative");
                }
            }
            catch (ArgumentException error) when (error.Message.Length > 100)
            {
                return "never";
            }
            catch (InvalidOperationException)
            {
                return "never";
            }
            finally
            {
                value++;
            }
        }

        public static int Overloaded(int value) => value;

        public static string Overloaded(string value) => value;

        public static IEnumerable<int> Iterate()
        {
            yield return 1;
        }

        public static async Task<int> Fetch(int value)
        {
            await Task.Delay(5);
            return value < 0 ? throw new InvalidOperationException("offline") : value * 2;
        }

        public static async ValueTask<int> FetchValue(int value)
        {
            await Task.Yield();
            return value * 2;
        }

        public static Task<int> FetchNow(int value) => Task.FromResult(value * 2);

        public static async Task Save() => await Task.Delay(1);

        public static async Task<string> Race()
        {
            int[] results = await Task.WhenAll(Step(1), Step(2));
            return string.Join(" ", results);
        }

        private static async Task<int> Step(int value)
        {
            await Task.Delay(value * 20);
            return await Fetch(value);
        }

        public static int Nested(int value, int factor)
        {
            int doubled = Double(factor);
            return value + doubled;
        }

        private static int Double(int value) => value < 0 ? throw new ArgumentException("negative") : value * 2;

        public static object Show(object value) => 0;

        public static string SdkChild(ActivitySource source)
        {
            using Activity child = source.StartActivity("child");
            return $"{child.TraceId} {child.ParentSpanId}";
        }
    }
}
