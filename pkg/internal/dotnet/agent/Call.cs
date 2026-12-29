// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace OpenTelemetry.Obi;

/// <summary>One call of a method that has a span.</summary>
internal sealed class Call
{
    // OBI recognizes this request on descriptor 0, and the first byte of its argument.
    private const int IoctlRequest = 0x0b10b1;
    private const byte IoctlOperation = 0x0b;
    private const int MaxArguments = 12;
    private const int MaxPayload = 1900;
    private const string NoId = "0000000000000000";
    private const int StatusOk = 0, StatusError = 2;

    /// <summary>The innermost call that is being reported. The runtime carries it across awaits.</summary>
    private static readonly AsyncLocal<Call?> Current = new(Switched);

    /// <summary>What OBI believes to run on this thread.</summary>
    [ThreadStatic]
    private static Call? reported;

    private static readonly object NoResult = new();
    private static long invocations = BitConverter.ToInt64(RandomNumberGenerator.GetBytes(sizeof(long))) & 0xffffffffffffff;

    private readonly Call? previous;
    private readonly string key;
    private readonly string traceId, spanId;
    private readonly ActivityTraceFlags flags;
    private readonly List<KeyValuePair<string, string>> attributes = new();
    private readonly long started;
    private readonly bool hasResult;
    private readonly Activity? parentActivity, activity;
    private volatile bool active = true;

    private Call(string cookie, object?[] arguments, bool[] readable, bool hasResult)
    {
        this.hasResult = hasResult;
        previous = StillActive(Current.Value);
        key = cookie + Interlocked.Increment(ref invocations).ToString("x16");
        for (int i = 0; i < Math.Min(arguments.Length, MaxArguments); i++)
        {
            if (readable[i])
            {
                attributes.Add(new("arg" + i, Values.Describe(arguments[i])));
            }
        }

        parentActivity = ApplicationSpan();
        // The application left its trace on purpose, inside a call that belongs to that trace.
        bool newRoot = previous?.activity != null && parentActivity == null;
        string parentId = NoId;
        flags = ActivityTraceFlags.Recorded;
        if (parentActivity != null)
        {
            activity = new Activity("obi").SetParentId(parentActivity.TraceId, parentActivity.SpanId, parentActivity.ActivityTraceFlags);
            activity.TraceStateString = parentActivity.TraceStateString;
            activity.Start();
            (traceId, spanId, flags) = (activity.TraceId.ToHexString(), activity.SpanId.ToHexString(), parentActivity.ActivityTraceFlags);
            parentId = parentActivity.SpanId.ToHexString();
        }
        else
        {
            spanId = ActivitySpanId.CreateRandom().ToHexString();
            bool nested = previous != null && !newRoot;
            traceId = nested ? previous!.traceId : ActivityTraceId.CreateRandom().ToHexString();
            if (nested)
            {
                (parentId, flags) = (previous!.spanId, previous.flags);
            }
        }

        // Without a span of the application, OBI looks for the request that this call belongs to.
        bool adopt = parentActivity == null && !newRoot;
        if (adopt)
        {
            Report(previous);
        }

        started = Stopwatch.GetTimestamp();
        Send($"s{key}{traceId}{spanId}{parentId}{(int)flags & 0xff:x2}{(adopt ? 2 : 0)}", adopt && previous == null ? Requests.Connection : null);
        reported = this;
        Current.Value = this;
    }

    public static Call Start(string cookie, object?[] arguments, bool[] readable, bool hasResult) => new(cookie, arguments, readable, hasResult);

    /// <summary>
    /// Returns the active span of the OpenTelemetry SDK. Its activities come from a named source. Those
    /// that ASP.NET Core creates for its log messages do not, and nobody exports them.
    /// </summary>
    private static Activity? ApplicationSpan()
    {
        Activity? current = Activity.Current;
        return current is { Recorded: true, IdFormat: ActivityIdFormat.W3C } && current.Source.Name.Length > 0 ? current : null;
    }

    /// <summary>Handles the end of the method. The call lasts longer when the result is a task.</summary>
    public object? Return(object? result)
    {
        Tasks? tasks = result == null ? null : Tasks.Of(result.GetType());
        if (tasks == null)
        {
            Finish(result, null);
            return result;
        }

        var (task, replacement) = tasks.Share(result!);
        if (task.IsCompleted)
        {
            Finish(tasks, task);
            return replacement;
        }

        Leave();
        using (ExecutionContext.SuppressFlow())
        {
            task.ContinueWith(
                completed => Finish(tasks, completed), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        return replacement;
    }

    private void Finish(Tasks tasks, Task task)
    {
        if (task.IsCompletedSuccessfully)
        {
            Finish(tasks.ValueType == null ? NoResult : tasks.ValueOf(task), null);
        }
        else
        {
            Finish(null, task.IsCanceled ? new TaskCanceledException(task) : task.Exception!.InnerException);
        }
    }

    public void Finish(object? result, object? error)
    {
        long duration = (long)Stopwatch.GetElapsedTime(started).TotalNanoseconds;
        if (error == null && hasResult && result != NoResult)
        {
            attributes.Add(new("return0", Values.Describe(result)));
        }
        else if (error != null)
        {
            attributes.Add(new("exception.message", Values.DescribeError(error)));
        }

        Send("e" + key + Payload(duration, error == null ? StatusOk : StatusError));
        active = false;
        Leave();
    }

    /// <summary>The method returned, so that code after it no longer belongs to this call.</summary>
    private void Leave()
    {
        if (activity != null && Activity.Current == activity)
        {
            Activity.Current = parentActivity;
        }

        if (Current.Value == this)
        {
            Current.Value = previous;
        }

        if (reported == this)
        {
            Report(previous);
        }
    }

    private string Payload(long duration, int status)
    {
        while (true)
        {
            string text = $"{{\"v\":1,\"name\":\"dynamic\",\"tid\":\"{traceId}\",\"sid\":\"{spanId}\",\"durNs\":\"{duration}\",\"status\":{status},\"attrs\":{{";
            text += string.Join(',', attributes.ConvertAll(attribute => $"\"{attribute.Key}\":{Values.Quote(attribute.Value)}")) + "}}";
            if (Encoding.UTF8.GetByteCount(text) <= MaxPayload || attributes.Count <= 1)
            {
                return text;
            }

            // Results and errors matter more than the last arguments.
            attributes.RemoveAt(attributes.Count - 2);
        }
    }

    private static Call? StillActive(Call? call)
    {
        while (call is { active: false })
        {
            call = call.previous;
        }

        return call;
    }

    private static void Switched(AsyncLocalValueChangedArgs<Call?> change)
    {
        if (change.ThreadContextChanged)
        {
            Report(change.CurrentValue);
        }
    }

    /// <summary>Tells OBI which call the requests of this thread belong to.</summary>
    private static void Report(Call? call)
    {
        call = StillActive(call);
        if (reported != call)
        {
            reported = call;
            Send("c" + (call?.key ?? NoId + NoId));
        }
    }

    private static unsafe void Send(string message, byte[]? connection = null)
    {
        int length = Encoding.UTF8.GetByteCount(message);
        Span<byte> buffer = stackalloc byte[length + 2 + Requests.ConnectionSize];
        buffer[(length + 2)..].Clear();
        connection?.CopyTo(buffer[(length + 2)..]);
        buffer[0] = IoctlOperation;
        Encoding.UTF8.GetBytes(message, buffer[1..]);
        buffer[length + 1] = 0;
        fixed (byte* start = buffer)
        {
            Profiler.Ioctl(0, IoctlRequest, start);
        }
    }
}
