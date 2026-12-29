// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;

namespace OpenTelemetry.Obi;

/// <summary>A method that has a span or an action. Rewritten methods call the static functions.</summary>
internal sealed class Hook
{
    /// <summary>What <see cref="Act"/> returns.</summary>
    private const int RunOriginal = 0, SkipOriginal = 1, ReplaceArguments = 2;

    private static readonly List<Hook> All = new();
    private static readonly Dictionary<MethodInfo, Hook> ByMethod = new();
    private static Hook[] byId = Array.Empty<Hook>();

    // Values that the agent describes can lead back to a rewritten method.
    [ThreadStatic]
    private static bool busy;

    private readonly Profiler.Target target;
    private readonly byte[] rewritten;
    private readonly bool[] readable;
    private readonly bool hasResult;
    private bool installed;
    private volatile Action? action;
    private volatile string? span;

    private Hook(MethodInfo method, int id)
    {
        Method = method;
        readable = Array.ConvertAll(method.GetParameters(), parameter => Rewriter.CanBox(parameter.ParameterType));
        hasResult = method.ReturnType != typeof(void) && Rewriter.CanBox(method.ReturnType);
        target = new Profiler.Target(method);
        rewritten = Rewriter.Rewrite(method, target, id);
    }

    public MethodInfo Method { get; }

    /// <summary>Returns the hook of a method. Call <see cref="Update"/> after changing it.</summary>
    public static Hook Of(MethodInfo method)
    {
        if (!ByMethod.TryGetValue(method, out Hook? hook))
        {
            hook = new Hook(method, All.Count);
            All.Add(hook);
            byId = All.ToArray();
            ByMethod[method] = hook;
        }

        return hook;
    }

    public Action? Action
    {
        get => action;
        set => action = value;
    }

    /// <summary>The identifier that OBI gave the span, or null.</summary>
    public string? Span
    {
        get => span;
        set => span = value;
    }

    /// <summary>Rewrites the method, or restores it when it has neither a span nor an action.</summary>
    public void Update()
    {
        bool wanted = action != null || span != null;
        if (wanted != installed)
        {
            target.Replace(wanted ? rewritten : target.Original);
            installed = wanted;
        }
    }

    public static bool Wants(int id)
    {
        Hook hook = byId[id];
        return !busy && ((hook.span != null && Server.SpansWanted) || hook.action is { Active: true });
    }

    public static object? Enter(int id, object?[] arguments)
    {
        busy = true;
        try
        {
            Hook hook = byId[id];
            Action.Outcome? outcome = hook.action is { Active: true } current ? current.Decide(arguments) : null;
            string? cookie = hook.span;
            Call? call = cookie != null && Server.SpansWanted ? Call.Start(cookie, arguments, hook.readable, hook.hasResult) : null;
            return outcome != null || call != null ? new State(outcome, call) : null;
        }
        catch (Exception)
        {
            return null; // The application must not notice a failure of the agent.
        }
        finally
        {
            busy = false;
        }
    }

    public static int Act(object state)
    {
        Action.Outcome? outcome = ((State)state).Outcome;
        if (outcome == null)
        {
            return RunOriginal;
        }

        if (outcome.Error != null)
        {
            throw new InvalidOperationException(outcome.Error);
        }

        return outcome.Arguments != null ? ReplaceArguments : SkipOriginal;
    }

    public static object? Result(object state) => ((State)state).Outcome!.Result;

    public static object? Argument(object state, int index) => ((State)state).Outcome!.Arguments![index];

    public static void Fail(object? state, object error)
    {
        busy = true;
        try
        {
            (state as State)?.Call?.Finish(null, error);
        }
        catch (Exception)
        {
            // The application gets its own exception.
        }
        finally
        {
            busy = false;
        }
    }

    public static object? Exit(object state, object? result)
    {
        busy = true;
        try
        {
            Call? call = ((State)state).Call;
            return call == null ? result : call.Return(result);
        }
        catch (Exception)
        {
            return result;
        }
        finally
        {
            busy = false;
        }
    }

    private sealed record State(Action.Outcome? Outcome, Call? Call);
}
