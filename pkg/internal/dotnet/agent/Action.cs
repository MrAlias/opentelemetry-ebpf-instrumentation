// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Threading;

namespace OpenTelemetry.Obi;

/// <summary>Changes what the calls of a method do.</summary>
internal sealed class Action
{
    /// <summary>An action stops when OBI has not renewed it for this long, for example after a crash.</summary>
    private const long LeaseMilliseconds = 30_000;

    private readonly bool dryRun;
    private readonly long expires;
    private readonly List<Condition> conditions = new();
    private readonly List<(int Index, Source Value)> replacements = new();
    private readonly Tasks? tasks;
    private readonly Source? result;
    private readonly string? error;
    private long renewed = Environment.TickCount64;
    private long calls, matched;

    /// <summary>What happens instead of the call. Has no arguments when the method does not run.</summary>
    internal sealed record Outcome(object?[]? Arguments, object? Result, string? Error);

    public Action(Hook hook, Reader definition)
    {
        Hook = hook;
        MethodInfo method = hook.Method;
        Type[] parameters = method.GetParameters().Select(parameter => parameter.ParameterType).ToArray();
        expires = renewed + long.Parse(definition.Text());
        dryRun = definition.Text() == "true";
        string mode = definition.Text();
        string[] when = definition.Texts(), values = definition.Texts();
        for (int i = 0; i < when.Length; i += 3)
        {
            int index = Parameter(when[i], parameters);
            conditions.Add(new Condition(index, when[i + 1], when[i + 2], parameters[index]));
        }

        if (mode == "set")
        {
            for (int i = 0; i < values.Length; i += 2)
            {
                int index = Parameter(values[i], parameters);
                replacements.Add((index, new Source(values[i + 1], parameters[index], parameters)));
            }

            return;
        }

        Type returned = method.ReturnType;
        tasks = Tasks.Of(returned);
        if (mode == "error")
        {
            error = values[0];
            return;
        }

        if (tasks != null)
        {
            returned = tasks.ValueType ?? typeof(void);
        }

        int results = returned == typeof(void) ? 0 : 1;
        if (values.Length != results)
        {
            throw new ArgumentException($"skip.returns has {values.Length} values, the method has {results} results");
        }

        if (results == 1)
        {
            result = new Source(values[0], returned, parameters);
        }
    }

    public Hook Hook { get; }

    public bool Active => Environment.TickCount64 is var now && now < expires && now - Interlocked.Read(ref renewed) < LeaseMilliseconds;

    /// <summary>Returns the number of calls, and how many of them met the conditions.</summary>
    public string[] Renew()
    {
        Interlocked.Exchange(ref renewed, Environment.TickCount64);
        return new[] { Interlocked.Read(ref calls).ToString(), Interlocked.Read(ref matched).ToString() };
    }

    /// <summary>Returns null when the call does not change.</summary>
    public Outcome? Decide(object?[] arguments)
    {
        Interlocked.Increment(ref calls);
        if (!conditions.TrueForAll(condition => condition.Matches(arguments[condition.Index])))
        {
            return null;
        }

        Interlocked.Increment(ref matched);
        if (dryRun)
        {
            return null;
        }

        if (error != null)
        {
            // Callers expect an asynchronous method to fail through its task.
            return tasks == null ? new Outcome(null, null, error)
                : new Outcome(null, tasks.FromError(new InvalidOperationException(error)), null);
        }

        if (replacements.Count == 0)
        {
            object? value = result?.Get(arguments);
            return new Outcome(null, tasks == null ? value : tasks.FromResult(value), null);
        }

        var replaced = (object?[])arguments.Clone();
        replacements.ForEach(replacement => replaced[replacement.Index] = replacement.Value.Get(arguments));
        return new Outcome(replaced, null, null);
    }

    private static int Parameter(string name, Type[] parameters)
    {
        int index = int.Parse(name["arg".Length..]);
        if (index >= parameters.Length)
        {
            throw new ArgumentException($"the method has no {name}");
        }

        if (!Rewriter.CanBox(parameters[index]))
        {
            throw new NotSupportedException($"{name} has the type {Values.NameOf(parameters[index])}, which actions cannot use");
        }

        return index;
    }

    /// <summary>A constant, or the argument that provides the value.</summary>
    private sealed class Source
    {
        private readonly int argument = -1;
        private readonly object? constant;

        public Source(string text, Type type, Type[] parameters)
        {
            if (!Regex.IsMatch(text, @"^arg\d+\z"))
            {
                constant = Values.Parse(text, type);
                return;
            }

            argument = Parameter(text, parameters);
            if (!type.IsAssignableFrom(parameters[argument]))
            {
                throw new ArgumentException($"{text} is a {Values.NameOf(parameters[argument])}, not a {Values.NameOf(type)}");
            }
        }

        public object? Get(object?[] arguments) => argument < 0 ? constant : arguments[argument];
    }

    private sealed class Condition
    {
        private readonly string operation, text;
        private readonly object? expected;

        public Condition(int index, string operation, string text, Type type)
        {
            (Index, this.operation, this.text) = (index, operation, text);
            type = Nullable.GetUnderlyingType(type) ?? type;
            if (Values.IsScalar(type))
            {
                expected = Values.Parse(text, type);
            }
            else if (type.IsValueType && !type.IsGenericParameter)
            {
                throw new NotSupportedException($"arg{index} has the type {Values.NameOf(type)}, which conditions cannot compare");
            }

            if (operation is "greater_than" or "less_than" && (type == typeof(string) || type == typeof(bool)))
            {
                throw new NotSupportedException($"arg{index} is a {Values.NameOf(type)}, which only supports equals and not_equals");
            }
        }

        public int Index { get; }

        public bool Matches(object? actual)
        {
            if (actual == null || !Values.IsScalar(actual.GetType()))
            {
                return false;
            }

            object? other = expected;
            if (other == null)
            {
                // The declared type is an interface, for example. The value decides.
                try
                {
                    other = Values.Parse(text, actual.GetType());
                }
                catch (Exception)
                {
                    return false;
                }
            }

            return operation switch
            {
                "equals" => actual.Equals(other),
                "not_equals" => !actual.Equals(other),
                "greater_than" => actual is not string && ((IComparable)actual).CompareTo(other) > 0,
                _ => actual is not string && ((IComparable)actual).CompareTo(other) < 0,
            };
        }
    }
}
