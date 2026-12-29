// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Concurrent;
using System.Threading.Tasks;

namespace OpenTelemetry.Obi;

/// <summary>Handles the types that asynchronous methods return, without their type arguments.</summary>
internal abstract class Tasks
{
    private static readonly ConcurrentDictionary<Type, Tasks?> Known = new();

    /// <summary>Returns null when the type is not a task.</summary>
    public static Tasks? Of(Type type) => Known.GetOrAdd(type, Create);

    /// <summary>The type of the value that the task has, or null.</summary>
    public abstract Type? ValueType { get; }

    /// <summary>
    /// Returns the task, and an object to give to the caller in its place. A ValueTask can be awaited
    /// only once, so the caller gets one that shares the task.
    /// </summary>
    public abstract (Task Task, object Replacement) Share(object value);

    public abstract object? ValueOf(Task task);

    public abstract object FromResult(object? value);

    public abstract object FromError(Exception error);

    private static Tasks? Create(Type type)
    {
        if (type == typeof(ValueTask))
        {
            return new PlainTasks(isValue: true);
        }

        if (type.IsConstructedGenericType && type.GetGenericTypeDefinition() == typeof(ValueTask<>))
        {
            return CreateGeneric(type.GetGenericArguments()[0], isValue: true);
        }

        // The runtime derives its own classes from Task<T>.
        for (Type? candidate = type; candidate != null; candidate = candidate.BaseType)
        {
            if (candidate == typeof(Task))
            {
                return new PlainTasks(isValue: false);
            }

            if (candidate.IsConstructedGenericType && candidate.GetGenericTypeDefinition() == typeof(Task<>))
            {
                Type value = candidate.GetGenericArguments()[0];
                // The type of the "no result" of a task without a value is not public.
                return value.Name == "VoidTaskResult" ? new PlainTasks(isValue: false) : CreateGeneric(value, isValue: false);
            }
        }

        return null;
    }

    private static Tasks? CreateGeneric(Type value, bool isValue) => value.ContainsGenericParameters ? null
        : (Tasks)Activator.CreateInstance(typeof(GenericTasks<>).MakeGenericType(value), new object[] { isValue })!;

    private sealed class PlainTasks(bool isValue) : Tasks
    {
        public override Type? ValueType => null;

        public override (Task Task, object Replacement) Share(object value)
        {
            Task task = isValue ? ((ValueTask)value).AsTask() : (Task)value;
            return (task, isValue ? new ValueTask(task) : task);
        }

        public override object? ValueOf(Task task) => null;

        public override object FromResult(object? value) => isValue ? default(ValueTask) : Task.CompletedTask;

        public override object FromError(Exception error) =>
            isValue ? ValueTask.FromException(error) : Task.FromException(error);
    }

    private sealed class GenericTasks<T>(bool isValue) : Tasks
    {
        public override Type ValueType => typeof(T);

        public override (Task Task, object Replacement) Share(object value)
        {
            Task<T> task = isValue ? ((ValueTask<T>)value).AsTask() : (Task<T>)value;
            return (task, isValue ? new ValueTask<T>(task) : task);
        }

        public override object? ValueOf(Task task) => ((Task<T>)task).Result;

        public override object FromResult(object? value) =>
            isValue ? new ValueTask<T>((T)value!) : Task.FromResult((T)value!);

        public override object FromError(Exception error) =>
            isValue ? ValueTask.FromException<T>(error) : Task.FromException<T>(error);
    }
}
