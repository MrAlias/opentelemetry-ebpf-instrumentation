// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace OpenTelemetry.Obi;

/// <summary>
/// Remembers the connection of the ASP.NET Core request that runs, by which OBI finds the trace of the
/// request. The request can move to other threads.
/// </summary>
internal sealed class Requests : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>
{
    private const string Listener = "Microsoft.AspNetCore";
    private const string RequestStarts = "Microsoft.AspNetCore.Hosting.BeginRequest";
    private const int AddressSize = 16;

    /// <summary>The size of connection_info_t in the eBPF programs.</summary>
    public const int ConnectionSize = (2 * AddressSize) + (2 * sizeof(ushort));

    private static readonly AsyncLocal<byte[]?> Current = new();
    private static int subscribed;

    private static readonly ConcurrentDictionary<(Type, string), PropertyInfo> Properties = new();

    /// <summary>The connection, or null outside of a request.</summary>
    public static byte[]? Connection => Current.Value;

    /// <summary>Also applies to servers that started before.</summary>
    public static void Subscribe()
    {
        if (Interlocked.Exchange(ref subscribed, 1) == 0)
        {
            DiagnosticListener.AllListeners.Subscribe(new Requests());
        }
    }

    public void OnNext(DiagnosticListener listener)
    {
        if (listener.Name == Listener)
        {
            // Asking for any other event would make ASP.NET Core create activities, which change its requests.
            listener.Subscribe(this, name => name == RequestStarts && Server.SpansWanted);
        }
    }

    public void OnNext(KeyValuePair<string, object?> diagnostic)
    {
        if (diagnostic.Key == RequestStarts)
        {
            Current.Value = Read(diagnostic.Value!);
        }
    }

    public void OnCompleted()
    {
    }

    public void OnError(Exception error)
    {
    }

    private static byte[]? Read(object details)
    {
        try
        {
            object context = Get(details, "httpContext")!, connection = Get(context, "Connection")!;
            // Requests of HTTP/2 share a connection.
            if (!((string)Get(Get(context, "Request")!, "Protocol")!).StartsWith("HTTP/1", StringComparison.Ordinal)
                || Get(connection, "RemoteIpAddress") is not IPAddress remote || Get(connection, "LocalIpAddress") is not IPAddress local)
            {
                return null;
            }

            var encoded = new byte[ConnectionSize];
            remote.MapToIPv6().TryWriteBytes(encoded, out _);
            local.MapToIPv6().TryWriteBytes(encoded.AsSpan(AddressSize), out _);
            Span<ushort> ports = MemoryMarshal.Cast<byte, ushort>(encoded.AsSpan(2 * AddressSize));
            (ports[0], ports[1]) = ((ushort)(int)Get(connection, "RemotePort")!, (ushort)(int)Get(connection, "LocalPort")!);
            return encoded;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Reads a property without a reference to ASP.NET Core, which other applications lack.</summary>
    private static object? Get(object instance, string name) => Properties
        .GetOrAdd((instance.GetType(), name), key => key.Item1.GetProperty(key.Item2)!).GetValue(instance);
}
