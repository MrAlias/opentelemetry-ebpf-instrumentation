// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace OpenTelemetry.Obi;

/// <summary>Reads the fields of a request.</summary>
internal sealed class Reader(Stream stream)
{
    private const int MaxLength = 2 * 65536;

    public byte[] Take(int size)
    {
        var data = new byte[size];
        stream.ReadExactly(data);
        return data;
    }

    public byte[] Bytes()
    {
        uint size = BinaryPrimitives.ReadUInt32BigEndian(Take(sizeof(uint)));
        return size <= MaxLength ? Take((int)size) : throw new InvalidDataException("a field of the request is too long");
    }

    public string Text() => Encoding.UTF8.GetString(Bytes());

    public string[] Texts()
    {
        var texts = new string[int.Parse(Text())];
        for (int i = 0; i < texts.Length; i++)
        {
            texts[i] = Text();
        }

        return texts;
    }
}

/// <summary>Serves the protocol of pkg/internal/agentctl on an abstract Unix socket.</summary>
internal sealed class Server
{
    private const int TimeoutMilliseconds = 5000;
    private const int KeySize = 16;

    /// <summary>Spans pause while OBI has not sent a request for this long.</summary>
    private const long SpanLeaseMilliseconds = 30_000;

    private static Server? current;
    private static long lastRequest;

    private readonly Socket socket = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
    private readonly byte[] token;
    private readonly Dictionary<string, Action> actions = new();
    private readonly List<Hook> hooks = new();
    private byte[]? session;
    private volatile bool stopped;

    private enum Operation : byte
    {
        List = 1, Attach, Detach, Claim, Act, DetachAction, RenewAction, Describe, Heartbeat,
    }

    private Server(string endpoint, string token)
    {
        this.token = Convert.FromHexString(token);
        socket.Bind(new UnixDomainSocketEndPoint("\0" + endpoint));
        socket.Listen();
    }

    public static bool SpansWanted => Environment.TickCount64 - Interlocked.Read(ref lastRequest) < SpanLeaseMilliseconds;

    /// <summary>Replaces the server of an OBI that was here before.</summary>
    public static void Start(string endpoint, string token)
    {
        var server = new Server(endpoint, token);
        Server? prior = Interlocked.Exchange(ref current, server);
        prior?.Stop();
        using (ExecutionContext.SuppressFlow())
        {
            new Thread(server.Serve) { IsBackground = true, Name = "OBI agent" }.Start();
        }
    }

    private void Stop()
    {
        stopped = true;
        lock (this)
        {
            Reset();
        }

        socket.Dispose();
    }

    private void Reset()
    {
        foreach (Hook hook in hooks)
        {
            (hook.Action, hook.Span) = (null, null);
            hook.Update();
        }

        hooks.Clear();
        actions.Clear();
    }

    private void Serve()
    {
        while (!stopped)
        {
            try
            {
                if (socket.Poll(TimeSpan.FromMilliseconds(TimeoutMilliseconds), SelectMode.SelectRead))
                {
                    using Socket connection = socket.Accept();
                    Handle(connection);
                }

                lock (this)
                {
                    // Expired actions do nothing. Dropping them restores the methods as well.
                    foreach (string cookie in actions.Where(entry => !entry.Value.Active).Select(entry => entry.Key).ToArray())
                    {
                        DetachAction(cookie);
                    }
                }
            }
            catch (Exception error)
            {
                Debug.WriteLine(error);
            }
        }
    }

    private void Handle(Socket connection)
    {
        connection.ReceiveTimeout = connection.SendTimeout = TimeoutMilliseconds;
        using var stream = new NetworkStream(connection);
        var reply = new MemoryStream();
        try
        {
            IEnumerable<string>? texts = Run(new Reader(stream));
            reply.WriteByte(0);
            if (texts != null)
            {
                string[] listed = texts.ToArray();
                WriteNumber(reply, listed.Length);
                Array.ForEach(listed, text => WriteText(reply, text));
            }
        }
        catch (Exception error)
        {
            reply.SetLength(0);
            reply.WriteByte(1);
            WriteText(reply, error.Message);
        }

        stream.Write(reply.GetBuffer(), 0, (int)reply.Length);
    }

    private static void WriteNumber(Stream stream, int number)
    {
        Span<byte> encoded = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(encoded, number);
        stream.Write(encoded);
    }

    private static void WriteText(Stream stream, string text)
    {
        byte[] encoded = Encoding.UTF8.GetBytes(text);
        WriteNumber(stream, encoded.Length);
        stream.Write(encoded);
    }

    /// <summary>Returns the texts to reply with, or null for operations that have none.</summary>
    private IEnumerable<string>? Run(Reader request)
    {
        if (!CryptographicOperations.FixedTimeEquals(request.Take(KeySize), token))
        {
            throw new UnauthorizedAccessException("invalid agent token");
        }

        byte[] caller = request.Take(KeySize);
        var operation = (Operation)request.Take(1)[0];
        lock (this)
        {
            if (operation == Operation.Claim)
            {
                if (session == null || !caller.AsSpan().SequenceEqual(session))
                {
                    Reset();
                    session = caller;
                }

                return null;
            }

            if (session == null || !caller.AsSpan().SequenceEqual(session))
            {
                throw new InvalidOperationException("agent session was replaced");
            }

            Interlocked.Exchange(ref lastRequest, Environment.TickCount64);
            return Run(operation, request);
        }
    }

    private IEnumerable<string>? Run(Operation operation, Reader request)
    {
        switch (operation)
        {
            case Operation.List:
                return Catalog.Methods.Keys;
            case Operation.Heartbeat:
                return new[] { Catalog.Version.ToString() };
            case Operation.Attach:
                AttachSpan(request.Text(), Cookie(request));
                return null;
            case Operation.Detach:
                DetachSpan(Cookie(request));
                return null;
            case Operation.Act:
                AttachAction(request.Text(), Cookie(request), new Reader(new MemoryStream(request.Bytes())));
                return null;
            case Operation.DetachAction:
                DetachAction(Cookie(request));
                return null;
            case Operation.RenewAction:
                return actions.TryGetValue(Cookie(request), out Action? action) ? action.Renew()
                    : throw new InvalidOperationException("the action is no longer attached");
            case Operation.Describe:
                return Catalog.Describe(FindSingle(request.Text()));
            default:
                throw new NotSupportedException("unknown agent command");
        }
    }

    private static string Cookie(Reader request) => Convert.ToHexString(request.Take(sizeof(ulong))).ToLowerInvariant();

    private static MethodInfo FindSingle(string name)
    {
        List<MethodInfo> found = Catalog.Find(name);
        return found.Count == 1 ? found[0]
            : throw new NotSupportedException($"{found.Count} methods are named {name}, an action needs a name that only one has");
    }

    private void AttachSpan(string name, string cookie)
    {
        Requests.Subscribe();
        List<Hook> attached = Catalog.Find(name).ConvertAll(Hook.Of);
        foreach (Hook hook in attached)
        {
            hook.Span = cookie;
            Install(hook);
        }
    }

    private void DetachSpan(string cookie)
    {
        foreach (Hook hook in hooks.Where(hook => hook.Span == cookie).ToArray())
        {
            hook.Span = null;
            Release(hook);
        }
    }

    private void AttachAction(string name, string cookie, Reader definition)
    {
        Hook hook = Hook.Of(FindSingle(name));
        if (hook.Action != null)
        {
            throw new InvalidOperationException("the method already has an action");
        }

        hook.Action = actions[cookie] = new Action(hook, definition);
        Install(hook);
    }

    private void DetachAction(string cookie)
    {
        if (actions.Remove(cookie, out Action? action))
        {
            action.Hook.Action = null;
            Release(action.Hook);
        }
    }

    private void Install(Hook hook)
    {
        if (!hooks.Contains(hook))
        {
            hooks.Add(hook);
        }

        hook.Update();
    }

    private void Release(Hook hook)
    {
        hook.Update();
        if (hook.Span == null && hook.Action == null)
        {
            hooks.Remove(hook);
        }
    }
}
