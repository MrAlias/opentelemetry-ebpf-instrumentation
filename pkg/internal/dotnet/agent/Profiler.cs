// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;

namespace OpenTelemetry.Obi;

/// <summary>Replaces the code of methods through profiler.c and the profiling interface of the runtime.</summary>
internal static unsafe class Profiler
{
    // Positions in the COM interfaces of the runtime, after the three methods of IUnknown.
    private const int GetFunctionInfo = 3 + 12;
    private const int GetModuleMetaData = 3 + 18;
    private const int GetILFunctionBody = 3 + 19;
    private const int ApplyMetaData = 3 + 33 + 21 + 14 + 10 + 2 + 1;
    private const int RequestReJITWithInliners = ApplyMetaData + 3 + 3 + 3 + 3;
    private const int GetTokenFromSig = 3 + 20;
    private const int GetTokenFromTypeSpec = 3 + 23;

    private const int OpenForReadAndWrite = 1;
    private const int BlockInlining = 1;
    private static readonly Guid MetaDataEmit = new("ba3fee4c-ecb9-4e41-83b7-183fa41cd859");

    private static nint info;
    private static delegate* unmanaged<NativeMethod*, void> addMethod;
    private static delegate* unmanaged<NativeMethod*, byte*, void> setBody;
    private static delegate* unmanaged<NativeCall*, int> callOnNewThread;
    private static delegate* unmanaged<nint, nint, byte*, void> ioctl;
    private static readonly Dictionary<nint, nint> MetaData = new();

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeMethod
    {
        public nint Next, Module;
        public uint Token;
        public nint Body;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeCall
    {
        public nint Function;
        public fixed long Arguments[5];
        public nint Result;
    }

    public static void Load(string library)
    {
        nint handle = NativeLibrary.Load(library);
        info = ((delegate* unmanaged<nint>)NativeLibrary.GetExport(handle, "obi_profiler_info"))();
        if (info == 0)
        {
            throw new InvalidOperationException("the profiler is not attached");
        }

        addMethod = (delegate* unmanaged<NativeMethod*, void>)NativeLibrary.GetExport(handle, "obi_add_method");
        setBody = (delegate* unmanaged<NativeMethod*, byte*, void>)NativeLibrary.GetExport(handle, "obi_set_body");
        callOnNewThread = (delegate* unmanaged<NativeCall*, int>)NativeLibrary.GetExport(handle, "obi_call_on_new_thread");
        ioctl = (delegate* unmanaged<nint, nint, byte*, void>)NativeLibrary.GetExport(handle, "obi_ioctl");
    }

    public static void Ioctl(int descriptor, int request, byte* argument) => ioctl(descriptor, request, argument);

    private static nint Function(nint instance, int position) => (*(nint**)instance)[position];

    private static void Check(int status, string action)
    {
        if (status < 0)
        {
            throw new InvalidOperationException($"the .NET runtime could not {action}: 0x{status:x8}");
        }
    }

    private static void Call(int position, string action, long first, long second = 0, long third = 0, long fourth = 0)
    {
        NativeCall call = default;
        call.Function = Function(info, position);
        call.Arguments[0] = info;
        call.Arguments[1] = first;
        call.Arguments[2] = second;
        call.Arguments[3] = third;
        call.Arguments[4] = fourth;
        Check(callOnNewThread(&call), action);
        Check((int)call.Result, action);
    }

    /// <summary>A method whose code can be replaced.</summary>
    internal sealed class Target
    {
        private readonly NativeMethod* native;
        private readonly nint metaData;

        public Target(MethodInfo method)
        {
            nint module;
            uint token;
            nint unused;
            var getFunctionInfo = (delegate* unmanaged<nint, nint, nint*, nint*, uint*, int>)Function(info, GetFunctionInfo);
            Check(getFunctionInfo(info, method.MethodHandle.Value, &unused, &module, &token), "find the method");

            var getBody = (delegate* unmanaged<nint, nint, uint, byte**, uint*, int>)Function(info, GetILFunctionBody);
            byte* body;
            uint size;
            Check(getBody(info, module, token, &body, &size), "read the method");
            Original = new ReadOnlySpan<byte>(body, (int)size).ToArray();

            metaData = OpenMetaData(module);
            native = (NativeMethod*)NativeMemory.AllocZeroed((nuint)sizeof(NativeMethod));
            native->Module = module;
            native->Token = token;
            Set(Original);
            addMethod(native);
        }

        public byte[] Original { get; }

        private static nint OpenMetaData(nint module)
        {
            if (!MetaData.TryGetValue(module, out nint emit))
            {
                Guid id = MetaDataEmit;
                Call(GetModuleMetaData, "open the metadata", module, OpenForReadAndWrite, (long)&id, (long)&emit);
                MetaData[module] = emit;
            }

            return emit;
        }

        public int SignatureToken(byte[] signature) => Token(GetTokenFromSig, signature);

        public int TypeToken(byte[] signature) => Token(GetTokenFromTypeSpec, signature);

        private int Token(int position, byte[] signature)
        {
            int token;
            fixed (byte* start = signature)
            {
                var define = (delegate* unmanaged<nint, byte*, uint, int*, int>)Function(metaData, position);
                Check(define(metaData, start, (uint)signature.Length, &token), "extend the metadata");
            }

            return token;
        }

        // The runtime can read the body at any later time, so it is never freed.
        private void Set(byte[] code)
        {
            byte* body = (byte*)NativeMemory.Alloc((nuint)(sizeof(uint) + code.Length));
            *(uint*)body = (uint)code.Length;
            code.CopyTo(new Span<byte>(body + sizeof(uint), code.Length));
            setBody(native, body);
        }

        /// <summary>New calls use the code. That includes calls in methods that inlined this one.</summary>
        public void Replace(byte[] code)
        {
            Set(code);
            Call(ApplyMetaData, "apply the metadata", native->Module);
            nint module = native->Module;
            uint token = native->Token;
            Call(RequestReJITWithInliners, "replace the method", BlockInlining, 1, (long)&module, (long)&token);
        }
    }
}
