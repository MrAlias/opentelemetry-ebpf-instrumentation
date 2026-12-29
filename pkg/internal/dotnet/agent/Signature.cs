// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;

namespace OpenTelemetry.Obi;

/// <summary>Splits the signature of a method or of its local variables into types. See ECMA-335 II.23.2.</summary>
internal sealed class Signature
{
    private const byte Void = 0x01, Pointer = 0x0f, ByReference = 0x10, ValueType = 0x11, Class = 0x12, TypeVariable = 0x13;
    private const byte Array = 0x14, GenericInstance = 0x15, FunctionPointer = 0x1b, SingleDimensionArray = 0x1d;
    private const byte MethodVariable = 0x1e, RequiredModifier = 0x1f, OptionalModifier = 0x20, Pinned = 0x45;
    private const byte LocalVariables = 0x07, Generic = 0x10, HasThis = 0x20;
    public const byte Object = 0x1c, Boolean = 0x02, Int32 = 0x08;

    private readonly byte[] blob;
    private int position;

    private Signature(byte[] blob) => this.blob = blob;

    public List<byte[]> Types { get; } = new();

    public bool IsInstance { get; private set; }

    /// <summary>The first type is the result, and the others are the parameters.</summary>
    public static Signature Method(byte[] blob)
    {
        var signature = new Signature(blob);
        byte convention = blob[signature.position++];
        signature.IsInstance = (convention & HasThis) != 0;
        if ((convention & Generic) != 0)
        {
            signature.Number();
        }

        signature.Read(signature.Number() + 1);
        return signature;
    }

    public static Signature Locals(byte[] blob)
    {
        var signature = new Signature(blob);
        if (blob.Length > 0)
        {
            signature.position++;
            signature.Read(signature.Number());
        }

        return signature;
    }

    public static byte[] EncodeLocals(List<byte[]> types)
    {
        var encoded = new List<byte> { LocalVariables };
        WriteNumber(encoded, types.Count);
        types.ForEach(encoded.AddRange);
        return encoded.ToArray();
    }

    public static bool IsVoid(byte[] type) => type[^1] == Void && WithoutModifiers(type).Length == 1;

    /// <summary>Custom modifiers are not part of the type that a value has.</summary>
    public static byte[] WithoutModifiers(byte[] type)
    {
        var signature = new Signature(type);
        while (type[signature.position] is RequiredModifier or OptionalModifier)
        {
            signature.position++;
            signature.Number();
        }

        return type[signature.position..];
    }

    private void Read(int count)
    {
        for (int i = 0; i < count; i++)
        {
            int start = position;
            Skip();
            Types.Add(blob[start..position]);
        }
    }

    private void Skip()
    {
        switch (blob[position++])
        {
            case RequiredModifier or OptionalModifier:
                Number();
                Skip();
                break;
            case Pointer or ByReference or SingleDimensionArray or Pinned:
                Skip();
                break;
            case ValueType or Class or TypeVariable or MethodVariable:
                Number();
                break;
            case GenericInstance:
                position++;
                Number();
                SkipAll(Number());
                break;
            case Array:
                Skip();
                Number();
                SkipNumbers(Number());
                SkipNumbers(Number());
                break;
            case FunctionPointer:
                if ((blob[position++] & Generic) != 0)
                {
                    Number();
                }

                SkipAll(Number() + 1);
                break;
        }
    }

    private void SkipAll(int count)
    {
        for (int i = 0; i < count; i++)
        {
            Skip();
        }
    }

    private void SkipNumbers(int count)
    {
        for (int i = 0; i < count; i++)
        {
            Number();
        }
    }

    private int Number()
    {
        byte first = blob[position++];
        if ((first & 0x80) == 0)
        {
            return first;
        }

        if ((first & 0x40) == 0)
        {
            return ((first & 0x3f) << 8) | blob[position++];
        }

        int number = ((first & 0x1f) << 24) | (blob[position] << 16) | (blob[position + 1] << 8) | blob[position + 2];
        position += 3;
        return number;
    }

    private static void WriteNumber(List<byte> target, int number)
    {
        if (number >= 0x80)
        {
            target.Add((byte)(0x80 | (number >> 8)));
        }

        target.Add((byte)number);
    }
}
