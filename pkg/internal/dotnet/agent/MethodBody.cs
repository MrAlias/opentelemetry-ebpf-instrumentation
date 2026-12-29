// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Reflection.Emit;

namespace OpenTelemetry.Obi;

/// <summary>One instruction. A branch keeps its targets as instructions, so that they can move.</summary>
internal sealed class Instruction
{
    public Instruction(OpCode code, ReadOnlySpan<byte> operand = default)
    {
        Code = code;
        Operand = operand.ToArray();
    }

    public OpCode Code { get; set; }

    public byte[] Operand { get; set; }

    public Instruction[] Targets { get; set; } = Array.Empty<Instruction>();

    public int Offset { get; set; }

    public int Size => Code.Size + (Code.OperandType == OperandType.InlineSwitch ? sizeof(int) * (Targets.Length + 1)
        : Targets.Length > 0 ? sizeof(int) : Operand.Length);
}

internal sealed class ExceptionClause
{
    public int Kind { get; init; }

    public required Instruction TryStart { get; init; }

    public required Instruction TryEnd { get; init; }

    public required Instruction HandlerStart { get; init; }

    public required Instruction HandlerEnd { get; init; }

    /// <summary>The start of the filter, when the clause has one instead of a type.</summary>
    public Instruction? Filter { get; init; }

    public int TypeToken { get; init; }
}

/// <summary>Reads and writes the code of a method. See ECMA-335 II.25.4.</summary>
internal sealed class MethodBody
{
    private const int FatFormat = 3, MoreSections = 8, InitializeLocals = 0x10, FatHeaderSize = 12;
    private const int ExceptionTable = 1, FatSection = 0x40, FilterClause = 1;
    private const int FatClauseSize = 24, SmallClauseSize = 12, SectionHeaderSize = 4;

    private static readonly Dictionary<short, OpCode> OpCodesByValue = ReadOpCodes();

    public List<Instruction> Instructions { get; } = new();

    public List<ExceptionClause> Clauses { get; } = new();

    public int MaxStack { get; set; }

    public int LocalsToken { get; set; }

    private readonly bool initializesLocals;

    /// <summary>Ends the code, so that a clause can end there.</summary>
    private readonly Instruction end = new(OpCodes.Nop);

    public MethodBody(byte[] body)
    {
        ReadOnlySpan<byte> data = body;
        int start = 1, size = data[0] >> 2;
        bool hasSections = false;
        MaxStack = 8;
        if ((data[0] & 3) == FatFormat)
        {
            start = (data[1] >> 4) * sizeof(int);
            hasSections = (data[0] & MoreSections) != 0;
            initializesLocals = (data[0] & InitializeLocals) != 0;
            MaxStack = BinaryPrimitives.ReadUInt16LittleEndian(data[2..]);
            size = BinaryPrimitives.ReadInt32LittleEndian(data[4..]);
            LocalsToken = BinaryPrimitives.ReadInt32LittleEndian(data[8..]);
        }

        Dictionary<int, Instruction> byOffset = ReadCode(data.Slice(start, size));
        if (hasSections)
        {
            ReadSections(data, Align(start + size), byOffset);
        }
    }

    private static Dictionary<short, OpCode> ReadOpCodes()
    {
        var codes = new Dictionary<short, OpCode>();
        foreach (var field in typeof(OpCodes).GetFields())
        {
            if (field.GetValue(null) is OpCode code)
            {
                codes[code.Value] = code;
            }
        }

        return codes;
    }

    private static int Align(int offset) => (offset + 3) & ~3;

    private Dictionary<int, Instruction> ReadCode(ReadOnlySpan<byte> code)
    {
        const byte TwoBytePrefix = 0xfe;
        var byOffset = new Dictionary<int, Instruction>();
        var branches = new List<(Instruction Branch, int[] Targets)>();
        int position = 0;
        while (position < code.Length)
        {
            int offset = position;
            short value = code[position++];
            if (value == TwoBytePrefix)
            {
                value = (short)((TwoBytePrefix << 8) | code[position++]);
            }

            if (!OpCodesByValue.TryGetValue(value, out OpCode opCode))
            {
                throw new NotSupportedException("the method has an unknown instruction");
            }

            int size = OperandSize(opCode, code[position..]);
            ReadOnlySpan<byte> operand = code.Slice(position, size);
            position += size;
            var instruction = new Instruction(opCode, operand) { Offset = offset };
            int[] targets = BranchTargets(opCode, operand, position);
            if (targets.Length > 0)
            {
                branches.Add((instruction, targets));
            }

            byOffset[offset] = instruction;
            Instructions.Add(instruction);
        }

        byOffset[code.Length] = end;
        foreach (var (branch, targets) in branches)
        {
            branch.Targets = Array.ConvertAll(targets, target => byOffset[target]);
            branch.Code = LongForm(branch.Code);
        }

        return byOffset;
    }

    private static int OperandSize(OpCode code, ReadOnlySpan<byte> operand) => code.OperandType switch
    {
        OperandType.InlineNone => 0,
        OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
        OperandType.InlineVar => 2,
        OperandType.InlineI8 or OperandType.InlineR => 8,
        OperandType.InlineSwitch => sizeof(int) * (BinaryPrimitives.ReadInt32LittleEndian(operand) + 1),
        _ => 4,
    };

    private static int[] BranchTargets(OpCode code, ReadOnlySpan<byte> operand, int next)
    {
        switch (code.OperandType)
        {
            case OperandType.ShortInlineBrTarget:
                return new[] { next + (sbyte)operand[0] };
            case OperandType.InlineBrTarget:
                return new[] { next + BinaryPrimitives.ReadInt32LittleEndian(operand) };
            case OperandType.InlineSwitch:
                var targets = new int[(operand.Length / sizeof(int)) - 1];
                for (int i = 0; i < targets.Length; i++)
                {
                    targets[i] = next + BinaryPrimitives.ReadInt32LittleEndian(operand[(sizeof(int) * (i + 1))..]);
                }

                return targets;
            default:
                return Array.Empty<int>();
        }
    }

    private static OpCode LongForm(OpCode code)
    {
        if (code.OperandType != OperandType.ShortInlineBrTarget)
        {
            return code;
        }

        // The long branches follow the short ones in the same order.
        return code == OpCodes.Leave_S ? OpCodes.Leave
            : OpCodesByValue[(short)(code.Value - OpCodes.Br_S.Value + OpCodes.Br.Value)];
    }

    private void ReadSections(ReadOnlySpan<byte> data, int offset, Dictionary<int, Instruction> byOffset)
    {
        const int KindMask = 0x3f, OtherSectionFollows = 0x80;
        while (true)
        {
            byte flags = data[offset];
            if ((flags & KindMask) != ExceptionTable)
            {
                throw new NotSupportedException("the method has an unknown section");
            }

            bool fat = (flags & FatSection) != 0;
            int size = fat ? BinaryPrimitives.ReadInt32LittleEndian(data[offset..]) >> 8 : data[offset + 1];
            int count = (size - SectionHeaderSize) / (fat ? FatClauseSize : SmallClauseSize);
            for (int i = 0; i < count; i++)
            {
                int start = offset + SectionHeaderSize + (i * (fat ? FatClauseSize : SmallClauseSize));
                Clauses.Add(ReadClause(data[start..], fat, byOffset));
            }

            if ((flags & OtherSectionFollows) == 0)
            {
                return;
            }

            offset = Align(offset + size);
        }
    }

    private static ExceptionClause ReadClause(ReadOnlySpan<byte> clause, bool fat, Dictionary<int, Instruction> byOffset)
    {
        int kind, tryStart, trySize, handlerStart, handlerSize, last;
        if (fat)
        {
            kind = BinaryPrimitives.ReadInt32LittleEndian(clause);
            tryStart = BinaryPrimitives.ReadInt32LittleEndian(clause[4..]);
            trySize = BinaryPrimitives.ReadInt32LittleEndian(clause[8..]);
            handlerStart = BinaryPrimitives.ReadInt32LittleEndian(clause[12..]);
            handlerSize = BinaryPrimitives.ReadInt32LittleEndian(clause[16..]);
            last = BinaryPrimitives.ReadInt32LittleEndian(clause[20..]);
        }
        else
        {
            kind = BinaryPrimitives.ReadUInt16LittleEndian(clause);
            tryStart = BinaryPrimitives.ReadUInt16LittleEndian(clause[2..]);
            trySize = clause[4];
            handlerStart = BinaryPrimitives.ReadUInt16LittleEndian(clause[5..]);
            handlerSize = clause[7];
            last = BinaryPrimitives.ReadInt32LittleEndian(clause[8..]);
        }

        bool filtered = kind == FilterClause;
        return new ExceptionClause
        {
            Kind = kind,
            TryStart = byOffset[tryStart],
            TryEnd = byOffset[tryStart + trySize],
            HandlerStart = byOffset[handlerStart],
            HandlerEnd = byOffset[handlerStart + handlerSize],
            Filter = filtered ? byOffset[last] : null,
            TypeToken = filtered ? 0 : last,
        };
    }

    public byte[] Encode()
    {
        int size = 0;
        foreach (Instruction instruction in Instructions)
        {
            instruction.Offset = size;
            size += instruction.Size;
        }

        end.Offset = size;
        int sections = Align(FatHeaderSize + size);
        bool hasClauses = Clauses.Count > 0;
        int sectionSize = hasClauses ? SectionHeaderSize + (FatClauseSize * Clauses.Count) : 0;
        var body = new byte[sections + sectionSize];
        Span<byte> data = body;
        data[0] = (byte)(FatFormat | (hasClauses ? MoreSections : 0) | (initializesLocals ? InitializeLocals : 0));
        data[1] = (FatHeaderSize / sizeof(int)) << 4;
        BinaryPrimitives.WriteUInt16LittleEndian(data[2..], (ushort)MaxStack);
        BinaryPrimitives.WriteInt32LittleEndian(data[4..], size);
        BinaryPrimitives.WriteInt32LittleEndian(data[8..], LocalsToken);
        foreach (Instruction instruction in Instructions)
        {
            Write(data[(FatHeaderSize + instruction.Offset)..], instruction);
        }

        if (hasClauses)
        {
            BinaryPrimitives.WriteInt32LittleEndian(data[sections..], ExceptionTable | FatSection | (sectionSize << 8));
            for (int i = 0; i < Clauses.Count; i++)
            {
                Write(data[(sections + SectionHeaderSize + (i * FatClauseSize))..], Clauses[i]);
            }
        }

        return body;
    }

    private static void Write(Span<byte> data, Instruction instruction)
    {
        int next = instruction.Offset + instruction.Size;
        if (instruction.Code.Size == 2)
        {
            data[0] = (byte)(instruction.Code.Value >> 8);
            data = data[1..];
        }

        data[0] = (byte)instruction.Code.Value;
        data = data[1..];
        if (instruction.Targets.Length == 0)
        {
            instruction.Operand.CopyTo(data);
            return;
        }

        if (instruction.Code.OperandType == OperandType.InlineSwitch)
        {
            BinaryPrimitives.WriteInt32LittleEndian(data, instruction.Targets.Length);
            data = data[sizeof(int)..];
        }

        foreach (Instruction target in instruction.Targets)
        {
            BinaryPrimitives.WriteInt32LittleEndian(data, target.Offset - next);
            data = data[sizeof(int)..];
        }
    }

    private static void Write(Span<byte> data, ExceptionClause clause)
    {
        BinaryPrimitives.WriteInt32LittleEndian(data, clause.Kind);
        BinaryPrimitives.WriteInt32LittleEndian(data[4..], clause.TryStart.Offset);
        BinaryPrimitives.WriteInt32LittleEndian(data[8..], clause.TryEnd.Offset - clause.TryStart.Offset);
        BinaryPrimitives.WriteInt32LittleEndian(data[12..], clause.HandlerStart.Offset);
        BinaryPrimitives.WriteInt32LittleEndian(data[16..], clause.HandlerEnd.Offset - clause.HandlerStart.Offset);
        BinaryPrimitives.WriteInt32LittleEndian(data[20..], clause.Filter?.Offset ?? clause.TypeToken);
    }
}
