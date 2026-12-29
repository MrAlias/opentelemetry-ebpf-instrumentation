// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;

namespace OpenTelemetry.Obi;

/// <summary>
/// Surrounds the code of a method with calls to <see cref="Hook"/>:
/// <code>
/// object state = Hook.Wants(id) ? Hook.Enter(id, new object[] { arguments }) : null;
/// try {
///   switch (state == null ? 0 : Hook.Act(state)) {
///     case 1: result = Hook.Result(state); goto done;
///     case 2: arguments = Hook.Argument(state, index); break;
///   }
///   result = original code;
/// } catch (object error) { Hook.Fail(state, error); throw; }
/// done:
/// if (state != null) result = Hook.Exit(state, result);
/// return result;
/// </code>
/// It calls through addresses, because the assembly of the method has no reference to the agent.
/// </summary>
internal static class Rewriter
{
    private const int StackSize = 8;

    private static readonly byte[] ObjectType = { Signature.Object };
    private static readonly byte[] ObjectArray = { 0x1d, Signature.Object };
    private static readonly byte[] BooleanType = { Signature.Boolean };
    private static readonly byte[] IntegerType = { Signature.Int32 };
    private static readonly byte[] VoidType = { 0x01 };

    public static byte[] Rewrite(MethodInfo method, Profiler.Target target, int id)
    {
        var body = new MethodBody(target.Original);
        if (body.Instructions.Any(instruction => instruction.Code == OpCodes.Jmp || instruction.Code == OpCodes.Tailcall))
        {
            throw new NotSupportedException("the method ends with a tail call, which would not return to OBI");
        }

        return new Writer(method, target, body, id).Write();
    }

    /// <summary>Reports whether a value of the type can be an object.</summary>
    public static bool CanBox(Type type) => !type.IsByRef && !type.IsPointer && !type.IsFunctionPointer && !type.IsByRefLike
        && !(type.IsGenericParameter && ((int)type.GenericParameterAttributes & AllowByRefLike) != 0);

    private const int AllowByRefLike = 0x20;

    private sealed class Writer
    {
        private readonly Profiler.Target target;
        private readonly MethodBody body;
        private readonly int id;
        private readonly Signature signature;
        private readonly bool[] boxed;
        private readonly bool returns, returnsBoxed;
        private readonly int firstParameter;
        private readonly ushort state, error, result;
        private readonly List<Instruction> code = new();

        public Writer(MethodInfo method, Profiler.Target target, MethodBody body, int id)
        {
            (this.target, this.body, this.id) = (target, body, id);
            signature = Signature.Method(method.Module.ResolveSignature(method.MetadataToken));
            firstParameter = signature.IsInstance ? 1 : 0;
            boxed = method.GetParameters().Select(parameter => CanBox(parameter.ParameterType)).ToArray();
            returns = !Signature.IsVoid(signature.Types[0]);
            returnsBoxed = returns && CanBox(method.ReturnType);

            byte[] original = body.LocalsToken == 0 ? Array.Empty<byte>() : method.Module.ResolveSignature(body.LocalsToken);
            List<byte[]> locals = Signature.Locals(original).Types;
            state = (ushort)locals.Count;
            error = (ushort)(locals.Count + 1);
            result = (ushort)(locals.Count + 2);
            locals.Add(ObjectType);
            locals.Add(ObjectType);
            if (returns)
            {
                locals.Add(signature.Types[0]);
            }

            body.LocalsToken = target.SignatureToken(Signature.EncodeLocals(locals));
            body.MaxStack = Math.Max(body.MaxStack, StackSize);
        }

        public byte[] Write()
        {
            Instruction tryStart = new(OpCodes.Nop), original = body.Instructions[0], failed = new(OpCodes.Stloc, Short(error));
            Instruction done = new(OpCodes.Ldloc, Short(state)), end = returns ? new(OpCodes.Ldloc, Short(result)) : new(OpCodes.Ret);
            WriteEnter(tryStart);
            code.Add(tryStart);
            WriteAct(original, done);
            WriteOriginal(done);
            code.Add(failed);
            WriteFail();
            code.Add(done);
            WriteExit(end);
            code.Add(end);
            if (returns)
            {
                Emit(OpCodes.Ret);
            }

            body.Instructions.Clear();
            body.Instructions.AddRange(code);
            body.Clauses.Add(new ExceptionClause
            {
                TryStart = tryStart, TryEnd = failed, HandlerStart = failed, HandlerEnd = done,
                TypeToken = target.TypeToken(ObjectType),
            });
            return body.Encode();
        }

        private void WriteEnter(Instruction next)
        {
            Emit(OpCodes.Ldnull);
            Emit(OpCodes.Stloc, Short(state));
            Emit(OpCodes.Ldc_I4, Integer(id));
            Call(nameof(Hook.Wants), BooleanType, IntegerType);
            Branch(OpCodes.Brfalse, next);
            Emit(OpCodes.Ldc_I4, Integer(id));
            Emit(OpCodes.Ldc_I4, Integer(boxed.Length));
            Emit(OpCodes.Newarr, Integer(target.TypeToken(ObjectType)));
            for (int i = 0; i < boxed.Length; i++)
            {
                if (!boxed[i])
                {
                    continue;
                }

                Emit(OpCodes.Dup);
                Emit(OpCodes.Ldc_I4, Integer(i));
                Emit(OpCodes.Ldarg, Short(firstParameter + i));
                Emit(OpCodes.Box, TypeOf(i + 1));
                Emit(OpCodes.Stelem_Ref);
            }

            Call(nameof(Hook.Enter), ObjectType, IntegerType, ObjectArray);
            Emit(OpCodes.Stloc, Short(state));
        }

        private void WriteAct(Instruction original, Instruction done)
        {
            Instruction skip = new(OpCodes.Nop), replace = new(OpCodes.Nop);
            Emit(OpCodes.Ldloc, Short(state));
            Branch(OpCodes.Brfalse, original);
            Emit(OpCodes.Ldloc, Short(state));
            Call(nameof(Hook.Act), IntegerType, ObjectType);
            Branch(OpCodes.Switch, original, skip, replace);
            Branch(OpCodes.Br, original);

            code.Add(skip);
            if (returnsBoxed)
            {
                Emit(OpCodes.Ldloc, Short(state));
                Call(nameof(Hook.Result), ObjectType, ObjectType);
                Emit(OpCodes.Unbox_Any, TypeOf(0));
                Emit(OpCodes.Stloc, Short(result));
            }

            Branch(OpCodes.Leave, done);

            code.Add(replace);
            for (int i = 0; i < boxed.Length; i++)
            {
                if (!boxed[i])
                {
                    continue;
                }

                Emit(OpCodes.Ldloc, Short(state));
                Emit(OpCodes.Ldc_I4, Integer(i));
                Call(nameof(Hook.Argument), ObjectType, ObjectType, IntegerType);
                Emit(OpCodes.Unbox_Any, TypeOf(i + 1));
                Emit(OpCodes.Starg, Short(firstParameter + i));
            }
        }

        private void WriteOriginal(Instruction done)
        {
            foreach (Instruction instruction in body.Instructions)
            {
                code.Add(instruction);
                if (instruction.Code != OpCodes.Ret)
                {
                    continue;
                }

                if (returns)
                {
                    instruction.Code = OpCodes.Stloc;
                    instruction.Operand = Short(result);
                    Branch(OpCodes.Leave, done);
                }
                else
                {
                    instruction.Code = OpCodes.Leave;
                    instruction.Targets = new[] { done };
                }
            }
        }

        private void WriteFail()
        {
            Emit(OpCodes.Ldloc, Short(state));
            Emit(OpCodes.Ldloc, Short(error));
            Call(nameof(Hook.Fail), VoidType, ObjectType, ObjectType);
            Emit(OpCodes.Rethrow);
        }

        // Follows an instruction that loads the state.
        private void WriteExit(Instruction end)
        {
            Branch(OpCodes.Brfalse, end);
            Emit(OpCodes.Ldloc, Short(state));
            if (returnsBoxed)
            {
                Emit(OpCodes.Ldloc, Short(result));
                Emit(OpCodes.Box, TypeOf(0));
            }
            else
            {
                Emit(OpCodes.Ldnull);
            }

            Call(nameof(Hook.Exit), ObjectType, ObjectType, ObjectType);
            if (returnsBoxed)
            {
                Emit(OpCodes.Unbox_Any, TypeOf(0));
                Emit(OpCodes.Stloc, Short(result));
            }
            else
            {
                Emit(OpCodes.Pop);
            }
        }

        private byte[] TypeOf(int position) => Integer(target.TypeToken(Signature.WithoutModifiers(signature.Types[position])));

        private void Call(string name, byte[] resultType, params byte[][] parameters)
        {
            nint address = typeof(Hook).GetMethod(name)!.MethodHandle.GetFunctionPointer();
            byte[] type = new byte[] { 0, (byte)parameters.Length }.Concat(resultType).Concat(parameters.SelectMany(p => p)).ToArray();
            Emit(OpCodes.Ldc_I8, BitConverter.GetBytes((long)address));
            Emit(OpCodes.Conv_I);
            Emit(OpCodes.Calli, Integer(target.SignatureToken(type)));
        }

        private void Emit(OpCode opCode, byte[]? operand = null) => code.Add(new Instruction(opCode, operand));

        private void Branch(OpCode opCode, params Instruction[] targets) => code.Add(new Instruction(opCode) { Targets = targets });

        private static byte[] Short(int value) => BitConverter.GetBytes((ushort)value);

        private static byte[] Integer(int value) => BitConverter.GetBytes(value);
    }
}
